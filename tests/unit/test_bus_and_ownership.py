import asyncio

import pytest

from codeguardian.bus import LocalEventBus, get_bus, idempotent, publish_event, relay_outbox
from codeguardian.common.config import get_settings, reset_settings_cache
from codeguardian.schemas.v1 import Event, EventType
from codeguardian.storage import OwnershipError, get_blob_store, get_store, reset_adapters


async def _collect(bus, subscriber, n, timeout=5):
    got, stop = [], asyncio.Event()

    async def handler(e):
        got.append(e)
        if len(got) >= n:
            stop.set()

    task = asyncio.create_task(bus.consume(subscriber, handler, stop))
    try:
        await asyncio.wait_for(stop.wait(), timeout)
    finally:
        stop.set()
        await task
    return got


async def test_local_bus_routes_by_subscription(tmp_path):
    bus = LocalEventBus(tmp_path / "bus.db")
    await bus.publish(Event(event_type=EventType.PULL_REQUEST_OPENED, source="t", data={"n": 1}))
    await bus.publish(Event(event_type=EventType.SCAN_REQUESTED, source="t"))
    scan = await _collect(bus, "scan", 1)
    repo = await _collect(bus, "repository", 1)
    orch = await _collect(bus, "orchestrator", 1)
    assert scan[0].event_type == repo[0].event_type == EventType.PULL_REQUEST_OPENED
    assert orch[0].event_type == EventType.SCAN_REQUESTED


async def test_local_bus_redelivers_then_dead_letters(tmp_path):
    bus = LocalEventBus(tmp_path / "bus.db")
    await bus.publish(Event(event_type=EventType.AUDIT_RECORDED, source="t"))
    calls, stop = [], asyncio.Event()

    async def failing(e):
        calls.append(e)
        raise RuntimeError("boom")

    import codeguardian.bus as busmod
    orig = busmod.LocalEventBus._finish

    def fast_finish(self, sub, eid, ok, attempt):  # no backoff in tests
        with self._lock:
            if ok:
                self._conn.execute("DELETE FROM deliveries WHERE event_id=? AND subscriber=?", (eid, sub))
            else:
                self._conn.execute("UPDATE deliveries SET visible_at=0 WHERE event_id=? AND subscriber=?", (eid, sub))
    busmod.LocalEventBus._finish = fast_finish
    try:
        task = asyncio.create_task(bus.consume("memory", failing, stop))
        await asyncio.sleep(3)
        stop.set()
        await task
    finally:
        busmod.LocalEventBus._finish = orig
    assert len(calls) == 5 and len(await bus.dead_letters("memory")) == 1


async def test_outbox_relay_and_idempotent_consumer(monkeypatch):
    monkeypatch.setenv("SERVICE_NAME", "findings")
    monkeypatch.setenv("DB_OWNER", "findings")
    reset_settings_cache()
    reset_adapters()
    bus = get_bus()
    real_publish = bus.publish

    async def broken(_):
        raise ConnectionError("broker down")
    bus.publish = broken
    evt = await publish_event(EventType.FEEDBACK_SUBMITTED, {"x": 1})
    assert await get_store().get("outbox", evt.event_id)  # kept for the relay
    bus.publish = real_publish
    stop = asyncio.Event()
    relay = asyncio.create_task(relay_outbox(stop, interval=0.1))
    await asyncio.sleep(0.5)
    stop.set()
    await relay
    assert await get_store().get("outbox", evt.event_id) is None
    seen = []

    async def handler(e):
        seen.append(e.event_id)
    h = idempotent(handler)
    await h(evt)
    await h(evt)  # duplicate delivery
    assert seen == [evt.event_id]


async def test_database_per_service_is_enforced(monkeypatch):
    monkeypatch.setenv("DB_OWNER", "findings")
    reset_settings_cache()
    reset_adapters()
    store = get_store()
    await store.upsert("findings", {"id": "f1", "scan_id": "s1"})
    await store.upsert("outbox", {"id": "o1"})  # every service has its own outbox
    with pytest.raises(OwnershipError):
        await store.get("scans", "x")
    with pytest.raises(OwnershipError):
        await get_store("scan").get("findings", "f1")
    assert await get_store("scan").get("scans", "nope") is None
    assert str(get_settings().data_dir) in str(store.path) and store.path.name == "findings.db"
    with pytest.raises(OwnershipError):
        await get_blob_store().put("reports", "x", b"1", "text/plain")
    await get_blob_store("reporting").put("reports", "x", b"1", "text/plain")
