"""Asynchronous messaging: an event-bus port with local (SQLite, dev), RabbitMQ and Azure Service Bus adapters,
plus a transactional outbox and idempotent consumers."""
from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from functools import lru_cache
from pathlib import Path

from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var
from codeguardian.schemas.v1 import SUBSCRIPTIONS, Event, EventType, utcnow
from codeguardian.storage import ConflictError, get_store

log = logging.getLogger(__name__)
Handler = Callable[[Event], Awaitable[None]]
MAX_DELIVERIES = 5


class EventBus(ABC):
    name = "base"

    @abstractmethod
    async def publish(self, event: Event) -> None: ...

    @abstractmethod
    async def consume(self, subscriber: str, handler: Handler, stop: asyncio.Event) -> None:
        """Deliver events to handler until stop is set. Raising from handler means redelivery."""

    async def close(self) -> None:
        return None


# ------------------------------------------------------------------ local (development) adapter
class LocalEventBus(EventBus):
    """LOCAL/DEV adapter: one SQLite file acting as the broker; one delivery row per subscriber."""

    name = "local (SQLite, development)"

    def __init__(self, path: Path, lock_seconds: int = 7200):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.lock_seconds = lock_seconds
        self._conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.execute("CREATE TABLE IF NOT EXISTS deliveries (event_id TEXT, subscriber TEXT, body TEXT, "
                           "visible_at REAL, deliveries INTEGER DEFAULT 0, dead INTEGER DEFAULT 0, created REAL, "
                           "PRIMARY KEY(event_id, subscriber))")

    async def publish(self, event: Event) -> None:
        body = event.model_dump_json()

        def op():
            with self._lock:
                for sub, types in SUBSCRIPTIONS.items():
                    if event.event_type in types:
                        self._conn.execute("INSERT OR IGNORE INTO deliveries(event_id,subscriber,body,visible_at,created) "
                                           "VALUES(?,?,?,?,?)", (event.event_id, sub, body, time.time(), time.time()))

        await asyncio.to_thread(op)

    def _claim(self, subscriber: str):
        with self._lock:
            now = time.time()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT event_id, body, deliveries FROM deliveries WHERE subscriber=? AND dead=0 "
                                         "AND visible_at<=? ORDER BY created LIMIT 1", (subscriber, now)).fetchone()
                if row and row[2] + 1 > MAX_DELIVERIES:
                    self._conn.execute("UPDATE deliveries SET dead=1 WHERE event_id=? AND subscriber=?", (row[0], subscriber))
                    row = None
                elif row:
                    self._conn.execute("UPDATE deliveries SET visible_at=?, deliveries=deliveries+1 WHERE event_id=? AND "
                                       "subscriber=?", (now + self.lock_seconds, row[0], subscriber))
                self._conn.execute("COMMIT")
                return row
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _finish(self, subscriber: str, event_id: str, ok: bool, attempt: int):
        with self._lock:
            if ok:
                self._conn.execute("DELETE FROM deliveries WHERE event_id=? AND subscriber=?", (event_id, subscriber))
            else:
                self._conn.execute("UPDATE deliveries SET visible_at=? WHERE event_id=? AND subscriber=?",
                                   (time.time() + min(30, 2 ** attempt), event_id, subscriber))

    async def consume(self, subscriber, handler, stop):
        while not stop.is_set():
            row = await asyncio.to_thread(self._claim, subscriber)
            if not row:
                await asyncio.sleep(0.3)
                continue
            event = Event.model_validate_json(row[1])
            try:
                await handler(event)
                await asyncio.to_thread(self._finish, subscriber, row[0], True, row[2] + 1)
            except Exception:  # noqa: BLE001
                log.exception("handler failed for %s (%s)", event.event_type, event.event_id)
                await asyncio.to_thread(self._finish, subscriber, row[0], False, row[2] + 1)

    async def dead_letters(self, subscriber: str) -> list[dict]:
        rows = await asyncio.to_thread(lambda: self._conn.execute(
            "SELECT body FROM deliveries WHERE subscriber=? AND dead=1", (subscriber,)).fetchall())
        return [json.loads(r[0]) for r in rows]


# ------------------------------------------------------------------ RabbitMQ
class RabbitMQEventBus(EventBus):
    """Topic exchange 'cg.events'; one durable quorum queue per subscribing service, bound to its event types.
    Poison messages are dead-lettered to 'cg.events.dlx' after MAX_DELIVERIES attempts."""

    name = "rabbitmq"
    EXCHANGE = "cg.events"
    DLX = "cg.events.dlx"

    def __init__(self, url: str):
        self.url = url
        self._conn = None
        self._lock = asyncio.Lock()

    async def _channel(self):
        import aio_pika

        async with self._lock:
            if self._conn is None or self._conn.is_closed:
                self._conn = await aio_pika.connect_robust(self.url)
        ch = await self._conn.channel()
        ex = await ch.declare_exchange(self.EXCHANGE, aio_pika.ExchangeType.TOPIC, durable=True)
        await ch.declare_exchange(self.DLX, aio_pika.ExchangeType.FANOUT, durable=True)
        return ch, ex

    async def _declare(self, ch, ex, subscriber: str):
        q = await ch.declare_queue(f"cg.{subscriber}", durable=True, arguments={
            "x-queue-type": "quorum", "x-delivery-limit": MAX_DELIVERIES, "x-dead-letter-exchange": self.DLX})
        for et in SUBSCRIPTIONS[subscriber]:
            await q.bind(ex, routing_key=et.value)
        dlq = await ch.declare_queue(f"cg.{subscriber}.dead", durable=True)
        await dlq.bind(self.DLX)
        return q

    async def ensure_topology(self) -> None:
        ch, ex = await self._channel()
        for sub in SUBSCRIPTIONS:
            await self._declare(ch, ex, sub)
        await ch.close()

    async def publish(self, event: Event) -> None:
        import aio_pika

        ch, ex = await self._channel()
        try:
            await ex.publish(aio_pika.Message(event.model_dump_json().encode(), content_type="application/json",
                                              message_id=event.event_id, delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                                              headers={"event_type": event.event_type.value}),
                             routing_key=event.event_type.value, mandatory=False)
        finally:
            await ch.close()

    async def consume(self, subscriber, handler, stop):
        ch, ex = await self._channel()
        await ch.set_qos(prefetch_count=1)
        q = await self._declare(ch, ex, subscriber)
        async with q.iterator() as it:
            while not stop.is_set():
                try:
                    message = await asyncio.wait_for(it.__anext__(), timeout=1.0)
                except TimeoutError:
                    continue
                try:
                    await handler(Event.model_validate_json(message.body))
                    await message.ack()
                except Exception:  # noqa: BLE001
                    log.exception("handler failed; returning message to the queue")
                    await message.nack(requeue=True)
        await ch.close()

    async def close(self):
        if self._conn and not self._conn.is_closed:
            await self._conn.close()


# ------------------------------------------------------------------ Azure Service Bus
class ServiceBusEventBus(EventBus):
    """Topic 'cg-events' with one subscription per service, filtered on the event_type application property
    (subscriptions and rules are created by infra/bicep/modules/servicebus.bicep)."""

    name = "azure-service-bus"

    def __init__(self, topic: str, namespace: str = "", connection_string: str = "", client_id: str = ""):
        from azure.servicebus.aio import ServiceBusClient

        if connection_string:
            self._client = ServiceBusClient.from_connection_string(connection_string)
        else:
            from azure.identity.aio import DefaultAzureCredential

            self._client = ServiceBusClient(namespace, credential=DefaultAzureCredential(
                managed_identity_client_id=client_id or None))
        self.topic = topic

    async def publish(self, event: Event) -> None:
        from azure.servicebus import ServiceBusMessage

        async with self._client.get_topic_sender(self.topic) as sender:
            await sender.send_messages(ServiceBusMessage(event.model_dump_json(), content_type="application/json",
                                                         message_id=event.event_id,
                                                         application_properties={"event_type": event.event_type.value}))

    async def consume(self, subscriber, handler, stop):  # pragma: no cover - requires Azure
        from azure.servicebus.aio import AutoLockRenewer

        renewer = AutoLockRenewer(max_lock_renewal_duration=7200)
        async with self._client.get_subscription_receiver(self.topic, subscriber) as receiver:
            while not stop.is_set():
                msgs = await receiver.receive_messages(max_message_count=1, max_wait_time=2)
                for m in msgs:
                    renewer.register(receiver, m)
                    try:
                        await handler(Event.model_validate_json(str(m)))
                        await receiver.complete_message(m)
                    except Exception:  # noqa: BLE001
                        log.exception("handler failed; abandoning message")
                        await receiver.abandon_message(m)
        await renewer.close()

    async def close(self):
        await self._client.close()


@lru_cache
def get_bus() -> EventBus:
    s = get_settings()
    if s.event_bus_mode == "rabbitmq":
        return RabbitMQEventBus(s.rabbitmq_url)
    if s.event_bus_mode == "servicebus":
        return ServiceBusEventBus(s.servicebus_events_topic, s.servicebus_namespace, s.servicebus_connection_string,
                                  s.azure_client_id)
    return LocalEventBus(s.data_dir / "eventbus.db")


def reset_bus() -> None:
    get_bus.cache_clear()


# ------------------------------------------------------------------ outbox + idempotent consumers
async def publish_event(event_type: EventType, data: dict, subject: str = "", event_id: str | None = None) -> Event:
    """Write to this service's outbox, then publish. If publishing fails the relay retries later,
    so an event recorded together with a state change is never lost."""
    s = get_settings()
    kwargs = {"event_id": event_id} if event_id else {}
    event = Event(event_type=event_type, source=s.service_name, subject=subject, correlation_id=correlation_id_var.get(),
                  data=data, **kwargs)
    store = get_store()
    await store.upsert("outbox", {"id": event.event_id, "event": event.model_dump(mode="json"), "sent": False,
                                  "created_at": utcnow().isoformat()})
    try:
        await get_bus().publish(event)
        await store.delete("outbox", event.event_id)
    except Exception:  # noqa: BLE001
        log.warning("publish of %s deferred to the outbox relay", event.event_type)
    return event


async def relay_outbox(stop: asyncio.Event, interval: float = 3.0) -> None:
    store = get_store()
    while not stop.is_set():
        try:
            for doc in await store.query_all("outbox", {"sent": False}, order_by="created_at", descending=False,
                                             max_items=200):
                await get_bus().publish(Event.model_validate(doc["event"]))
                await store.delete("outbox", doc["id"])
        except Exception:  # noqa: BLE001
            log.warning("outbox relay: broker unavailable, will retry")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except TimeoutError:
            pass


def idempotent(handler: Handler) -> Handler:
    """At-least-once delivery -> process each event_id once per service."""

    async def wrapped(event: Event) -> None:
        store = get_store()
        if await store.get("processed_events", event.event_id):
            return
        correlation_id_var.set(event.correlation_id)
        await handler(event)
        try:
            await store.create("processed_events", {"id": event.event_id, "event_type": event.event_type.value,
                                                    "processed_at": utcnow().isoformat()})
        except ConflictError:
            pass

    return wrapped
