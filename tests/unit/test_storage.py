import pytest

from codeguardian.storage import ConflictError, get_blob_store, get_queue, get_store


async def test_document_store_crud_and_query():
    store = get_store()
    for i in range(7):
        await store.upsert("scans", {"id": f"s{i}", "repository_id": "r1" if i % 2 else "r2", "n": i,
                                     "created_at": f"2026-12-0{i + 1}"})
    assert (await store.get("scans", "s3"))["n"] == 3
    page = await store.query("scans", {"repository_id": "r1"}, order_by="created_at", limit=2)
    assert [d["id"] for d in page.items] == ["s5", "s3"] and page.next_cursor
    page2 = await store.query("scans", {"repository_id": "r1"}, order_by="created_at", limit=2, cursor=page.next_cursor)
    assert [d["id"] for d in page2.items] == ["s1"] and page2.next_cursor is None
    assert len(await store.query_all("scans", {"repository_id": ["r1", "r2"]})) == 7
    with pytest.raises(ConflictError):
        await store.create("scans", {"id": "s1", "repository_id": "r1"})
    with pytest.raises(ValueError):
        await store.query("scans", {"bad field; drop": 1})


async def test_queue_visibility_and_completion():
    q = get_queue()
    await q.send({"type": "scan", "scan_id": "a"})
    m = await q.receive(0.5)
    assert m.body["scan_id"] == "a" and m.delivery_count == 1
    assert await q.receive(0.3) is None  # locked
    await q.abandon(m)
    import asyncio
    await asyncio.sleep(2.2)
    m2 = await q.receive(1)
    assert m2.delivery_count == 2
    await q.complete(m2)
    assert await q.receive(0.3) is None


async def test_blob_store_rejects_escape():
    b = get_blob_store()
    uri = await b.put("reports", "r1/x.json", b"{}", "application/json")
    assert await b.get(uri) == b"{}"
    with pytest.raises(ValueError):
        await b.get("cg-blob://reports/../../etc/passwd")
