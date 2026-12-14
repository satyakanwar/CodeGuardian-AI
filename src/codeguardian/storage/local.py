"""LOCAL ADAPTERS (development / tests only).

SQLite-backed document store and job queue, filesystem blob store. They share files on a
volume so separate processes/containers on one host see the same data. They are not used
when CG_ADAPTER_MODE=azure.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from codeguardian.storage.base import (
    CONTAINERS,
    BlobStore,
    ConflictError,
    DocumentStore,
    JobQueue,
    Page,
    QueueMessage,
    check_blob_owner,
    check_owner,
)

MAX_DELIVERIES = 5


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


class SqliteDocumentStore(DocumentStore):
    """LOCAL/DEV adapter emulating the Cosmos DB containers in one SQLite file."""

    def __init__(self, path: Path, owner: str = "codeguardian"):
        self.path = path
        self.owner = owner
        self._lock = threading.Lock()
        self._conn = _connect(path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS docs (container TEXT NOT NULL, id TEXT NOT NULL, pk TEXT, "
            "body TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY(container, id))"
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS ix_docs_pk ON docs(container, pk)")

    def _check(self, container: str) -> str:
        check_owner(self.owner, container)
        return CONTAINERS[container]

    def _run(self, fn, *args):
        with self._lock:
            return fn(*args)

    async def get(self, container, doc_id, partition_key=None):
        self._check(container)

        def op():
            row = self._conn.execute("SELECT body FROM docs WHERE container=? AND id=?", (container, doc_id)).fetchone()
            return json.loads(row[0]) if row else None

        return await asyncio.to_thread(self._run, op)

    async def upsert(self, container, doc):
        pk_field = self._check(container)
        body = json.dumps(doc, default=str)

        def op():
            self._conn.execute(
                "INSERT INTO docs(container,id,pk,body,ts) VALUES(?,?,?,?,?) "
                "ON CONFLICT(container,id) DO UPDATE SET pk=excluded.pk, body=excluded.body, ts=excluded.ts",
                (container, doc["id"], str(doc.get(pk_field, "")), body, time.time()),
            )

        await asyncio.to_thread(self._run, op)
        return doc

    async def create(self, container, doc):
        pk_field = self._check(container)

        def op():
            try:
                self._conn.execute(
                    "INSERT INTO docs(container,id,pk,body,ts) VALUES(?,?,?,?,?)",
                    (container, doc["id"], str(doc.get(pk_field, "")), json.dumps(doc, default=str), time.time()),
                )
            except sqlite3.IntegrityError as e:
                raise ConflictError(doc["id"]) from e

        await asyncio.to_thread(self._run, op)
        return doc

    async def delete(self, container, doc_id, partition_key=None):
        self._check(container)
        await asyncio.to_thread(
            self._run, lambda: self._conn.execute("DELETE FROM docs WHERE container=? AND id=?", (container, doc_id))
        )

    async def query(self, container, filters=None, order_by=None, descending=True, limit=50, cursor=None):
        self._check(container)
        where = ["container = ?"]
        params: list[Any] = [container]
        for key, value in (filters or {}).items():
            if not key.replace("_", "").isalnum():
                raise ValueError("invalid filter field")
            if isinstance(value, (list, tuple, set)):
                values = list(value)
                if not values:
                    return Page([], None)
                where.append(f"json_extract(body, '$.{key}') IN ({','.join('?' * len(values))})")
                params.extend(values)
            elif value is None:
                where.append(f"json_extract(body, '$.{key}') IS NULL")
            else:
                where.append(f"json_extract(body, '$.{key}') = ?")
                params.append(value if not isinstance(value, bool) else int(value))
        order = "ts"
        if order_by:
            if not order_by.replace("_", "").isalnum():
                raise ValueError("invalid order field")
            order = f"json_extract(body, '$.{order_by}')"
        offset = int(base64.urlsafe_b64decode(cursor.encode()).decode()) if cursor else 0
        # field names validated above; all values are bound parameters
        sql = f"SELECT body FROM docs WHERE {' AND '.join(where)} ORDER BY {order} {'DESC' if descending else 'ASC'}, id LIMIT ? OFFSET ?"  # noqa: S608, E501
        params.extend([limit + 1, offset])
        rows = await asyncio.to_thread(self._run, lambda: self._conn.execute(sql, params).fetchall())
        items = [json.loads(r[0]) for r in rows[:limit]]
        next_cursor = base64.urlsafe_b64encode(str(offset + limit).encode()).decode() if len(rows) > limit else None
        return Page(items, next_cursor)


class LocalBlobStore(BlobStore):
    """LOCAL/DEV adapter: blobs as files under DATA_DIR/blobs."""

    def __init__(self, root: Path, owner: str = "codeguardian"):
        self.root = root
        self.owner = owner
        root.mkdir(parents=True, exist_ok=True)

    def _path(self, uri: str) -> Path:
        if not uri.startswith("cg-blob://"):
            raise ValueError("not a local blob uri")
        rel = uri.removeprefix("cg-blob://")
        check_blob_owner(self.owner, rel.split("/", 1)[0])
        p = (self.root / rel).resolve()
        if not str(p).startswith(str(self.root.resolve())):
            raise ValueError("blob path escapes root")
        return p

    def uri_for(self, container, name):
        return f"cg-blob://{container}/{name}"

    async def put(self, container, name, data, content_type):
        uri = self.uri_for(container, name)
        p = self._path(uri)
        p.parent.mkdir(parents=True, exist_ok=True)

        def atomic_write():  # readers never see a partially written file
            tmp = p.with_name(f".{p.name}.{uuid4().hex}.tmp")
            tmp.write_bytes(data)
            os.replace(tmp, p)

        await asyncio.to_thread(atomic_write)
        return uri

    async def get(self, uri):
        return await asyncio.to_thread(self._path(uri).read_bytes)

    async def exists(self, uri):
        return self._path(uri).exists()


class SqliteJobQueue(JobQueue):
    """LOCAL/DEV adapter with visibility timeout and dead-lettering, emulating Service Bus."""

    def __init__(self, path: Path, name: str = "scan-jobs", lock_seconds: int = 3600):
        self.name = name
        self.lock_seconds = lock_seconds
        self._lock = threading.Lock()
        self._conn = _connect(path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS queue (id TEXT PRIMARY KEY, name TEXT, body TEXT, session TEXT, "
            "visible_at REAL, deliveries INTEGER DEFAULT 0, dead INTEGER DEFAULT 0, created REAL)"
        )

    async def send(self, body, session_id=None):
        def op():
            with self._lock:
                self._conn.execute(
                    "INSERT INTO queue(id,name,body,session,visible_at,created) VALUES(?,?,?,?,?,?)",
                    (uuid4().hex, self.name, json.dumps(body, default=str), session_id, time.time(), time.time()),
                )

        await asyncio.to_thread(op)

    def _try_receive(self) -> QueueMessage | None:
        with self._lock:
            now = time.time()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT id, body, deliveries FROM queue WHERE name=? AND dead=0 AND visible_at<=? "
                    "ORDER BY created LIMIT 1",
                    (self.name, now),
                ).fetchone()
                if not row:
                    self._conn.execute("COMMIT")
                    return None
                deliveries = row[2] + 1
                if deliveries > MAX_DELIVERIES:
                    self._conn.execute("UPDATE queue SET dead=1 WHERE id=?", (row[0],))
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute(
                    "UPDATE queue SET visible_at=?, deliveries=? WHERE id=?",
                    (now + self.lock_seconds, deliveries, row[0]),
                )
                self._conn.execute("COMMIT")
                return QueueMessage(row[0], json.loads(row[1]), deliveries)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    async def receive(self, wait_seconds=5.0):
        deadline = time.time() + wait_seconds
        while True:
            msg = await asyncio.to_thread(self._try_receive)
            if msg or time.time() >= deadline:
                return msg
            await asyncio.sleep(0.3)

    async def complete(self, msg):
        await asyncio.to_thread(lambda: self._exec("DELETE FROM queue WHERE id=?", (msg.id,)))

    async def abandon(self, msg):
        await asyncio.to_thread(lambda: self._exec("UPDATE queue SET visible_at=? WHERE id=?", (time.time() + 2, msg.id)))

    def _exec(self, sql, params):
        with self._lock:
            self._conn.execute(sql, params)

    async def dead_letters(self) -> list[dict]:
        rows = await asyncio.to_thread(
            lambda: self._conn.execute("SELECT body FROM queue WHERE name=? AND dead=1", (self.name,)).fetchall()
        )
        return [json.loads(r[0]) for r in rows]
