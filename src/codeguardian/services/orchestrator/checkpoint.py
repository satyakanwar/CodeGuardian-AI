"""Durable LangGraph checkpoints (short-term memory) on the BlobStore port.

Local: files under DATA_DIR/blobs (tested). Azure: Blob Storage (no 2 MB item limit, unlike Cosmos DB).
The in-memory saver from LangGraph does the checkpoint bookkeeping; each thread's state is written through to
one blob after every put and lazily reloaded after a restart. Serialisation is a tagged JSON encoding of
LangGraph's own typed bytes - no pickle, so a tampered blob cannot execute code.
Only one orchestrator worker processes a given scan at a time (the queue lock guarantees it).
"""
from __future__ import annotations

import asyncio
import base64
import json
from collections import defaultdict
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver

from codeguardian.storage.base import BlobStore

CONTAINER = "checkpoints"


def _enc(o: Any) -> Any:
    if isinstance(o, bytes):
        return {"__b": base64.b64encode(o).decode()}
    if isinstance(o, tuple):
        return {"__t": [_enc(x) for x in o]}
    if isinstance(o, dict):
        return {"__d": [[_enc(k), _enc(v)] for k, v in o.items()]}
    if isinstance(o, list):
        return [_enc(x) for x in o]
    return o


def _dec(o: Any) -> Any:
    if isinstance(o, dict):
        if "__b" in o:
            return base64.b64decode(o["__b"])
        if "__t" in o:
            return tuple(_dec(x) for x in o["__t"])
        if "__d" in o:
            return {_dec(k): _dec(v) for k, v in o["__d"]}
    if isinstance(o, list):
        return [_dec(x) for x in o]
    return o


class BlobCheckpointSaver(InMemorySaver):
    def __init__(self, blobs: BlobStore):
        super().__init__()
        self._blobs = blobs
        self._loaded: set[str] = set()
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock(self, thread_id: str) -> asyncio.Lock:
        # LangGraph can persist a checkpoint and its pending writes concurrently; saves of one thread must not interleave
        return self._locks.setdefault(thread_id, asyncio.Lock())

    def _uri(self, thread_id: str) -> str:
        return self._blobs.uri_for(CONTAINER, f"{thread_id}.json")

    async def _load(self, thread_id: str) -> None:
        if thread_id in self._loaded:
            return
        self._loaded.add(thread_id)
        uri = self._uri(thread_id)
        if not await self._blobs.exists(uri):
            return
        raw = await self._blobs.get(uri)
        data = _dec(json.loads(raw))
        ns_map = defaultdict(dict)
        for ns, checkpoints in data["storage"].items():
            ns_map[ns].update(checkpoints)
        self.storage[thread_id] = ns_map
        for k, v in data["writes"].items():
            self.writes[k] = v
        for k, v in data["blobs"].items():
            self.blobs[k] = v

    async def _save(self, thread_id: str) -> None:
        async with self._lock(thread_id):
            await self._save_locked(thread_id)

    async def _save_locked(self, thread_id: str) -> None:
        payload = {
            "storage": {ns: dict(cps) for ns, cps in self.storage.get(thread_id, {}).items()},
            "writes": {k: v for k, v in self.writes.items() if k[0] == thread_id},
            "blobs": {k: v for k, v in self.blobs.items() if k[0] == thread_id},
        }
        await self._blobs.put(CONTAINER, f"{thread_id}.json", json.dumps(_enc(payload)).encode(), "application/json")

    async def aget_tuple(self, config):
        await self._load(config["configurable"]["thread_id"])
        return await super().aget_tuple(config)

    async def alist(self, config, **kwargs):
        if config and config.get("configurable", {}).get("thread_id"):
            await self._load(config["configurable"]["thread_id"])
        async for item in super().alist(config, **kwargs):
            yield item

    async def aput(self, config, checkpoint, metadata, new_versions):
        tid = config["configurable"]["thread_id"]
        await self._load(tid)
        out = await super().aput(config, checkpoint, metadata, new_versions)
        await self._save(tid)
        return out

    async def aput_writes(self, config, writes, task_id, task_path=""):
        tid = config["configurable"]["thread_id"]
        await self._load(tid)
        await super().aput_writes(config, writes, task_id, task_path)
        await self._save(tid)

    async def forget(self, thread_id: str) -> None:
        """Drop a finished thread from memory (the blob remains as an audit trail until lifecycle cleanup)."""
        self.storage.pop(thread_id, None)
        for k in [k for k in self.writes if k[0] == thread_id]:
            self.writes.pop(k, None)
        for k in [k for k in self.blobs if k[0] == thread_id]:
            self.blobs.pop(k, None)
        self._loaded.discard(thread_id)
