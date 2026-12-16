"""AZURE ADAPTERS: Cosmos DB (NoSQL), Blob Storage, Service Bus.

Authentication uses Managed Identity / DefaultAzureCredential unless an emulator key or
connection string is configured. These adapters are exercised only with real Azure resources
or the official emulators; the automated test-suite uses the local adapters.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from codeguardian.storage.base import (
    CONTAINER_TTL,
    CONTAINERS,
    OWNERSHIP,
    PER_SERVICE,
    BlobStore,
    ConflictError,
    DocumentStore,
    JobQueue,
    Page,
    QueueMessage,
    check_blob_owner,
    check_owner,
)


def _credential(client_id: str = ""):
    from azure.identity.aio import DefaultAzureCredential

    return DefaultAzureCredential(managed_identity_client_id=client_id or None)


def _clean(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if not k.startswith("_")}


class CosmosDocumentStore(DocumentStore):
    def __init__(self, endpoint: str, database: str, key: str = "", client_id: str = "", owner: str = "codeguardian"):
        from azure.cosmos.aio import CosmosClient

        self._client = CosmosClient(endpoint, credential=key or _credential(client_id))
        self.owner = owner
        self._db = self._client.get_database_client(database)
        self._containers: dict[str, Any] = {}

    def _c(self, name: str):
        check_owner(self.owner, name)
        if name not in self._containers:
            self._containers[name] = self._db.get_container_client(name)
        return self._containers[name]

    async def ensure_containers(self) -> None:
        """Create database/containers (used by local emulator bootstrap; Bicep creates them in Azure)."""
        from azure.cosmos import PartitionKey

        db = await self._client.create_database_if_not_exists(self._db.id)
        owned = OWNERSHIP.get(self.owner, set()) | PER_SERVICE
        for name, pk in CONTAINERS.items():
            if name not in owned:
                continue
            await db.create_container_if_not_exists(
                id=name, partition_key=PartitionKey(path=f"/{pk}"), default_ttl=CONTAINER_TTL.get(name)
            )

    async def get(self, container, doc_id, partition_key=None):
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        c = self._c(container)
        if partition_key is None and CONTAINERS[container] == "id":
            partition_key = doc_id
        try:
            if partition_key is not None:
                return _clean(await c.read_item(item=doc_id, partition_key=partition_key))
            items = [i async for i in c.query_items("SELECT * FROM c WHERE c.id = @id", parameters=[{"name": "@id", "value": doc_id}])]
            return _clean(items[0]) if items else None
        except CosmosResourceNotFoundError:
            return None

    async def upsert(self, container, doc):
        await self._c(container).upsert_item(json.loads(json.dumps(doc, default=str)))
        return doc

    async def create(self, container, doc):
        from azure.cosmos.exceptions import CosmosResourceExistsError

        try:
            await self._c(container).create_item(json.loads(json.dumps(doc, default=str)))
        except CosmosResourceExistsError as e:
            raise ConflictError(doc["id"]) from e
        return doc

    async def delete(self, container, doc_id, partition_key=None):
        doc = await self.get(container, doc_id, partition_key)
        if doc:
            await self._c(container).delete_item(item=doc_id, partition_key=doc[CONTAINERS[container]])

    async def query(self, container, filters=None, order_by=None, descending=True, limit=50, cursor=None):
        c = self._c(container)
        clauses, params = [], []
        for i, (key, value) in enumerate((filters or {}).items()):
            if not key.replace("_", "").isalnum():
                raise ValueError("invalid filter field")
            if isinstance(value, (list, tuple, set)):
                names = []
                for j, v in enumerate(value):
                    names.append(f"@p{i}_{j}")
                    params.append({"name": f"@p{i}_{j}", "value": v})
                if not names:
                    return Page([], None)
                clauses.append(f"c.{key} IN ({','.join(names)})")
            elif value is None:
                clauses.append(f"(NOT IS_DEFINED(c.{key}) OR IS_NULL(c.{key}))")
            else:
                clauses.append(f"c.{key} = @p{i}")
                params.append({"name": f"@p{i}", "value": value})
        sql = "SELECT * FROM c" + (" WHERE " + " AND ".join(clauses) if clauses else "")  # noqa: S608 - validated field names, bound values
        if order_by:
            if not order_by.replace("_", "").isalnum():
                raise ValueError("invalid order field")
            sql += f" ORDER BY c.{order_by} {'DESC' if descending else 'ASC'}"
        pk_field = CONTAINERS[container]
        kwargs: dict[str, Any] = {"parameters": params, "max_item_count": limit}
        if filters and pk_field in filters and not isinstance(filters[pk_field], (list, tuple, set)):
            kwargs["partition_key"] = filters[pk_field]
        pager = c.query_items(sql, **kwargs).by_page(cursor)
        async for page in pager:
            items = [_clean(i) async for i in page]
            return Page(items, pager.continuation_token)
        return Page([], None)

    async def close(self):
        await self._client.close()


class AzureBlobStore(BlobStore):
    def __init__(self, account_url: str = "", connection_string: str = "", client_id: str = "", owner: str = "codeguardian"):
        from azure.storage.blob.aio import BlobServiceClient

        self.owner = owner
        if connection_string:
            self._svc = BlobServiceClient.from_connection_string(connection_string)
        else:
            self._svc = BlobServiceClient(account_url, credential=_credential(client_id))

    def uri_for(self, container, name):
        check_blob_owner(self.owner, container)
        return self._svc.get_blob_client(container, name).url

    async def put(self, container, name, data, content_type):
        from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
        from azure.storage.blob import ContentSettings

        check_blob_owner(self.owner, container)
        blob = self._svc.get_blob_client(container, name)
        settings = ContentSettings(content_type=content_type)
        try:
            await blob.upload_blob(data, overwrite=True, content_settings=settings)
        except ResourceNotFoundError:  # first write: create the private container (Bicep creates them in Azure)
            try:
                await self._svc.create_container(container)
            except ResourceExistsError:
                pass
            await blob.upload_blob(data, overwrite=True, content_settings=settings)
        return blob.url

    async def check(self) -> str:
        """Readiness: proves the account and credentials work (lists at most one container)."""
        async for _ in self._svc.list_containers(results_per_page=1):
            break
        return f"Azure Blob Storage {self._svc.account_name}"

    def _split(self, uri: str) -> tuple[str, str]:
        path = urlparse(uri).path.lstrip("/")
        # Azurite URLs include the account name as the first path segment
        parts = path.split("/", 2)
        if len(parts) == 3 and parts[0] == self._svc.account_name:
            parts = parts[1:]
        else:
            parts = path.split("/", 1)
        check_blob_owner(self.owner, parts[0])
        return parts[0], parts[1]

    async def get(self, uri):
        container, name = self._split(uri)
        downloader = await self._svc.get_blob_client(container, name).download_blob()
        return await downloader.readall()

    async def exists(self, uri):
        container, name = self._split(uri)
        return await self._svc.get_blob_client(container, name).exists()


class FallbackBlobStore(BlobStore):
    """Writes go to Azure; blobs written before switching to Azure (cg-blob:// URIs) are still read from disk."""

    def __init__(self, primary: AzureBlobStore, legacy: BlobStore):
        self.primary, self.legacy, self.owner = primary, legacy, primary.owner

    def uri_for(self, container, name):
        return self.primary.uri_for(container, name)

    async def put(self, container, name, data, content_type):
        return await self.primary.put(container, name, data, content_type)

    async def get(self, uri):
        return await (self.legacy if uri.startswith("cg-blob://") else self.primary).get(uri)

    async def exists(self, uri):
        return await (self.legacy if uri.startswith("cg-blob://") else self.primary).exists(uri)

    async def check(self) -> str:
        return await self.primary.check()


class ServiceBusJobQueue(JobQueue):
    def __init__(self, queue: str, namespace: str = "", connection_string: str = "", client_id: str = "",
                 max_lock_renewal_seconds: int = 3600):
        from azure.servicebus.aio import AutoLockRenewer, ServiceBusClient

        if connection_string:
            self._client = ServiceBusClient.from_connection_string(connection_string)
        else:
            self._client = ServiceBusClient(namespace, credential=_credential(client_id))
        self._queue = queue
        self._receiver = None
        self._renewer = AutoLockRenewer(max_lock_renewal_duration=max_lock_renewal_seconds)
        self._inflight: dict[str, Any] = {}

    async def send(self, body, session_id=None):
        from azure.servicebus import ServiceBusMessage

        async with self._client.get_queue_sender(self._queue) as sender:
            await sender.send_messages(ServiceBusMessage(json.dumps(body, default=str), content_type="application/json"))

    async def receive(self, wait_seconds=5.0):
        if self._receiver is None:
            self._receiver = self._client.get_queue_receiver(self._queue)
            await self._receiver.__aenter__()
        msgs = await self._receiver.receive_messages(max_message_count=1, max_wait_time=wait_seconds)
        if not msgs:
            return None
        m = msgs[0]
        self._renewer.register(self._receiver, m)
        qm = QueueMessage(str(m.message_id), json.loads(str(m)), m.delivery_count or 1)
        self._inflight[qm.id] = m
        return qm

    async def complete(self, msg):
        await self._receiver.complete_message(self._inflight.pop(msg.id))

    async def abandon(self, msg):
        await self._receiver.abandon_message(self._inflight.pop(msg.id))
