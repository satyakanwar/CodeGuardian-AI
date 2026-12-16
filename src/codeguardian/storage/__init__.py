"""Adapter factory: picks local (labelled dev) or Azure implementations from settings."""
from __future__ import annotations

import logging
from functools import lru_cache

from codeguardian.common.config import get_settings
from codeguardian.storage.base import (  # noqa: F401
    OWNERSHIP,
    BlobStore,
    ConflictError,
    DocumentStore,
    JobQueue,
    NotFoundError,
    OwnershipError,
    Page,
)

log = logging.getLogger(__name__)


def get_store(owner: str | None = None) -> DocumentStore:
    """The calling service's own database (database-per-service).

    owner defaults to DB_OWNER (set per service); "codeguardian" is the legacy shared database.
    Local: DATA_DIR/db/<owner>.db. Azure: Cosmos DB database "<COSMOS_DATABASE>-<owner>".
    """
    return _store(owner or get_settings().db_owner)


@lru_cache
def _store(owner: str) -> DocumentStore:
    s = get_settings()
    if s.adapter_mode == "azure":
        from codeguardian.storage.azure import CosmosDocumentStore

        database = s.cosmos_database if owner == "codeguardian" else f"{s.cosmos_database}-{owner}"
        return CosmosDocumentStore(s.cosmos_endpoint, database, s.cosmos_key, s.azure_client_id, owner=owner)
    from codeguardian.storage.local import SqliteDocumentStore

    path = s.sqlite_path if owner == "codeguardian" else s.data_dir / "db" / f"{owner}.db"
    log.info("Using LOCAL SQLite document store (development adapter) for %s: %s", owner, path)
    return SqliteDocumentStore(path, owner=owner)


def get_blob_store(owner: str | None = None) -> BlobStore:
    return _blobs(owner or get_settings().db_owner)


def blob_mode() -> str:
    s = get_settings()
    return s.blob_mode or s.adapter_mode


@lru_cache
def _blobs(owner: str) -> BlobStore:
    s = get_settings()
    from codeguardian.storage.local import LocalBlobStore

    if blob_mode() == "azure":
        from codeguardian.storage.azure import AzureBlobStore, FallbackBlobStore

        azure = AzureBlobStore(s.azure_storage_account_url, s.azure_storage_connection_string, s.azure_client_id, owner)
        # files written before the switch (cg-blob://...) stay readable from disk
        return FallbackBlobStore(azure, LocalBlobStore(s.blob_dir, owner))
    return LocalBlobStore(s.blob_dir, owner)


@lru_cache
def get_queue() -> JobQueue:
    s = get_settings()
    if s.adapter_mode == "azure":
        from codeguardian.storage.azure import ServiceBusJobQueue

        return ServiceBusJobQueue(s.servicebus_scan_queue, s.servicebus_namespace, s.servicebus_connection_string,
                                  s.azure_client_id)
    from codeguardian.storage.local import SqliteJobQueue

    return SqliteJobQueue(s.sqlite_path, s.servicebus_scan_queue)


def reset_adapters() -> None:
    _store.cache_clear()
    _blobs.cache_clear()
    get_queue.cache_clear()
