"""Storage ports. Adapters: SQLite (local, labelled) and Azure (Cosmos DB, Blob Storage, Service Bus)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

# container name -> partition key field (mirrors the Cosmos DB design in docs/architecture.md)
CONTAINERS: dict[str, str] = {
    "repositories": "id",
    "scans": "repository_id",
    "findings": "scan_id",
    "finding_history": "repository_id",
    "pr_reviews": "repository_id",
    "feedback": "repository_id",
    "audit_events": "target_id",
    "agent_runs": "scan_id",
    "webhook_deliveries": "id",
    "reports": "scan_id",
    "github_mock": "id",  # local mock GitHub state only (never used in azure mode)
    "role_mappings": "id",
    "feedback_hints": "repository_id",
    "processed_events": "id",  # consumer idempotency (every service has its own)
    "outbox": "id",  # transactional outbox (every service has its own)
}

# Database-per-service: each service may only touch the containers it owns. The legacy owner
# "codeguardian" (single shared database, used before the microservice split and by low-level tests)
# may touch everything.
PER_SERVICE = {"processed_events", "outbox"}
OWNERSHIP: dict[str, set[str]] = {
    "auth": {"role_mappings"},
    "repository": {"repositories"},
    "scan": {"scans"},
    "findings": {"findings", "feedback"},
    "memory": {"finding_history", "audit_events", "feedback_hints"},
    "reporting": {"reports"},
    "github-integration": {"webhook_deliveries", "pr_reviews"},
    "orchestrator": {"agent_runs"},
    "mcp-github": {"github_mock"},
    "codeguardian": set(CONTAINERS),
}


BLOB_OWNERSHIP: dict[str, set[str]] = {
    "reporting": {"reports", "artifacts"},
    "orchestrator": {"checkpoints"},
    "codeguardian": {"reports", "artifacts", "checkpoints"},
}


def check_blob_owner(owner: str, container: str) -> None:
    if container not in BLOB_OWNERSHIP.get(owner, set()):
        raise OwnershipError(f"service '{owner}' does not own blob container '{container}'")


class OwnershipError(PermissionError):
    """A service tried to access another service's data (database-per-service violation)."""


def check_owner(owner: str, container: str) -> None:
    if container not in CONTAINERS:
        raise ValueError(f"unknown container {container}")
    if container in PER_SERVICE:
        return
    if container not in OWNERSHIP.get(owner, set()):
        raise OwnershipError(f"service '{owner}' does not own container '{container}'")

# TTLs (seconds) for containers that should expire automatically
CONTAINER_TTL: dict[str, int] = {"webhook_deliveries": 7 * 86400, "agent_runs": 30 * 86400, "processed_events": 14 * 86400}


class ConflictError(Exception):
    """Raised when creating a document whose id already exists."""


class NotFoundError(Exception):
    pass


@dataclass
class Page:
    items: list[dict[str, Any]]
    next_cursor: str | None


class DocumentStore(ABC):
    """Minimal document-store port used through repository functions.

    Filters are equality matches on top-level fields; a list value means IN.
    """

    @abstractmethod
    async def get(self, container: str, doc_id: str, partition_key: str | None = None) -> dict | None: ...

    @abstractmethod
    async def upsert(self, container: str, doc: dict) -> dict: ...

    @abstractmethod
    async def create(self, container: str, doc: dict) -> dict:
        """Insert; raise ConflictError if the id exists (used for idempotency / dedupe)."""

    @abstractmethod
    async def delete(self, container: str, doc_id: str, partition_key: str | None = None) -> None: ...

    @abstractmethod
    async def query(
        self,
        container: str,
        filters: dict[str, Any] | None = None,
        order_by: str | None = None,
        descending: bool = True,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Page: ...

    async def query_all(self, container: str, filters: dict[str, Any] | None = None, order_by: str | None = None,
                        descending: bool = True, max_items: int = 10000) -> list[dict]:
        out: list[dict] = []
        cursor = None
        while True:
            page = await self.query(container, filters, order_by, descending, limit=min(500, max_items), cursor=cursor)
            out.extend(page.items)
            if not page.next_cursor or len(out) >= max_items:
                return out[:max_items]
            cursor = page.next_cursor

    async def close(self) -> None:  # pragma: no cover - optional
        return None


class BlobStore(ABC):
    @abstractmethod
    async def put(self, container: str, name: str, data: bytes, content_type: str) -> str:
        """Store bytes; return a blob URI (cg-blob://container/name or https URL)."""

    @abstractmethod
    async def get(self, uri: str) -> bytes: ...

    @abstractmethod
    async def exists(self, uri: str) -> bool: ...

    @abstractmethod
    def uri_for(self, container: str, name: str) -> str: ...


@dataclass
class QueueMessage:
    id: str
    body: dict[str, Any]
    delivery_count: int


class JobQueue(ABC):
    @abstractmethod
    async def send(self, body: dict[str, Any], session_id: str | None = None) -> None: ...

    @abstractmethod
    async def receive(self, wait_seconds: float = 5.0) -> QueueMessage | None: ...

    @abstractmethod
    async def complete(self, msg: QueueMessage) -> None: ...

    @abstractmethod
    async def abandon(self, msg: QueueMessage) -> None:
        """Return the message to the queue (dead-letters after max deliveries)."""
