"""Audit events are published to the bus; the Memory service owns the audit trail."""
from __future__ import annotations

from typing import Any

from codeguardian.bus import publish_event
from codeguardian.common.logging import correlation_id_var
from codeguardian.schemas.v1 import AuditEvent, EventType


async def emit_audit(actor: str, action: str, target_type: str, target_id: str, reason: str | None = None,
                     before: dict[str, Any] | None = None, after: dict[str, Any] | None = None) -> None:
    ev = AuditEvent(actor=actor, action=action, target_type=target_type, target_id=target_id, reason=reason,
                    before=before, after=after, correlation_id=correlation_id_var.get())
    await publish_event(EventType.AUDIT_RECORDED, ev.model_dump(mode="json"), subject=target_id)
