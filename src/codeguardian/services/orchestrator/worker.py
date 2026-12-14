"""Orchestrator worker: consumes scan jobs from the queue and drives the LangGraph workflow."""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Depends
from langgraph.types import Command

from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var, scan_id_var
from codeguardian.schemas.v1 import Event, EventType, WorkflowStatus, utcnow
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.http import PageOut, current_user, page_params
from codeguardian.services.orchestrator import persistence as db
from codeguardian.services.orchestrator.checkpoint import BlobCheckpointSaver
from codeguardian.services.orchestrator.graph import RECURSION_LIMIT, build_graph, fail_closed, initial_state
from codeguardian.storage import get_blob_store, get_store

log = logging.getLogger(__name__)


class Orchestrator:
    def __init__(self):
        self.saver = BlobCheckpointSaver(get_blob_store())
        self.graph = build_graph(self.saver)
        self.current: str | None = None
        self.processed = 0

    def _config(self, scan_id: str) -> dict:
        return {"configurable": {"thread_id": scan_id}, "recursion_limit": RECURSION_LIMIT}

    async def run_scan(self, scan_id: str) -> str:
        scan = (await db.load_scan(scan_id)).model_dump(mode="json")
        if WorkflowStatus(scan["workflow_status"]).terminal:
            return scan["workflow_status"]
        config = self._config(scan_id)
        snapshot = await self.graph.aget_state(config)
        # A redelivered message resumes from the last checkpoint instead of starting over.
        inputs = None if snapshot and snapshot.next else initial_state(scan)
        return await self._drive(scan_id, inputs, config)

    async def resume(self, scan_id: str, answer: dict) -> str:
        return await self._drive(scan_id, Command(resume=answer), self._config(scan_id))

    async def _drive(self, scan_id: str, inputs, config) -> str:
        s = get_settings()
        scan = await db.load_scan(scan_id)
        correlation_id_var.set(scan.correlation_id)
        scan_id_var.set(scan_id)
        budget = (s.pr_scan_timeout_seconds if scan.scan_type == "PR" else s.scan_timeout_seconds) + 120
        self.current = scan_id
        try:
            await asyncio.wait_for(self.graph.ainvoke(inputs, config), timeout=budget)
        except TimeoutError:
            log.error("scan %s exceeded its execution budget", scan_id)
            state = (await self.graph.aget_state(config)).values
            await fail_closed({**state, "failed_stage": "timeout",
                               "error_messages": [*state.get("error_messages", []), "execution budget exceeded"]})
        except Exception as e:  # noqa: BLE001 - never leave a scan RUNNING
            log.exception("orchestration crashed for %s", scan_id)
            state = (await self.graph.aget_state(config)).values or initial_state(scan.model_dump(mode="json"))
            await fail_closed({**state, "failed_stage": "orchestrator",
                               "error_messages": [*state.get("error_messages", []), f"orchestrator error: {type(e).__name__}"]})
        finally:
            self.current = None
        final = await db.load_scan(scan_id)
        if final.workflow_status.terminal:
            await self.saver.forget(scan_id)
        self.processed += 1
        return final.workflow_status.value

    async def handle_event(self, event: Event) -> None:
        if event.event_type == EventType.SCAN_REQUESTED:
            await self.run_scan(event.data["scan_id"])
        elif event.event_type == EventType.SCAN_RESUME_REQUESTED:
            await self.resume(event.data["scan_id"], event.data["answer"])
        else:
            log.error("unexpected event %s", event.event_type)


router = APIRouter(prefix="/api/v1", tags=["agents"])


@router.get("/agents/runs", response_model=PageOut, summary="Agent task executions (monitoring)")
async def agent_runs(scan_id: str | None = None, page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("agent_runs", {"scan_id": scan_id} if scan_id else None, order_by="started_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


def create_app():
    """LangGraph orchestrator as a microservice: consumes scan.requested / scan.resume_requested from the bus,
    owns agent_runs (monitoring) and its checkpoints, and exposes agent-run history."""
    orch = Orchestrator()

    async def worker_status():
        return True, f"processed={orch.processed} current={orch.current} at {utcnow().isoformat()}"

    return create_service_app("orchestrator", [router], allowed_callers={"gateway"}, consumer=orch.handle_event,
                              description="LangGraph workflow orchestration over A2A agents.", ready_checks=[worker_status])
