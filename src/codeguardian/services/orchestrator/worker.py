"""Orchestrator worker: consumes scan jobs from the queue and drives the LangGraph workflow."""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Depends
from langgraph.types import Command

from codeguardian.common import metrics
from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var, scan_id_var
from codeguardian.schemas.v1 import Event, EventType, WorkflowStatus, utcnow
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.http import PageOut, current_user, page_params
from codeguardian.services.orchestrator import persistence as db
from codeguardian.services.orchestrator.checkpoint import BlobCheckpointSaver
from codeguardian.services.orchestrator.graph import (
    RECURSION_LIMIT,
    build_graph,
    fail_closed,
    finalize_cancelled,
    initial_state,
)
from codeguardian.storage import get_blob_store, get_store

log = logging.getLogger(__name__)
CANCEL_POLL_SECONDS = 3.0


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
        metrics.SCANS_ACTIVE.inc()
        try:
            cancelled = await self._run_until_done_or_cancelled(scan_id, inputs, config, budget)
            if cancelled or (await db.load_scan(scan_id)).workflow_status == WorkflowStatus.CANCELLED:
                state = (await self.graph.aget_state(config)).values or initial_state(scan.model_dump(mode="json"))
                await finalize_cancelled(state)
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
            metrics.SCANS_ACTIVE.dec()
        final = await db.load_scan(scan_id)
        _record_finished(final)
        if final.workflow_status.terminal:
            await self.saver.forget(scan_id)
        self.processed += 1
        return final.workflow_status.value

    async def _run_until_done_or_cancelled(self, scan_id: str, inputs, config, budget: float) -> bool:
        """Runs the graph, checking every few seconds whether a person cancelled the scan. On cancel the in-flight
        step (even a long agent call) is abandoned at once. Returns True when it was cancelled."""
        task = asyncio.create_task(self.graph.ainvoke(inputs, config))
        loop = asyncio.get_running_loop()
        ends = loop.time() + budget
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=min(CANCEL_POLL_SECONDS, max(0.0, ends - loop.time())))
                if done:
                    task.result()  # re-raise graph errors
                    return False
                if loop.time() >= ends:
                    raise TimeoutError
                try:
                    status = (await db.load_scan(scan_id)).workflow_status
                except Exception:  # noqa: BLE001 - a status check failing must not stop the scan
                    log.debug("cancel check for %s failed; will retry", scan_id, exc_info=True)
                    continue
                if status == WorkflowStatus.CANCELLED:
                    log.info("scan %s cancelled; stopping its workflow", scan_id)
                    return True
        finally:
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                except Exception:  # noqa: BLE001 - the abandoned step's own error no longer matters
                    log.debug("abandoned step of %s ended with an error", scan_id, exc_info=True)

    async def cancel_paused(self, scan_id: str) -> None:
        """A scan cancelled while it was not running here (queued, or paused for human review)."""
        if self.current == scan_id:
            return  # the running loop notices within seconds
        config = self._config(scan_id)
        snapshot = await self.graph.aget_state(config)
        log.info("scan %s cancelled while not running (checkpoint %s)", scan_id, "found" if snapshot and snapshot.values else "none")
        if snapshot and snapshot.values:
            await finalize_cancelled(snapshot.values)
            await self.saver.forget(scan_id)
            _record_finished(await db.load_scan(scan_id))

    async def handle_event(self, event: Event) -> None:
        if event.event_type == EventType.SCAN_REQUESTED:
            await self.run_scan(event.data["scan_id"])
        elif event.event_type == EventType.SCAN_RESUME_REQUESTED:
            await self.resume(event.data["scan_id"], event.data["answer"])
        elif event.event_type == EventType.SCAN_CANCELLED:
            await self.cancel_paused(event.data["scan_id"])
        else:
            log.error("unexpected event %s", event.event_type)


router = APIRouter(prefix="/api/v1", tags=["agents"])


_RECORDED: dict[tuple[str, str], None] = {}  # (scan id, status) already counted; bounded, insertion-ordered


def _record_finished(scan) -> None:
    """Counts the state a workflow run ended in (terminal, or paused for human review), once per scan and state:
    a cancelled scan can be finalised both by its running loop and by the scan.cancelled event."""
    status = scan.workflow_status.value
    if (scan.id, status) in _RECORDED:
        return
    _RECORDED[(scan.id, status)] = None
    while len(_RECORDED) > 5000:
        _RECORDED.pop(next(iter(_RECORDED)))
    scan_type = str(getattr(scan.scan_type, "value", scan.scan_type))
    metrics.SCANS_FINISHED.labels(scan_type, status).inc()
    if scan.workflow_status.terminal and scan.started_at and scan.completed_at:
        metrics.SCAN_DURATION.labels(scan_type, status).observe(
            max(0.0, (scan.completed_at - scan.started_at).total_seconds()))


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
