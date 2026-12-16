"""Orchestrator Agent: the LangGraph workflow shared by FULL and PR scans.

START -> intake -> scan -> validate -> [prepare_review -> human_review] -> generate_report -> validate_report
      -> (PR) pr_gate -> finalize -> END
Any stage failure (retries exhausted, deadline passed, invalid output) -> fail_closed -> END.
fail_closed always records FAILED and, for PRs, publishes a BLOCK decision.
"""
from __future__ import annotations

import asyncio
import logging
import operator
import random
from datetime import datetime, timedelta
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from codeguardian.a2a_support import A2AAgentClient, A2ACallError, make_task
from codeguardian.common import metrics
from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var, scan_id_var
from codeguardian.mcp_support import McpToolClient, ToolCallError
from codeguardian.schemas.v1 import (
    AgentRun,
    AuditEvent,
    Decision,
    Report,
    ScanType,
    StageState,
    TaskStatus,
    ValidatedFinding,
    Verdict,
    WorkflowStatus,
    utcnow,
)
from codeguardian.services.orchestrator import persistence as db

log = logging.getLogger(__name__)
NAME = "orchestrator"
MAX_REPORT_ATTEMPTS = 2
RECURSION_LIMIT = 25


class ScanState(TypedDict, total=False):
    scan_id: str
    correlation_id: str
    repository_id: str
    repository_url: str
    repository_name: str
    branch: str
    commit_sha: str | None
    base_sha: str | None
    scan_type: str
    pr_number: int | None
    pr_author: str | None
    changed_files: list[str] | None
    workspace_id: str | None
    tools: list[dict]
    candidate_findings: list[dict]
    validated_findings: list[dict]
    validation_stats: dict
    report_metadata: dict | None
    report_attempts: int
    report_validation_status: str | None
    report_validation_errors: list[str]
    pr_decision: dict | None
    check_run_id: int | None
    workflow_status: str
    retry_count: dict[str, int]
    error_messages: Annotated[list[str], operator.add]
    failed_stage: str | None
    human_approval_status: str
    deadline: str
    review_paused_at: str | None
    superseded: bool


class StageFailed(Exception):
    pass


def extend_deadline_after_pause(deadline: str, paused_at: str | None, now: datetime) -> str:
    """Time spent waiting for a human reviewer does not count against the scan deadline."""
    if not paused_at:
        return deadline
    paused = max(now - datetime.fromisoformat(paused_at), timedelta(0))
    return (datetime.fromisoformat(deadline) + paused).isoformat()


_AGENT_URLS = {
    "scanner": "a2a_scanner_url", "validator": "a2a_validator_url", "reporter": "a2a_reporter_url",
    "report-validator": "a2a_report_validator_url", "pr-gate": "a2a_pr_gate_url",
}


async def call_agent(state: ScanState, stage: str, agent: str, operation: str, payload: dict, track: bool = True) -> dict:
    """A2A call with bounded retries, exponential backoff, per-task timeout and the overall deadline."""
    s = get_settings()
    client = A2AAgentClient(getattr(s, _AGENT_URLS[agent]), agent, NAME, s.agent_task_timeout_seconds)
    scan_ref = {"id": state["scan_id"], "correlation_id": state["correlation_id"],
                "repository_id": state["repository_id"], "commit_sha": state.get("commit_sha")}
    last_error = "unknown error"
    for attempt in range(1, s.max_retries + 2):
        remaining = (datetime.fromisoformat(state["deadline"]) - utcnow()).total_seconds()
        if remaining <= 0:
            raise StageFailed(f"{stage}: scan deadline exceeded")
        task = make_task(agent, scan_ref, operation, payload, attempt)
        started = utcnow()
        if track:
            await db.set_stage(state["scan_id"], stage, StageState.RUNNING, attempts=attempt)
        try:
            result = await asyncio.wait_for(client.run(task), timeout=min(remaining, s.agent_task_timeout_seconds))
            retryable, error = (result.error.retryable, f"{result.error.code}: {result.error.message}") if result.error else (False, None)
            status = result.status
        except TimeoutError:
            result, retryable, error, status = None, True, f"{agent} timed out", TaskStatus.FAILED
            outcome = "timeout"
        except A2ACallError as e:
            result, retryable, error, status = None, e.retryable, str(e), TaskStatus.FAILED
            outcome = "transport_error" if e.retryable else "protocol_error"
        else:
            outcome = "success" if status == TaskStatus.COMPLETED else "agent_error"
        finished = utcnow()
        metrics.AGENT_CALLS.labels(agent, operation, outcome).inc()
        metrics.AGENT_CALL_DURATION.labels(agent, operation).observe((finished - started).total_seconds())
        await db.record_agent_run(AgentRun(scan_id=state["scan_id"], task_id=task.task_id, agent_name=agent,
                                           operation=operation, status=status, attempt=attempt, started_at=started,
                                           finished_at=finished, duration_ms=int((finished - started).total_seconds() * 1000),
                                           error=error))
        if result is not None and status == TaskStatus.COMPLETED:
            return result.result
        last_error = error or "agent failed"
        log.warning("stage %s attempt %d failed: %s", stage, attempt, last_error)
        if not retryable or attempt > s.max_retries:
            break
        metrics.AGENT_RETRIES.labels(agent, operation).inc()
        await asyncio.sleep(s.retry_backoff_seconds * (2 ** (attempt - 1)) + random.uniform(0, 0.25))  # noqa: S311
    raise StageFailed(f"{stage}: {last_error}")


def _fail(stage: str, e: Exception) -> dict:
    return {"failed_stage": stage, "error_messages": [str(e)[:1000]]}


def _details_url(scan_id: str) -> str | None:
    """GitHub only accepts absolute links; without PUBLIC_APP_URL the check simply has no Details link."""
    base = get_settings().public_app_url.rstrip("/")
    return f"{base}/scans/{scan_id}" if base.startswith(("https://", "http://")) else None


async def _superseded(state: ScanState) -> bool:
    """True when the scan was stopped from outside: superseded by a newer commit, or cancelled by a person."""
    scan = await db.load_scan(state["scan_id"])
    return scan.workflow_status.stopped


# ------------------------------------------------------------------ nodes
async def intake(state: ScanState) -> dict:
    s = get_settings()
    scan = await db.load_scan(state["scan_id"])
    correlation_id_var.set(scan.correlation_id)
    scan_id_var.set(scan.id)
    if scan.workflow_status.stopped:
        return {"superseded": True}
    timeout = s.pr_scan_timeout_seconds if scan.scan_type == ScanType.PR else s.scan_timeout_seconds
    update: dict[str, Any] = {"deadline": (utcnow() + timedelta(seconds=timeout)).isoformat(), "retry_count": {},
                              "report_attempts": 0, "human_approval_status": "NOT_REQUIRED",
                              "workflow_status": WorkflowStatus.RUNNING.value}
    await db.update_scan(scan.id, workflow_status=WorkflowStatus.RUNNING, started_at=utcnow())
    if scan.scan_type == ScanType.PR:
        gh = McpToolClient(s.mcp_github_url, "mcp-github", NAME)
        try:
            pr = await gh.call("get_pull_request", {"repository": scan.repository_name, "number": scan.pr_number})
            files = await gh.call("get_changed_files", {"repository": scan.repository_name, "number": scan.pr_number})
        except ToolCallError as e:
            return _fail("intake", e) | update
        if scan.commit_sha and pr["head_sha"] != scan.commit_sha:
            await db.update_scan(scan.id, workflow_status=WorkflowStatus.SUPERSEDED)
            return {"superseded": True}
        update |= {"commit_sha": pr["head_sha"], "base_sha": pr["base_sha"], "pr_author": pr["author"],
                   "changed_files": [f["path"] for f in files["files"] if f["status"] != "removed"]}
        await db.update_scan(scan.id, commit_sha=pr["head_sha"], base_sha=pr["base_sha"])
        state = {**state, **update}
        if not scan.check_run_id:
            try:
                res = await call_agent(state, "pr_gate", "pr-gate", "open_check", {
                    "repository_name": scan.repository_name, "head_sha": pr["head_sha"], "scan_id": scan.id})
                update["check_run_id"] = res["check_run_id"]
                await db.update_scan(scan.id, check_run_id=res["check_run_id"])
                await db.set_stage(scan.id, "pr_gate", StageState.PENDING)
            except StageFailed as e:
                return _fail("intake", e) | update
    return update


async def scan_node(state: ScanState) -> dict:
    if await _superseded(state):
        return {"superseded": True}
    try:
        res = await call_agent(state, "scan", "scanner", "scan", {
            "repository_url": state["repository_url"], "branch": state.get("branch"), "base_sha": state.get("base_sha"),
            "scan_type": state["scan_type"], "changed_files": state.get("changed_files")})
    except StageFailed as e:
        await db.set_stage(state["scan_id"], "scan", StageState.FAILED, str(e))
        return _fail("scan", e)
    await db.set_stage(state["scan_id"], "scan", StageState.OK)
    await db.update_scan(state["scan_id"], commit_sha=res["commit_sha"])
    return {"workspace_id": res["workspace_id"], "commit_sha": res["commit_sha"], "tools": res["tools"],
            "candidate_findings": res["findings"]}


async def validate_node(state: ScanState) -> dict:
    if await _superseded(state):
        return {"superseded": True}
    fps = sorted({f["fingerprint"] for f in state["candidate_findings"]})
    feedback = await db.prior_feedback(state["repository_id"], fps)
    try:
        res = await call_agent(state, "validate", "validator", "validate", {
            "workspace_id": state["workspace_id"], "findings": state["candidate_findings"], "prior_feedback": feedback})
        validated = [ValidatedFinding.model_validate(v) for v in res["validated_findings"]]
    except (StageFailed, Exception) as e:  # noqa: BLE001 - invalid agent output is a failure
        await db.set_stage(state["scan_id"], "validate", StageState.FAILED, str(e)[:500])
        return _fail("validate", e)
    # Output validation: the validator must return exactly the findings it was given.
    if sorted(v.finding_id for v in validated) != sorted(f["finding_id"] for f in state["candidate_findings"]):
        err = StageFailed("validate: validator returned a different set of findings than it received")
        await db.set_stage(state["scan_id"], "validate", StageState.FAILED, str(err))
        return _fail("validate", err)
    await db.set_stage(state["scan_id"], "validate", StageState.OK)
    disputed = any(v.disputed for v in validated)
    await db.set_stage(state["scan_id"], "human_review", StageState.PENDING if disputed else StageState.SKIPPED)
    return {"validated_findings": [v.model_dump(mode="json") for v in validated], "validation_stats": res["stats"],
            "human_approval_status": "PENDING" if disputed else "NOT_REQUIRED"}


async def prepare_review(state: ScanState) -> dict:
    """Publish the pending state before pausing (separate node: interrupt() re-runs its node on resume)."""
    # Persist the validated findings now so reviewers can inspect the disputed ones in the UI/API.
    await db.store_findings([ValidatedFinding.model_validate(v) for v in state["validated_findings"]],
                            await db.load_scan(state["scan_id"]))
    await db.update_scan(state["scan_id"], workflow_status=WorkflowStatus.AWAITING_APPROVAL)
    await db.set_stage(state["scan_id"], "human_review", StageState.RUNNING)
    if state["scan_type"] == ScanType.PR.value:
        try:
            res = await call_agent(state, "pr_gate", "pr-gate", "decide", {
                **_gate_common(state), "scan_completed": True, "validation_completed": True,
                "report_validation_status": "VALID", "pending_human_review": True,
                "validated_findings": state["validated_findings"]})
            return {"pr_decision": res["review"], "check_run_id": None, "review_paused_at": utcnow().isoformat()}
        except StageFailed as e:
            return _fail("human_review", e)
    return {"review_paused_at": utcnow().isoformat()}


async def human_review(state: ScanState) -> dict:
    disputed = [v for v in state["validated_findings"] if v.get("disputed")]
    answer = interrupt({"scan_id": state["scan_id"], "disputed_finding_ids": [v["finding_id"] for v in disputed]})
    decisions: dict[str, str] = answer.get("decisions", {})
    actor = answer.get("actor", "unknown")
    updated = []
    for raw in state["validated_findings"]:
        v = ValidatedFinding.model_validate(raw)
        d = decisions.get(v.finding_id)
        if v.disputed and d in ("CONFIRM", "DISMISS"):
            v = v.model_copy(update={
                "disputed": False, "human_reviewed": True,
                "verdict": Verdict.TRUE_POSITIVE if d == "CONFIRM" else Verdict.FALSE_POSITIVE,
                "validation_reasoning": v.validation_reasoning + f" Human review by {actor}: {d}. {answer.get('reason', '')}"})
        updated.append(v.model_dump(mode="json"))
    still = sum(1 for v in updated if v.get("disputed"))
    await db.update_scan(state["scan_id"], workflow_status=WorkflowStatus.RUNNING)
    await db.set_stage(state["scan_id"], "human_review", StageState.OK)
    await db.audit(AuditEvent(actor=actor, action="human_review", target_type="scan", target_id=state["scan_id"],
                              reason=answer.get("reason"), after={"decisions": decisions, "still_disputed": still},
                              correlation_id=state["correlation_id"]))
    return {"validated_findings": updated, "human_approval_status": "APPROVED" if not still else "PARTIAL",
            "deadline": extend_deadline_after_pause(state["deadline"], state.get("review_paused_at"), utcnow()),
            "review_paused_at": None}


async def generate_report(state: ScanState) -> dict:
    if await _superseded(state):
        return {"superseded": True}
    attempt = state.get("report_attempts", 0) + 1
    scan = await db.load_scan(state["scan_id"])
    repo = await db.get_repository(state["repository_id"])
    try:
        res = await call_agent(state, "report", "reporter", "generate", {
            "scan": scan.model_dump(mode="json"), "repository": {"owner": repo.get("owner", ""), "name": repo.get("name", "")},
            "validated_findings": state["validated_findings"], "tools": state.get("tools", []), "attempt": attempt})
        report = Report.model_validate(res["report"])
    except (StageFailed, Exception) as e:  # noqa: BLE001
        await db.set_stage(state["scan_id"], "report", StageState.FAILED, str(e)[:500])
        return _fail("report", e) | {"report_attempts": attempt}
    await db.set_stage(state["scan_id"], "report", StageState.OK)
    return {"report_metadata": report.model_dump(mode="json"), "report_attempts": attempt}


async def validate_report(state: ScanState) -> dict:
    try:
        res = await call_agent(state, "report_validation", "report-validator", "validate_report", {
            "report": state["report_metadata"], "validated_findings": state["validated_findings"],
            "workspace_id": state.get("workspace_id")})
        validation = res["validation"]
    except StageFailed as e:
        await db.set_stage(state["scan_id"], "report_validation", StageState.FAILED, str(e))
        return _fail("report_validation", e) | {"report_validation_status": "ERROR"}
    report = await db.set_report_validation(state["report_metadata"]["id"], validation["status"], validation["errors"])
    ok = validation["status"] == "VALID"
    await db.set_stage(state["scan_id"], "report_validation", StageState.OK if ok else StageState.FAILED,
                       None if ok else "; ".join(validation["errors"])[:500])
    out: dict[str, Any] = {"report_validation_status": validation["status"], "report_validation_errors": validation["errors"],
                           "report_metadata": report}
    if ok:
        await db.update_scan(state["scan_id"], report_id=report["id"])
    elif state.get("report_attempts", 1) >= MAX_REPORT_ATTEMPTS:
        out |= _fail("report_validation", StageFailed("report rejected: " + "; ".join(validation["errors"])[:500]))
    return out


def _gate_common(state: ScanState) -> dict:
    return {"repository_name": state["repository_name"], "pr_number": state["pr_number"], "head_sha": state["commit_sha"],
            "check_run_id": state.get("check_run_id"), "changed_files": state.get("changed_files") or [],
            "pr_author": state.get("pr_author"), "details_url": _details_url(state["scan_id"])}


async def pr_gate(state: ScanState) -> dict:
    if await _superseded(state):
        return {"superseded": True}
    try:
        res = await call_agent(state, "pr_gate", "pr-gate", "decide", {
            **_gate_common(state), "scan_completed": True, "validation_completed": True,
            "report_validation_status": state.get("report_validation_status"), "pending_human_review": False,
            "validated_findings": state["validated_findings"]})
    except StageFailed as e:
        await db.set_stage(state["scan_id"], "pr_gate", StageState.FAILED, str(e))
        return _fail("pr_gate", e)
    await db.set_stage(state["scan_id"], "pr_gate", StageState.OK)
    return {"pr_decision": res["review"], "error_messages": res.get("errors", [])}


async def _persist_review(state: ScanState, review: dict | None) -> None:
    if review and review.get("decision") in Decision.__members__:  # bounded label: the Decision enum
        metrics.PR_DECISIONS.labels(review["decision"]).inc()
    if review:
        await db.record_pr_review(review)
        await db.audit(AuditEvent(actor="pr-gate", action="pr_decision", target_type="pull_request",
                                  target_id=f"{state['repository_id']}#{state.get('pr_number')}",
                                  after={"decision": review["decision"], "commit_sha": review["commit_sha"],
                                         "policy_version": review["policy_version"],
                                         "blocking": review["blocking_finding_ids"]},
                                  correlation_id=state["correlation_id"]))


async def finalize(state: ScanState) -> dict:
    scan = await db.load_scan(state["scan_id"])
    repo = await db.get_repository(state["repository_id"])
    findings = [ValidatedFinding.model_validate(v) for v in state["validated_findings"]]
    history_branch = scan.branch if scan.scan_type == ScanType.FULL else repo.get("default_branch", "main")
    findings = await db.apply_history(scan, findings, history_branch)
    await db.store_findings(findings, scan)
    counts = db.severity_counts(findings)
    review = state.get("pr_decision")
    await _persist_review(state, review)
    scan = await db.update_scan(scan.id, workflow_status=WorkflowStatus.COMPLETED, completed_at=utcnow(),
                                counts_by_severity=counts, finding_count=sum(counts.values()),
                                decision=Decision(review["decision"]) if review else None,
                                error_messages=state.get("error_messages", []))
    await db.finish_repository(scan, counts)
    await _cleanup(state)
    return {"workflow_status": WorkflowStatus.COMPLETED.value}


async def fail_closed(state: ScanState) -> dict:
    stage = state.get("failed_stage") or "unknown"
    errors = state.get("error_messages", [])
    log.error("scan failed closed at stage %s: %s", stage, errors[-1:] if errors else "")
    review = None
    if state.get("scan_type") == ScanType.PR.value and state.get("commit_sha"):
        try:
            res = await call_agent({**state, "deadline": (utcnow() + timedelta(minutes=5)).isoformat()}, "pr_gate", "pr-gate",
                                   "decide", {**_gate_common(state),
                                              "scan_completed": stage not in ("intake", "scan"),
                                              "validation_completed": stage not in ("intake", "scan", "validate"),
                                              "report_validation_status": state.get("report_validation_status"),
                                              "validated_findings": None, "stage_errors": errors[-3:]})
            review = res["review"]
        except StageFailed as e:
            # GitHub could not be updated: the required check stays pending/failed, which still blocks the merge.
            errors = [*errors, f"fail-closed publication failed: {e}"]
    await _persist_review(state, review)
    await db.update_scan(state["scan_id"], workflow_status=WorkflowStatus.FAILED, completed_at=utcnow(),
                         error_messages=errors[-20:], decision=Decision.BLOCK if state.get("scan_type") == "PR" else None)
    scan = await db.load_scan(state["scan_id"])
    await db.finish_repository(scan, {})
    await _cleanup(state)
    return {"workflow_status": WorkflowStatus.FAILED.value}


async def finalize_cancelled(state: ScanState) -> None:
    """A person cancelled the scan. Fail closed: a cancelled PR scan publishes a BLOCK check, never a pass.
    The CANCELLED status set by the scan service is kept (the scan service refuses to overwrite it)."""
    scan = await db.load_scan(state["scan_id"])
    state = {**state, "check_run_id": state.get("check_run_id") or scan.check_run_id}  # update the open check, not a new one
    reason = (scan.error_messages or ["cancelled"])[-1]
    review = None
    if scan.scan_type == ScanType.PR and state.get("commit_sha") and state.get("repository_name"):
        try:
            res = await call_agent({**state, "deadline": (utcnow() + timedelta(minutes=5)).isoformat()}, "pr_gate", "pr-gate",
                                   "decide", {**_gate_common(state), "scan_completed": False, "validation_completed": False,
                                              "report_validation_status": None, "validated_findings": None,
                                              "stage_errors": [reason]}, track=False)
            review = res["review"]
        except StageFailed as e:
            log.warning("could not publish the cancelled check for %s: %s", state["scan_id"], e)  # check stays blocking
    else:
        log.info("scan %s cancelled (%s): no PR check to update", state["scan_id"], scan.scan_type)
    await _persist_review(state, review)
    if scan.scan_type == ScanType.PR:
        await db.update_scan(state["scan_id"], decision=Decision.BLOCK)
    await _cleanup(state)


async def _cleanup(state: ScanState) -> None:
    if state.get("workspace_id"):
        try:
            await call_agent({**state, "deadline": (utcnow() + timedelta(minutes=2)).isoformat()}, "cleanup", "scanner",
                             "cleanup", {"workspace_id": state["workspace_id"]}, track=False)
        except StageFailed:
            log.warning("workspace cleanup failed; TTL cleanup will remove it")


# ------------------------------------------------------------------ routing
def _route(next_node: str):
    def route(state: ScanState) -> str:
        if state.get("superseded"):
            return END
        if state.get("failed_stage"):
            return "fail_closed"
        return next_node
    return route


def _after_validate(state: ScanState) -> str:
    r = _route("generate_report")(state)
    if r == "generate_report" and state.get("human_approval_status") == "PENDING":
        return "prepare_review"
    return r


def _after_report_validation(state: ScanState) -> str:
    if state.get("superseded"):
        return END
    if state.get("failed_stage"):
        return "fail_closed"
    if state.get("report_validation_status") == "REJECTED":
        return "generate_report"
    return "pr_gate" if state["scan_type"] == ScanType.PR.value else "finalize"


def build_graph(checkpointer):
    g = StateGraph(ScanState)
    for name, fn in [("intake", intake), ("scan", scan_node), ("validate", validate_node),
                     ("prepare_review", prepare_review), ("human_review", human_review),
                     ("generate_report", generate_report), ("validate_report", validate_report), ("pr_gate", pr_gate),
                     ("finalize", finalize), ("fail_closed", fail_closed)]:
        g.add_node(name, fn)
    g.add_edge(START, "intake")
    g.add_conditional_edges("intake", _route("scan"), ["scan", "fail_closed", END])
    g.add_conditional_edges("scan", _route("validate"), ["validate", "fail_closed", END])
    g.add_conditional_edges("validate", _after_validate, ["generate_report", "prepare_review", "fail_closed", END])
    g.add_conditional_edges("prepare_review", _route("human_review"), ["human_review", "fail_closed", END])
    g.add_edge("human_review", "generate_report")
    g.add_conditional_edges("generate_report", _route("validate_report"), ["validate_report", "fail_closed", END])
    g.add_conditional_edges("validate_report", _after_report_validation,
                            ["generate_report", "pr_gate", "finalize", "fail_closed", END])
    g.add_conditional_edges("pr_gate", _route("finalize"), ["finalize", "fail_closed", END])
    g.add_edge("finalize", END)
    g.add_edge("fail_closed", END)
    return g.compile(checkpointer=checkpointer)


def initial_state(scan: dict) -> ScanState:
    return ScanState(scan_id=scan["id"], correlation_id=scan["correlation_id"], repository_id=scan["repository_id"],
                     repository_url=scan["repository_url"], repository_name=scan["repository_name"], branch=scan["branch"],
                     commit_sha=scan.get("commit_sha"), base_sha=scan.get("base_sha"), scan_type=scan["scan_type"],
                     pr_number=scan.get("pr_number"), changed_files=None, candidate_findings=[], validated_findings=[],
                     error_messages=[], failed_stage=None, superseded=False, check_run_id=scan.get("check_run_id"),
                     deadline=(utcnow() + timedelta(hours=1)).isoformat())
