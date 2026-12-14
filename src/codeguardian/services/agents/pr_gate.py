"""PR Gate Agent: applies the deterministic policy and publishes the GitHub check run, comments and review."""
from __future__ import annotations

import logging

from codeguardian.a2a_support import AgentFailure, build_agent_app, build_agent_card
from codeguardian.common.config import get_settings
from codeguardian.mcp_support import McpToolClient, ToolCallError
from codeguardian.policy.engine import GateDecision, GateInputs, evaluate, load_policy
from codeguardian.schemas.v1 import (
    AgentTask,
    Decision,
    OverrideRecord,
    PullRequestReview,
    Severity,
    ValidatedFinding,
)

log = logging.getLogger(__name__)
NAME = "pr-gate"
MAX_INLINE_COMMENTS = 20
LEVEL = {Severity.CRITICAL: "failure", Severity.MAJOR: "failure", Severity.MINOR: "warning",
         Severity.INFORMATIONAL: "notice"}
TITLES = {Decision.APPROVE: "Passed: no blocking security findings",
          Decision.APPROVE_WITH_WARNING: "Passed with warnings",
          Decision.BLOCK: "Blocked by CodeGuardian security policy",
          Decision.PENDING_REVIEW: "Blocked: disputed findings need security review"}


def _gh() -> McpToolClient:
    return McpToolClient(get_settings().mcp_github_url, "mcp-github", NAME)


def _summary(decision: GateDecision | None, findings: list[ValidatedFinding], details_url: str | None,
             override: OverrideRecord | None = None) -> tuple[str, str]:
    lines = []
    if override:
        lines.append(f"**Overridden to {override.decision.value}** by `{override.actor}`: {override.reason}\n")
    if decision:
        lines.append("**Policy result:** " + "; ".join(decision.reasons))
        lines.append(f"\nPolicy version `{decision.policy_version}`.")
    open_f = [f for f in findings if f.counts_as_open]
    if open_f:
        lines.append("\n| Severity | Finding | Location |\n|---|---|---|")
        for f in sorted(open_f, key=lambda x: -x.severity.rank)[:50]:
            lines.append(f"| {f.severity.value}{' (disputed)' if f.disputed else ''} | {f.title} | "
                         f"`{f.file_path}:{f.start_line}` |")
    if details_url:
        lines.append(f"\nFull report: {details_url}")
    text = ("Suggested fixes are recommendations only; CodeGuardian never pushes changes. A failing check blocks "
            "merges only when this check is configured as required in branch protection.")
    return "\n".join(lines)[:60000], text


def _annotations(findings: list[ValidatedFinding]) -> list[dict]:
    out = []
    for f in sorted((x for x in findings if x.counts_as_open), key=lambda x: -x.severity.rank)[:50]:
        out.append({"path": f.file_path, "start_line": max(1, f.start_line), "end_line": max(1, f.end_line),
                    "annotation_level": LEVEL[f.severity], "title": f"[{f.severity.value}] {f.title}"[:255],
                    "message": (f.explanation or f.description)[:1000] + (f"\nFix: {f.remediation[:500]}" if f.remediation else "")})
    return out


async def _open_check(p: dict) -> dict:
    run = await _gh().call("create_check_run", {"repository": p["repository_name"], "head_sha": p["head_sha"],
                                                "external_id": p["scan_id"], "details_url": p.get("details_url")})
    await _gh().call("update_check_run", {"repository": p["repository_name"], "check_run_id": run["id"],
                                          "status": "in_progress", "title": "CodeGuardian scan in progress",
                                          "summary": "Scanning changed files. The check stays pending until every stage "
                                                     "completes."})
    return {"check_run_id": run["id"]}


async def _decide(task: AgentTask, p: dict) -> dict:
    policy = load_policy(get_settings().pr_policy_file)
    findings = None if p.get("validated_findings") is None else [ValidatedFinding.model_validate(f) for f in p["validated_findings"]]
    inputs = GateInputs(scan_completed=bool(p.get("scan_completed")), validation_completed=bool(p.get("validation_completed")),
                        report_validation_status=p.get("report_validation_status"), findings=findings,
                        pending_human_review=bool(p.get("pending_human_review")), stage_errors=p.get("stage_errors", []))
    decision = evaluate(policy, inputs)
    repo, number, sha = p["repository_name"], p["pr_number"], p["head_sha"]
    gh = _gh()
    check_id = p.get("check_run_id")
    published, errors = True, []
    try:
        if not check_id:
            check_id = (await gh.call("create_check_run", {"repository": repo, "head_sha": sha,
                                                           "external_id": task.scan_id}))["id"]
        summary, text = _summary(decision, findings or [], p.get("details_url"))
        await gh.call("update_check_run", {"repository": repo, "check_run_id": check_id, "status": "completed",
                                           "conclusion": decision.conclusion, "title": TITLES[decision.decision],
                                           "summary": summary, "text": text, "annotations": _annotations(findings or [])})
        changed = set(p.get("changed_files") or [])
        commented = 0
        for f in sorted(findings or [], key=lambda x: -x.severity.rank):
            if commented >= MAX_INLINE_COMMENTS or not f.counts_as_open or f.severity.rank < 2 or f.file_path not in changed:
                continue
            body = (f"**CodeGuardian [{f.severity.value}] {f.title}** ({f.cwe_id or f.category})\n\n{f.explanation}\n\n"
                    + (f"**Suggested fix (recommendation):**\n```\n{f.remediation[:1500]}\n```" if f.remediation else ""))
            try:
                await gh.call("add_review_comment", {"repository": repo, "number": number, "commit_sha": sha,
                                                     "path": f.file_path, "line": f.start_line, "body": body})
                commented += 1
            except ToolCallError as e:  # e.g. line not part of the diff; annotation still shows it
                errors.append(f"inline comment skipped for {f.file_path}:{f.start_line}: {str(e)[:120]}")
        event = "REQUEST_CHANGES" if decision.decision in (Decision.BLOCK, Decision.PENDING_REVIEW) else "COMMENT"
        await gh.call("submit_review", {"repository": repo, "number": number, "commit_sha": sha, "event": event,
                                        "body": f"CodeGuardian: {TITLES[decision.decision]}.\n\n" + "; ".join(decision.reasons)})
    except ToolCallError as e:
        published = False
        errors.append(f"publishing to GitHub failed: {str(e)[:300]}")
    review = PullRequestReview(repository_id=task.repository_id, repository_name=repo, pr_number=number, commit_sha=sha,
                               scan_id=task.scan_id, decision=decision.decision, reasons=decision.reasons,
                               blocking_finding_ids=decision.blocking_finding_ids,
                               warning_finding_ids=decision.warning_finding_ids, policy_version=decision.policy_version,
                               check_run_id=check_id, check_conclusion=decision.conclusion if published else None,
                               pr_author=p.get("pr_author"))
    if not published and decision.decision != Decision.BLOCK:
        # never report a pass we could not publish; the missing required check keeps the PR blocked on GitHub
        log.error("GitHub publication failed; decision recorded but check not updated")
    return {"review": review.model_dump(mode="json"), "published": published, "errors": errors}


async def _override(p: dict) -> dict:
    review = PullRequestReview.model_validate(p["review"])
    override = OverrideRecord.model_validate(p["override"])
    findings = [ValidatedFinding.model_validate(f) for f in p.get("validated_findings", [])]
    conclusion = {"APPROVE": "success", "APPROVE_WITH_WARNING": "neutral", "BLOCK": "failure"}[override.decision.value]
    gh = _gh()
    check = await gh.call("create_check_run", {"repository": review.repository_name, "head_sha": review.commit_sha,
                                               "external_id": review.scan_id})
    summary, text = _summary(None, findings, p.get("details_url"), override)
    await gh.call("update_check_run", {"repository": review.repository_name, "check_run_id": check["id"],
                                       "status": "completed", "conclusion": conclusion,
                                       "title": f"Security gate overridden: {override.decision.value}", "summary": summary,
                                       "text": text})
    updated = review.model_copy(update={"decision": override.decision, "override": override, "check_run_id": check["id"],
                                        "check_conclusion": conclusion})
    return {"review": updated.model_dump(mode="json")}


async def handle(task: AgentTask) -> dict:
    p = task.payload
    if task.operation == "open_check":
        return await _open_check(p)
    if task.operation == "decide":
        return await _decide(task, p)
    if task.operation == "override":
        return await _override(p)
    raise AgentFailure("unknown_operation", task.operation)


def create_app():
    s = get_settings()
    card = build_agent_card(NAME, "Applies the deterministic PR security policy and publishes GitHub check runs, inline "
                                  "comments and reviews. The LLM never makes the merge decision.",
                            s.a2a_pr_gate_url, "pr_gate", "Open a check, decide APPROVE/BLOCK, or apply an override.")
    return build_agent_app(NAME, card, handle, allowed_callers={"orchestrator", "github-integration"})
