"""Code Validation Agent: deterministic evidence verification, then LLM triage grounded with RAG.

A finding is never accepted on the model's word alone:
  1. the file must exist in the workspace and the line range must be valid;
  2. the reported evidence must match the source at those lines (redacted secrets treated as wildcards);
  3. only then is the LLM asked to triage. A model "false positive" on a CRITICAL/MAJOR finding is
     recorded as *disputed* (still blocking) until a human decides.
"""
from __future__ import annotations

import asyncio
import logging
import re

from codeguardian.a2a_support import AgentFailure, build_agent_app, build_agent_card
from codeguardian.common import metrics
from codeguardian.common.config import get_settings
from codeguardian.llm.adapters import get_llm
from codeguardian.mcp_support import McpToolClient, ToolCallError, root_cause
from codeguardian.rag.pipeline import get_retriever
from codeguardian.schemas.v1 import AgentTask, Finding, Reference, Severity, ValidatedFinding, Verdict

log = logging.getLogger(__name__)
NAME = "validator"
CONTEXT_LINES = 30
BLOCKING = {Severity.CRITICAL, Severity.MAJOR}


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


def evidence_matches(evidence: str, source: str) -> bool:
    """True when the evidence text appears in the source; '****' marks redacted spans (wildcards)."""
    ev, src = _norm(evidence), _norm(source)
    if not ev:
        return False
    pieces = [re.escape(p) for p in re.split(r"\*{4,}(?:REDACTED\*{4,})?", ev) if p]
    if not pieces:
        return False
    return re.search(".*?".join(pieces), src, flags=re.S) is not None


async def verify_evidence(repo: McpToolClient, ws: str, f: Finding) -> tuple[bool, str, str]:
    """Returns (verified, reason, numbered context)."""
    try:
        data = await repo.call("read_file", {"workspace_id": ws, "path": f.file_path,
                                             "start_line": max(1, f.start_line - CONTEXT_LINES),
                                             "end_line": f.end_line + CONTEXT_LINES})
    except ToolCallError as e:
        return False, f"file could not be read: {str(e)[:200]}", ""
    total = data["total_lines"]
    if f.start_line < 1 or f.start_line > total or f.end_line > total:
        return False, f"line range {f.start_line}-{f.end_line} is outside the file ({total} lines)", ""
    context = "\n".join(f"{ln['n']:>5}: {ln['text']}" for ln in data["lines"])
    flagged = "\n".join(ln["text"] for ln in data["lines"] if f.start_line <= ln["n"] <= f.end_line)
    if f.evidence and not evidence_matches(f.evidence, flagged):
        # tolerate small line drift (multi-line statements): search the window
        window = "\n".join(ln["text"] for ln in data["lines"] if abs(ln["n"] - f.start_line) <= 3)
        if not evidence_matches(f.evidence, window):
            return False, "reported evidence does not match the source at the reported lines", context
    return True, "evidence matches source", context


async def validate_one(f: Finding, ws: str, repo: McpToolClient, feedback: dict[str, list[str]],
                       sem: asyncio.Semaphore) -> ValidatedFinding:
    """Bounded concurrency; a failure on one finding never fails the whole batch: the finding stays open
    (UNCERTAIN counts as blocking under the policy), so an infrastructure error can never hide a finding."""
    async with sem:
        try:
            v = await _validate_one(f, ws, repo, feedback)
            metrics.FINDINGS_VALIDATED.labels(v.verdict.value).inc()
            return v
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            metrics.FINDINGS_VALIDATED.labels("validation_unavailable").inc()
            log.warning("validation of %s failed, kept open as UNCERTAIN: %s", f.fingerprint, root_cause(exc))
            return ValidatedFinding(**f.model_dump(), verdict=Verdict.UNCERTAIN, evidence_verified=False,
                                    validation_reasoning=("Automatic validation could not complete "
                                                          f"({root_cause(exc)}). The finding is kept open for review."),
                                    validator_model="unavailable")


async def _validate_one(f: Finding, ws: str, repo: McpToolClient, feedback: dict[str, list[str]]) -> ValidatedFinding:
    llm, retriever = get_llm(), get_retriever()
    verified, reason, context = await verify_evidence(repo, ws, f)
    base = f.model_dump()
    if not verified:
        # Deterministic dismissal: the claimed code is not there. This is safe to auto-dismiss.
        return ValidatedFinding(**base, verdict=Verdict.FALSE_POSITIVE, evidence_verified=False,
                                validation_reasoning=f"Deterministic evidence check failed: {reason}.",
                                validator_model="deterministic")
    refs = await retriever.retrieve(f"{f.title} {f.cwe_id or ''} verify false positive mitigation",
                                    [f.cwe_id] if f.cwe_id else None, k=3)
    triage = await llm.triage(f, context, refs, feedback.get(f.fingerprint, []))
    disputed = triage.verdict == Verdict.FALSE_POSITIVE and f.severity in BLOCKING
    references = list(f.references)
    known = {r.ref_id for r in references}
    references += [Reference(ref_id=r.id, title=r.title, source=r.source, url=r.source_url)
                   for r in refs if r.id in triage.cited_refs and r.id not in known]
    proposed = triage.proposed_severity if triage.proposed_severity and triage.proposed_severity != f.severity else None
    return ValidatedFinding(
        **{**base, "references": references, "confidence": triage.confidence},
        verdict=triage.verdict, evidence_verified=True, disputed=disputed,
        validation_reasoning=triage.reasoning + (" (Disputed by the validator; a human must confirm before this "
                                                 "blocking finding can be dismissed.)" if disputed else ""),
        impact=triage.impact, remediation=triage.remediation or f.suggested_fix, proposed_severity=proposed,
        validator_model=llm.name)


async def handle(task: AgentTask) -> dict:
    if task.operation != "validate":
        raise AgentFailure("unknown_operation", task.operation)
    s = get_settings()
    p = task.payload
    repo = McpToolClient(s.mcp_repository_url, "mcp-repository", NAME)
    findings = [Finding.model_validate(f) for f in p["findings"]]
    feedback: dict[str, list[str]] = p.get("prior_feedback", {})
    sem = asyncio.Semaphore(s.llm_max_concurrency)
    validated = await asyncio.gather(*(validate_one(f, p["workspace_id"], repo, feedback, sem) for f in findings))
    stats = {
        "input": len(findings),
        "evidence_failed": sum(not v.evidence_verified and v.verdict == Verdict.FALSE_POSITIVE for v in validated),
        "validation_unavailable": sum(v.validator_model == "unavailable" for v in validated),
        "true_positive": sum(v.verdict == Verdict.TRUE_POSITIVE for v in validated),
        "false_positive": sum(v.verdict == Verdict.FALSE_POSITIVE and not v.disputed for v in validated),
        "uncertain": sum(v.verdict == Verdict.UNCERTAIN for v in validated),
        "disputed": sum(v.disputed for v in validated),
    }
    return {"validated_findings": [v.model_dump(mode="json") for v in validated], "stats": stats,
            "llm": get_llm().name}


def create_app():
    s = get_settings()
    card = build_agent_card(NAME, "Verifies each candidate finding against the real source code, then triages it with "
                                  "RAG-grounded reasoning to reduce false positives.",
                            s.a2a_validator_url, "validate_findings", "Validate candidate findings.")
    return build_agent_app(NAME, card, handle, allowed_callers={"orchestrator"})
