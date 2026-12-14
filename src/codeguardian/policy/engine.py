"""Deterministic PR security policy. Pure functions: no I/O beyond loading the YAML, no LLM."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from codeguardian.schemas.v1 import Decision, Severity, ValidatedFinding, Verdict


class OverridePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed_roles: list[str]
    reason_min_length: int = 20
    self_approval_allowed: bool = False


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_version: str
    severity_actions: dict[Severity, str]
    fail_closed: list[str]
    warning_conclusion: str = "neutral"
    count_uncertain_as_blocking: bool = True
    override: OverridePolicy


def load_policy(path: Path) -> Policy:
    policy = Policy.model_validate(yaml.safe_load(path.read_text()))
    if set(policy.severity_actions) != set(Severity):
        raise ValueError("policy must define an action for every severity")
    if not set(policy.severity_actions.values()) <= {"BLOCK", "WARN", "PASS"}:
        raise ValueError("severity actions must be BLOCK, WARN or PASS")
    return policy


@dataclass
class GateInputs:
    """Everything the gate needs. Missing data is represented explicitly and fails closed."""

    scan_completed: bool
    validation_completed: bool
    report_validation_status: str | None  # VALID | REJECTED | ERROR | None
    findings: list[ValidatedFinding] | None
    pending_human_review: bool = False
    stage_errors: list[str] = field(default_factory=list)


@dataclass
class GateDecision:
    decision: Decision
    conclusion: str  # GitHub check conclusion
    reasons: list[str]
    blocking_finding_ids: list[str]
    warning_finding_ids: list[str]
    policy_version: str


def _blocking_candidate(f: ValidatedFinding, policy: Policy) -> bool:
    if not f.counts_as_open:
        return False
    if f.verdict == Verdict.UNCERTAIN and not policy.count_uncertain_as_blocking and not f.disputed:
        return False
    return True


def evaluate(policy: Policy, inputs: GateInputs) -> GateDecision:
    reasons: list[str] = []
    failed: list[str] = []
    if not inputs.scan_completed:
        failed.append("scan_incomplete")
    if not inputs.validation_completed:
        failed.append("validation_failed")
    if inputs.report_validation_status != "VALID":
        failed.append("report_invalid")
    if inputs.findings is None:
        failed.append("required_result_missing")
    # Fail closed even if someone removes a condition from the YAML: missing data can never pass.
    if failed:
        reasons += [f"fail-closed: {c}" for c in failed] + [f"stage error: {e}" for e in inputs.stage_errors]
        return GateDecision(Decision.BLOCK, "failure", reasons, [], [], policy.policy_version)

    findings = inputs.findings or []
    blocking, warnings = [], []
    for f in findings:
        if not _blocking_candidate(f, policy):
            continue
        action = policy.severity_actions[f.severity]
        if action == "BLOCK":
            blocking.append(f)
        elif action == "WARN":
            warnings.append(f)

    disputed_blocking = [f for f in blocking if f.disputed]
    if inputs.pending_human_review or (disputed_blocking and "disputed_blocking_finding_unresolved" in policy.fail_closed):
        reasons.append(f"{len(disputed_blocking)} blocking finding(s) disputed by the validator await human review")
        return GateDecision(Decision.PENDING_REVIEW, "action_required", reasons, [f.finding_id for f in blocking],
                            [f.finding_id for f in warnings], policy.policy_version)
    if blocking:
        sev = sorted({f.severity.value for f in blocking}, key=lambda s: -Severity(s).rank)
        reasons.append(f"{len(blocking)} blocking finding(s): {', '.join(sev)}")
        return GateDecision(Decision.BLOCK, "failure", reasons, [f.finding_id for f in blocking],
                            [f.finding_id for f in warnings], policy.policy_version)
    if warnings:
        reasons.append(f"{len(warnings)} minor finding(s); passing with warning")
        return GateDecision(Decision.APPROVE_WITH_WARNING, policy.warning_conclusion, reasons, [],
                            [f.finding_id for f in warnings], policy.policy_version)
    return GateDecision(Decision.APPROVE, "success", ["no blocking findings"], [], [], policy.policy_version)


class OverrideError(Exception):
    pass


def check_override(policy: Policy, actor: str, actor_roles: set[str], reason: str, pr_author: str | None) -> None:
    if not actor_roles & set(policy.override.allowed_roles):
        raise OverrideError("actor is not authorised to override the security gate")
    if len((reason or "").strip()) < policy.override.reason_min_length:
        raise OverrideError(f"override reason must be at least {policy.override.reason_min_length} characters")
    if not policy.override.self_approval_allowed and pr_author and actor.lower() == pr_author.lower():
        raise OverrideError("the PR author cannot override their own pull request")


CONCLUSION_FOR_DECISION = {
    Decision.APPROVE: "success",
    Decision.BLOCK: "failure",
    Decision.PENDING_REVIEW: "action_required",
}
