"""Shared, versioned data contracts (schema v1).

Every agent, MCP tool and API exchanges these models. They are strict: unknown fields are
rejected, so a malformed or hallucinated payload fails validation instead of flowing through.
"""
from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0"


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:20]}"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- enums
class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    MAJOR = "MAJOR"
    MINOR = "MINOR"
    INFORMATIONAL = "INFORMATIONAL"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "MAJOR": 3, "MINOR": 2, "INFORMATIONAL": 1}[self.value]


class FindingStatus(StrEnum):
    NEW = "NEW"
    EXISTING = "EXISTING"
    FIXED = "FIXED"
    SUPPRESSED = "SUPPRESSED"


class Verdict(StrEnum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN = "UNCERTAIN"


class ScanType(StrEnum):
    FULL = "FULL"
    PR = "PR"


class WorkflowStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SUPERSEDED = "SUPERSEDED"
    CANCELLED = "CANCELLED"

    @property
    def terminal(self) -> bool:
        return self in (WorkflowStatus.COMPLETED, WorkflowStatus.FAILED, WorkflowStatus.SUPERSEDED, WorkflowStatus.CANCELLED)

    @property
    def stopped(self) -> bool:
        """Ended by something other than the workflow itself (a newer commit, or a person)."""
        return self in (WorkflowStatus.SUPERSEDED, WorkflowStatus.CANCELLED)


class StageState(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    OK = "OK"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class Decision(StrEnum):
    APPROVE = "APPROVE"
    APPROVE_WITH_WARNING = "APPROVE_WITH_WARNING"
    BLOCK = "BLOCK"
    PENDING_REVIEW = "PENDING_REVIEW"  # blocking: awaiting human review of a disputed finding


class TaskStatus(StrEnum):
    SUBMITTED = "SUBMITTED"
    WORKING = "WORKING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELED = "CANCELED"
    REJECTED = "REJECTED"


class Role(StrEnum):
    VIEWER = "viewer"
    DEVELOPER = "developer"
    SECURITY_ADMIN = "security_admin"


# --------------------------------------------------------------------------- repository / scans
_GITHUB_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_SAFE_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


def validate_repo_url(url: str, allow_local: bool) -> str:
    if _GITHUB_URL.match(url):
        return url.removesuffix(".git")
    if allow_local and url.startswith("file://"):
        return url
    raise ValueError("repository_url must be an https://github.com/<owner>/<repo> URL")


class Repository(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("repo"))
    provider: Literal["github", "local"] = "github"
    owner: str
    name: str
    url: str
    default_branch: str = "main"
    installation_id: int | None = None
    created_at: datetime = Field(default_factory=utcnow)
    last_scan_id: str | None = None
    last_scan_status: WorkflowStatus | None = None
    last_scan_at: datetime | None = None
    security_score: int | None = None

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


class RepositoryCreate(Strict):
    url: str
    default_branch: str = "main"
    installation_id: int | None = None


class ScanRequest(Strict):
    repository_id: str | None = None
    repository_url: str | None = None
    branch: str = "main"
    commit_sha: str | None = None
    scan_type: ScanType = ScanType.FULL
    pr_number: int | None = None

    @field_validator("branch")
    @classmethod
    def _branch(cls, v: str) -> str:
        if not _SAFE_REF.match(v) or ".." in v or v.startswith("-"):
            raise ValueError("invalid branch name")
        return v

    @field_validator("commit_sha")
    @classmethod
    def _sha(cls, v: str | None) -> str | None:
        if v is not None and not _SHA.match(v):
            raise ValueError("commit_sha must be a 40-character hex SHA")
        return v

    @model_validator(mode="after")
    def _target(self) -> ScanRequest:
        if not (self.repository_id or self.repository_url):
            raise ValueError("repository_id or repository_url is required")
        if self.scan_type == ScanType.PR and self.pr_number is None:
            raise ValueError("pr_number is required for PR scans")
        return self


class StageStatus(Strict):
    state: StageState = StageState.PENDING
    attempts: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None


STAGES = ("scan", "validate", "human_review", "report", "report_validation", "pr_gate")


class Scan(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("scan"))
    correlation_id: str = Field(default_factory=lambda: uuid4().hex)
    repository_id: str
    repository_url: str
    repository_name: str
    branch: str
    commit_sha: str | None = None
    base_sha: str | None = None
    scan_type: ScanType
    pr_number: int | None = None
    requested_by: str = "system"
    workflow_status: WorkflowStatus = WorkflowStatus.QUEUED
    stage_status: dict[str, StageStatus] = Field(default_factory=lambda: {s: StageStatus() for s in STAGES})
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    finding_count: int = 0
    report_id: str | None = None
    decision: Decision | None = None
    error_messages: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    check_run_id: int | None = None


# --------------------------------------------------------------------------- findings
class Reference(Strict):
    ref_id: str
    title: str
    source: str
    url: str | None = None


class Finding(Strict):
    schema_version: str = SCHEMA_VERSION
    finding_id: str = Field(default_factory=lambda: new_id("fnd"))
    scan_id: str
    fingerprint: str = ""
    category: str
    severity: Severity
    file_path: str
    start_line: int = Field(ge=0)
    end_line: int = Field(ge=0)
    title: str
    description: str = ""
    evidence: str = ""
    cwe_id: str | None = None
    rule_id: str
    suggested_fix: str = ""
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    source_tool: str
    source_tools: list[str] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.NEW
    references: list[Reference] = Field(default_factory=list)
    explanation: str = ""

    @field_validator("file_path")
    @classmethod
    def _relpath(cls, v: str) -> str:
        v = v.replace("\\", "/")
        if v.startswith("/") or ".." in v.split("/"):
            raise ValueError("file_path must be relative to the repository root")
        return v

    @field_validator("cwe_id")
    @classmethod
    def _cwe(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        m = re.match(r"^(?:CWE-)?(\d{1,5})", str(v))
        if not m:
            raise ValueError("cwe_id must look like CWE-89")
        return f"CWE-{m.group(1)}"

    @model_validator(mode="after")
    def _lines(self) -> Finding:
        if self.end_line < self.start_line:
            self.end_line = self.start_line
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(self.rule_id, self.file_path, self.evidence)
        if not self.source_tools:
            self.source_tools = [self.source_tool]
        return self


def normalise_code(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def compute_fingerprint(rule_id: str, file_path: str, evidence: str) -> str:
    """Line-number-independent identity used for NEW / EXISTING / FIXED tracking."""
    raw = f"{rule_id}|{file_path}|{normalise_code(evidence)[:2000]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


class ValidatedFinding(Finding):
    verdict: Verdict
    evidence_verified: bool
    validation_reasoning: str = ""
    impact: str = ""
    remediation: str = ""
    proposed_severity: Severity | None = None
    disputed: bool = False
    human_reviewed: bool = False
    validator_model: str = ""

    @property
    def counts_as_open(self) -> bool:
        """Findings that remain actionable (and that the policy may block on)."""
        if self.status == FindingStatus.SUPPRESSED:
            return False
        if self.disputed:
            return True
        return self.verdict in (Verdict.TRUE_POSITIVE, Verdict.UNCERTAIN)


# --------------------------------------------------------------------------- agent tasks
class AgentTask(Strict):
    schema_version: str = SCHEMA_VERSION
    task_id: str
    scan_id: str
    correlation_id: str
    repository_id: str
    commit_sha: str | None
    agent_name: str
    operation: str = "run"
    status: TaskStatus = TaskStatus.SUBMITTED
    input_artifact: str | None = None  # blob URI for large inputs
    payload: dict[str, Any] = Field(default_factory=dict)


class AgentError(Strict):
    code: str
    message: str
    retryable: bool = False


class AgentResult(Strict):
    schema_version: str = SCHEMA_VERSION
    task_id: str
    scan_id: str
    correlation_id: str
    agent_name: str
    status: TaskStatus
    output_artifact: str | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    error: AgentError | None = None
    duration_ms: int = 0


class AgentRun(Strict):
    id: str = Field(default_factory=lambda: new_id("run"))
    scan_id: str
    task_id: str
    agent_name: str
    operation: str
    status: TaskStatus
    attempt: int
    started_at: datetime
    finished_at: datetime | None = None
    duration_ms: int | None = None
    error: str | None = None


# --------------------------------------------------------------------------- reports
class ReportFormat(Strict):
    blob_uri: str
    sha256: str
    content_type: str
    size_bytes: int


class Report(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("rpt"))
    scan_id: str
    repository_id: str
    formats: dict[str, ReportFormat] = Field(default_factory=dict)
    summary_counts: dict[str, int] = Field(default_factory=dict)
    finding_ids: list[str] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=utcnow)
    validation_status: Literal["PENDING", "VALID", "REJECTED", "ERROR"] = "PENDING"
    validation_errors: list[str] = Field(default_factory=list)
    attempt: int = 1


class ReportValidation(Strict):
    report_id: str
    status: Literal["VALID", "REJECTED"]
    errors: list[str] = Field(default_factory=list)
    checks_run: list[str] = Field(default_factory=list)
    engine: str = "local"


# --------------------------------------------------------------------------- PR reviews
class OverrideRecord(Strict):
    decision: Decision
    reason: str = Field(min_length=20)
    actor: str
    at: datetime = Field(default_factory=utcnow)


class PullRequestReview(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("prr"))
    repository_id: str
    repository_name: str
    pr_number: int
    commit_sha: str
    scan_id: str
    decision: Decision
    reasons: list[str] = Field(default_factory=list)
    blocking_finding_ids: list[str] = Field(default_factory=list)
    warning_finding_ids: list[str] = Field(default_factory=list)
    policy_version: str
    decided_at: datetime = Field(default_factory=utcnow)
    check_run_id: int | None = None
    check_conclusion: str | None = None
    override: OverrideRecord | None = None
    pr_author: str | None = None


# --------------------------------------------------------------------------- feedback / audit
class FeedbackType(StrEnum):
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FIXED = "FIXED"
    COMMENT = "COMMENT"


class DeveloperFeedbackCreate(Strict):
    type: FeedbackType
    comment: str = Field(default="", max_length=4000)


class DeveloperFeedback(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("fb"))
    finding_id: str
    fingerprint: str
    repository_id: str
    scan_id: str
    user_id: str
    type: FeedbackType
    comment: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class AuditEvent(Strict):
    schema_version: str = SCHEMA_VERSION
    id: str = Field(default_factory=lambda: new_id("aud"))
    actor: str
    action: str
    target_type: str
    target_id: str
    reason: str | None = None
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    correlation_id: str | None = None
    timestamp: datetime = Field(default_factory=utcnow)


class FindingHistory(Strict):
    """Lifecycle record per (repository, branch, fingerprint)."""

    id: str
    repository_id: str
    branch: str
    fingerprint: str
    rule_id: str
    file_path: str
    title: str
    severity: Severity
    status: FindingStatus
    first_seen_scan_id: str
    last_seen_scan_id: str
    first_seen_at: datetime
    last_seen_at: datetime
    fixed_at: datetime | None = None
    suppressed_reason: str | None = None
    suppressed_until: datetime | None = None
    suppressed_by: str | None = None
    occurrences: int = 1


# --------------------------------------------------------------------------- tools (MCP)
class ToolFinding(Strict):
    rule_id: str
    file_path: str
    start_line: int
    end_line: int
    message: str
    tool_severity: str
    tool_confidence: str | None = None
    cwe_id: str | None = None
    category_hint: str | None = None
    snippet: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolResult(Strict):
    tool: str
    version: str = "unknown"
    status: Literal["OK", "FAILED", "SKIPPED"]
    findings: list[ToolFinding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    duration_ms: int = 0


# --------------------------------------------------------------------------- events (asynchronous messaging)
class EventType(StrEnum):
    SCAN_REQUESTED = "scan.requested"  # scan service -> orchestrator (command)
    SCAN_RESUME_REQUESTED = "scan.resume_requested"  # scan service -> orchestrator (human review answer)
    SCAN_CANCELLED = "scan.cancelled"  # scan service -> orchestrator (a security admin cancelled the scan)
    SCAN_COMPLETED = "scan.completed"  # orchestrator -> repository (last scan, security score)
    PULL_REQUEST_OPENED = "pull_request.opened"  # github integration -> scan, repository
    PR_DECISION_OVERRIDDEN = "pr.decision_overridden"  # github integration -> scan
    FEEDBACK_SUBMITTED = "feedback.submitted"  # findings -> memory (validator hints)
    AUDIT_RECORDED = "audit.recorded"  # any service -> memory (audit trail)


class Event(Strict):
    schema_version: str = SCHEMA_VERSION
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    event_type: EventType
    source: str
    subject: str = ""
    correlation_id: str = "-"
    occurred_at: datetime = Field(default_factory=utcnow)
    data: dict[str, Any] = Field(default_factory=dict)


# Static topology (like Service Bus subscriptions / RabbitMQ bindings): which service receives which events.
SUBSCRIPTIONS: dict[str, tuple[EventType, ...]] = {
    "orchestrator": (EventType.SCAN_REQUESTED, EventType.SCAN_RESUME_REQUESTED, EventType.SCAN_CANCELLED),
    "repository": (EventType.SCAN_COMPLETED, EventType.PULL_REQUEST_OPENED),
    "scan": (EventType.PULL_REQUEST_OPENED, EventType.PR_DECISION_OVERRIDDEN),
    "memory": (EventType.FEEDBACK_SUBMITTED, EventType.AUDIT_RECORDED),
}


def repository_id_for(owner: str, name: str) -> str:
    """Deterministic repository id, so services agree on it without calling each other."""
    return "repo_" + hashlib.sha256(f"{owner}/{name}".lower().encode()).hexdigest()[:20]
