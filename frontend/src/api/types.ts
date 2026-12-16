export type Severity = "CRITICAL" | "MAJOR" | "MINOR" | "INFORMATIONAL";
export type WorkflowStatus = "QUEUED" | "RUNNING" | "AWAITING_APPROVAL" | "COMPLETED" | "FAILED" | "SUPERSEDED" | "CANCELLED";
export type Decision = "APPROVE" | "APPROVE_WITH_WARNING" | "BLOCK" | "PENDING_REVIEW";

export interface Page<T> { items: T[]; next_cursor: string | null }

export interface Repository {
  id: string; provider: string; owner: string; name: string; url: string; default_branch: string;
  created_at: string; last_scan_id?: string | null; last_scan_status?: WorkflowStatus | null;
  last_scan_at?: string | null; security_score?: number | null; recent_scans?: Scan[]; security_score_formula?: string;
}

export interface StageStatus { state: "PENDING" | "RUNNING" | "OK" | "FAILED" | "SKIPPED"; attempts: number;
  started_at?: string | null; finished_at?: string | null; error?: string | null }

export interface AgentRun { id: string; scan_id: string; task_id: string; agent_name: string; operation: string;
  status: string; attempt: number; started_at: string; finished_at?: string; duration_ms?: number; error?: string | null }

export interface Reference { ref_id: string; title: string; source: string; url?: string | null }

export interface Finding {
  finding_id: string; scan_id: string; fingerprint: string; category: string; severity: Severity;
  file_path: string; start_line: number; end_line: number; title: string; description: string; evidence: string;
  cwe_id?: string | null; rule_id: string; suggested_fix: string; confidence: number; source_tool: string;
  source_tools: string[]; status: string; references: Reference[]; explanation: string;
  verdict: "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNCERTAIN"; evidence_verified: boolean; validation_reasoning: string;
  impact: string; remediation: string; disputed: boolean; human_reviewed: boolean; validator_model: string;
  repository_name?: string;
}

export interface ReportMeta { id: string; scan_id: string; repository_id: string; summary_counts: Record<Severity, number>;
  generated_at: string; validation_status: string; validation_errors: string[];
  formats: Record<string, { blob_uri: string; sha256: string; content_type: string; size_bytes: number }> }

export interface PullRequestReview { id: string; repository_id: string; repository_name: string; pr_number: number;
  commit_sha: string; scan_id: string; decision: Decision; reasons: string[]; blocking_finding_ids: string[];
  warning_finding_ids: string[]; policy_version: string; decided_at: string; check_run_id?: number | null;
  check_conclusion?: string | null; override?: { decision: Decision; reason: string; actor: string; at: string } | null;
  pr_author?: string | null; scan_status?: WorkflowStatus; findings?: Finding[]; audit?: AuditEvent[] }

export interface AuditEvent { id: string; actor: string; action: string; target_type: string; target_id: string;
  reason?: string | null; timestamp: string; after?: Record<string, unknown> | null }

export interface Scan {
  id: string; correlation_id: string; repository_id: string; repository_url: string; repository_name: string;
  branch: string; commit_sha?: string | null; scan_type: "FULL" | "PR"; pr_number?: number | null;
  requested_by: string; workflow_status: WorkflowStatus; stage_status: Record<string, StageStatus>;
  counts_by_severity: Partial<Record<Severity, number>>; finding_count: number; report_id?: string | null;
  decision?: Decision | null; error_messages: string[]; created_at: string; started_at?: string | null;
  completed_at?: string | null; agent_runs?: AgentRun[]; report?: ReportMeta | null; pr_review?: PullRequestReview | null;
}

export interface DashboardSummary {
  total_repositories: number; total_scans: number; critical: number; major: number; minor: number; informational: number;
  open_findings: number; fixed_findings: number; prs_blocked: number; prs_passed: number;
  severity_distribution: { severity: Severity; count: number }[];
  category_distribution: { category: string; count: number }[];
  scan_activity: { date: string; scans: number }[]; recent_scans: Scan[];
}

export interface Feedback { id: string; finding_id: string; fingerprint: string; repository_id: string; scan_id: string;
  user_id: string; type: string; comment: string; created_at: string }
