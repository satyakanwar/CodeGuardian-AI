import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CheckCircle2, CircleDashed, Loader2, XCircle } from "lucide-react";
import { api, errorMessage, openReport } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../auth/AuthContext";
import type { Finding, Page, Scan } from "../api/types";
import { Card, DecisionBadge, Empty, ErrorState, Loading, PageHeader, SeverityBadge, StatusBadge, duration, fmtDate, shortSha } from "../components/ui";

const STAGES: [string, string][] = [["scan", "Repository Scanner"], ["validate", "Code Validation"], ["human_review", "Human review"],
  ["report", "Report Generator"], ["report_validation", "Report Validation"], ["pr_gate", "PR Gate"]];

function StageIcon({ state }: { state: string }) {
  if (state === "OK") return <CheckCircle2 className="h-5 w-5 text-emerald-600" />;
  if (state === "FAILED") return <XCircle className="h-5 w-5 text-red-600" />;
  if (state === "RUNNING") return <Loader2 className="h-5 w-5 animate-spin text-blue-600" />;
  return <CircleDashed className="h-5 w-5 text-slate-300" />;
}

export function FindingRow({ f }: { f: Finding }) {
  return (
    <Link to={`/findings/${f.finding_id}`} className="block rounded-lg border border-slate-200 p-4 hover:border-brand-600 hover:bg-brand-50/40">
      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium text-ink">{f.title}</span>
        {f.disputed && <span className="rounded bg-violet-100 px-1.5 text-xs text-violet-800">disputed</span>}
        <span className="ml-auto text-xs text-slate-500">{f.cwe_id ?? f.category}</span></div>
      <div className="mt-1 font-mono text-xs text-slate-600">{f.file_path}:{f.start_line}{f.end_line !== f.start_line ? `-${f.end_line}` : ""}</div>
      {f.evidence && <pre className="code mt-2 max-h-28">{f.evidence}</pre>}
      <p className="mt-2 line-clamp-2 text-sm text-slate-600">{f.explanation || f.description}</p>
      {f.remediation && <p className="mt-1 line-clamp-2 text-xs text-slate-500"><b>Suggested fix:</b> {f.remediation}</p>}
      {f.references?.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{f.references.slice(0, 3).map((r) => <span key={r.ref_id} className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600">{r.title}</span>)}</div>}
    </Link>
  );
}

function ApprovalPanel({ scan, findings, onDone }: { scan: Scan; findings: Finding[]; onDone: () => void }) {
  const disputed = findings.filter((f) => f.disputed);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const submit = async () => {
    try { await api.post(`/api/v1/scans/${scan.id}/approval`, { decisions, reason }); setMsg("Submitted - the workflow will resume."); onDone(); }
    catch (e) { setMsg(errorMessage(e)); }
  };
  return (
    <Card title="Human review required" className="mb-6 border-violet-300">
      <p className="mb-3 text-sm text-slate-600">The validator disputed these blocking findings. They keep the gate blocked until a security admin confirms or dismisses them.</p>
      {disputed.map((f) => (
        <div key={f.finding_id} className="mb-3 flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 p-3">
          <SeverityBadge severity={f.severity} /><Link to={`/findings/${f.finding_id}`} className="font-medium text-brand-700">{f.title}</Link>
          <span className="font-mono text-xs">{f.file_path}:{f.start_line}</span>
          <select className="input ml-auto w-40" value={decisions[f.finding_id] ?? ""} onChange={(e) => setDecisions({ ...decisions, [f.finding_id]: e.target.value })}>
            <option value="">Decide...</option><option value="CONFIRM">Confirm (real)</option><option value="DISMISS">Dismiss (false positive)</option></select>
        </div>))}
      <label className="label">Reason (required, audited)</label>
      <textarea className="input" rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
      <button className="btn-primary mt-3" disabled={reason.length < 10 || Object.keys(decisions).length === 0} onClick={submit}>Submit review</button>
      {msg && <div className="mt-2 text-sm">{msg}</div>}
    </Card>
  );
}

const CANCELLABLE = ["QUEUED", "RUNNING", "AWAITING_APPROVAL"];

function CancelScan({ scan, onDone }: { scan: Scan; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true); setMsg(null);
    try { await api.post(`/api/v1/scans/${scan.id}/cancel`, { reason }); setOpen(false); onDone(); }
    catch (e) { setMsg(errorMessage(e)); }
    finally { setBusy(false); }
  };
  if (!open) return <button className="btn-secondary text-red-700" onClick={() => setOpen(true)}>Cancel scan</button>;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-red-200 bg-red-50 p-2">
      <input className="input w-72" placeholder="Reason (required, audited)" value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      <button className="btn-primary bg-red-600 hover:bg-red-700" disabled={busy || reason.trim().length < 5} onClick={submit}>{busy ? "Cancelling..." : "Confirm cancel"}</button>
      <button className="btn-secondary" disabled={busy} onClick={() => { setOpen(false); setMsg(null); }}>Keep running</button>
      {scan.scan_type === "PR" && <span className="text-xs text-slate-600">A cancelled PR scan blocks the pull request.</span>}
      {msg && <span className="text-xs text-red-700">{msg}</span>}
    </div>
  );
}

export default function ScanDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: scan, error, loading, reload } = useApi<Scan>(`/api/v1/scans/${id}`, undefined, 3000);
  const terminal = scan && ["COMPLETED", "FAILED", "SUPERSEDED", "CANCELLED", "AWAITING_APPROVAL"].includes(scan.workflow_status);
  const [showDismissed, setShowDismissed] = useState(false);
  const findings = useApi<Page<Finding>>(terminal ? `/api/v1/scans/${id}/findings` : null, { limit: 200, include_dismissed: showDismissed });
  if (loading && !scan) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!scan) return null;
  return (
    <>
      <PageHeader title={`${scan.repository_name} - ${scan.scan_type} scan${scan.pr_number ? ` (PR #${scan.pr_number})` : ""}`}
        subtitle={`Branch ${scan.branch} - commit ${shortSha(scan.commit_sha)} - requested by ${scan.requested_by} - ${fmtDate(scan.created_at)}`}
        actions={scan.report && scan.report.validation_status === "VALID" ? <>
          <button className="btn-secondary" onClick={() => openReport(scan.report!.id, "html")}>HTML report</button>
          <button className="btn-secondary" onClick={() => openReport(scan.report!.id, "pdf")}>PDF</button>
          <button className="btn-secondary" onClick={() => openReport(scan.report!.id, "json")}>JSON</button></> : undefined} />
      <div className="mb-6 flex flex-wrap items-center gap-3"><StatusBadge status={scan.workflow_status} /><DecisionBadge decision={scan.decision} />
        {scan.pr_review && <Link className="text-sm text-brand-700 hover:underline" to={`/pull-requests/${scan.pr_review.id}`}>View PR review</Link>}
        {CANCELLABLE.includes(scan.workflow_status) && can("security_admin") && <div className="ml-auto"><CancelScan scan={scan} onDone={reload} /></div>}</div>
      {scan.error_messages.length > 0 && <div className="mb-6"><ErrorState message={scan.error_messages.slice(-3).join(" | ")} /></div>}
      <Card title="Agent execution" className="mb-6">
        <ol className="grid gap-3 md:grid-cols-6">{STAGES.filter(([k]) => scan.scan_type === "PR" || k !== "pr_gate").map(([key, label]) => {
          const st = scan.stage_status[key] ?? { state: "PENDING", attempts: 0 };
          return (<li key={key} className="rounded-lg border border-slate-200 p-3"><div className="flex items-center gap-2"><StageIcon state={st.state} /><span className="text-sm font-medium">{label}</span></div>
            <div className="mt-1 text-xs text-slate-500">{st.state}{st.attempts > 1 ? ` - ${st.attempts} attempts` : ""} {duration(st.started_at, st.finished_at) !== "-" ? `- ${duration(st.started_at, st.finished_at)}` : ""}</div>
            {st.error && <div className="mt-1 line-clamp-3 text-xs text-red-700">{st.error}</div>}</li>);
        })}</ol>
      </Card>
      {scan.workflow_status === "AWAITING_APPROVAL" && can("security_admin") && findings.data && <ApprovalPanel scan={scan} findings={findings.data.items} onDone={reload} />}
      <Card title={`Findings (${scan.finding_count} open)`} actions={<label className="flex items-center gap-2 text-xs text-slate-600"><input type="checkbox" checked={showDismissed} onChange={(e) => setShowDismissed(e.target.checked)} />Show dismissed</label>}>
        {!terminal ? <Loading label="Scan in progress" /> : findings.loading && !findings.data ? <Loading /> : findings.error ? <ErrorState message={findings.error} /> :
          !findings.data?.items.length ? <Empty title="No open findings" hint={scan.workflow_status === "FAILED" ? "The scan did not complete, so no results are shown. Failed scans never pass the gate." :
            scan.workflow_status === "CANCELLED" ? "The scan was cancelled before it finished, so no results are shown. Cancelled scans never pass the gate." : "Nothing at or above the reporting threshold."} /> :
            <div className="space-y-3">{findings.data.items.map((f) => <FindingRow key={f.finding_id} f={f} />)}</div>}
      </Card>
    </>
  );
}
