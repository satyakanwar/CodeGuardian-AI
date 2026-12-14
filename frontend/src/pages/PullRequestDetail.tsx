import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../auth/AuthContext";
import type { PullRequestReview } from "../api/types";
import { Card, DecisionBadge, ErrorState, Loading, PageHeader, StatusBadge, fmtDate, shortSha } from "../components/ui";
import { FindingRow } from "./ScanDetail";

export default function PullRequestDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: r, error, loading, reload } = useApi<PullRequestReview>(`/api/v1/pull-requests/${id}`);
  const [decision, setDecision] = useState("APPROVE");
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  if (loading && !r) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!r) return null;
  const override = async () => {
    try { await api.post(`/api/v1/pull-requests/${r.id}/override`, { decision, reason }); setMsg("Override applied and published."); setReason(""); reload(); }
    catch (e) { setMsg(errorMessage(e)); }
  };
  return (
    <>
      <PageHeader title={`${r.repository_name} PR #${r.pr_number}`} subtitle={`Commit ${shortSha(r.commit_sha)} - author ${r.pr_author ?? "unknown"} - policy ${r.policy_version}`}
        actions={<Link className="btn-secondary" to={`/scans/${r.scan_id}`}>View scan</Link>} />
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Card title="Decision">
            <div className="flex items-center gap-3"><DecisionBadge decision={r.decision} />{r.scan_status && <StatusBadge status={r.scan_status} />}<span className="text-sm text-slate-500">GitHub check: {r.check_conclusion ?? "not published"}</span></div>
            <ul className="mt-3 list-disc pl-5 text-sm text-slate-700">{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>
            {r.override && <div className="mt-3 rounded-lg bg-violet-50 p-3 text-sm text-violet-900">Overridden to <b>{r.override.decision}</b> by {r.override.actor} ({fmtDate(r.override.at)}): {r.override.reason}</div>}
          </Card>
          <Card title={`Blocking and warning findings (${r.findings?.length ?? 0})`}><div className="space-y-3">{r.findings?.map((f) => <FindingRow key={f.finding_id} f={f} />)}</div></Card>
        </div>
        <div className="space-y-6">
          {can("security_admin") && (
            <Card title="Authorised override">
              <p className="mb-3 text-xs text-slate-500">Requires the security_admin role and a reason of at least 20 characters. The PR author cannot override their own PR. Every override is audited.</p>
              <select className="input" value={decision} onChange={(e) => setDecision(e.target.value)}><option value="APPROVE">Approve</option><option value="APPROVE_WITH_WARNING">Approve with warning</option><option value="BLOCK">Block</option></select>
              <textarea className="input mt-2" rows={3} placeholder="Reason (e.g. accepted risk, ticket reference)" value={reason} onChange={(e) => setReason(e.target.value)} />
              <button className="btn-danger mt-2" disabled={reason.length < 20} onClick={override}>Apply override</button>
              {msg && <div className="mt-2 text-sm">{msg}</div>}
            </Card>)}
          <Card title="Audit history">{!r.audit?.length ? <p className="text-sm text-slate-500">No events</p> :
            <ol className="space-y-2 text-xs">{r.audit.map((a) => <li key={a.id} className="rounded bg-slate-50 p-2"><b>{a.action}</b> by {a.actor}<div className="text-slate-500">{fmtDate(a.timestamp)}{a.reason ? ` - ${a.reason}` : ""}</div></li>)}</ol>}</Card>
        </div>
      </div>
    </>
  );
}
