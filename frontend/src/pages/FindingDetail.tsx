import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../auth/AuthContext";
import type { Feedback, Finding } from "../api/types";
import { Card, ErrorState, Loading, PageHeader, SeverityBadge, fmtDate } from "../components/ui";

type Detail = Finding & { scan: { id: string; repository_name: string; branch: string }; feedback: Feedback[]; history: { status: string; occurrences: number; first_seen_at: string }[] };

export default function FindingDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: f, error, loading, reload } = useApi<Detail>(`/api/v1/findings/${id}`);
  const [type, setType] = useState("FALSE_POSITIVE");
  const [comment, setComment] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  if (loading && !f) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!f) return null;
  const send = async () => {
    try { await api.post(`/api/v1/findings/${f.finding_id}/feedback`, { type, comment }); setComment(""); setMsg("Feedback recorded."); reload(); }
    catch (e) { setMsg(errorMessage(e)); }
  };
  return (
    <>
      <PageHeader title={f.title} subtitle={`${f.scan.repository_name} - ${f.file_path}:${f.start_line}`} actions={<Link className="btn-secondary" to={`/scans/${f.scan_id}`}>Back to scan</Link>} />
      <div className="mb-6 flex flex-wrap items-center gap-2 text-sm"><SeverityBadge severity={f.severity} />
        <span className="rounded bg-slate-100 px-2 py-0.5">{f.cwe_id ?? "no CWE"}</span><span className="rounded bg-slate-100 px-2 py-0.5">{f.category}</span>
        <span className="rounded bg-slate-100 px-2 py-0.5">status {f.status}</span><span className="rounded bg-slate-100 px-2 py-0.5">tools: {f.source_tools.join(", ")}</span>
        <span className="rounded bg-slate-100 px-2 py-0.5">confidence {Math.round(f.confidence * 100)}%</span></div>
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Card title="Source code evidence"><div className="mb-2 font-mono text-xs text-slate-500">{f.file_path} lines {f.start_line}-{f.end_line}</div><pre className="code">{f.evidence || "(no snippet)"}</pre></Card>
          <Card title="Why it is vulnerable"><p className="text-sm text-slate-700">{f.explanation || f.description}</p>{f.description && f.explanation && <p className="mt-3 text-xs text-slate-500">Tool message: {f.description}</p>}</Card>
          <Card title="Potential impact"><p className="text-sm text-slate-700">{f.impact || "Not assessed."}</p></Card>
          <Card title="Recommended remediation"><pre className="code whitespace-pre-wrap">{f.remediation || f.suggested_fix || "See references."}</pre>
            <p className="mt-2 text-xs text-slate-500">Recommendation only - CodeGuardian never commits changes.</p></Card>
        </div>
        <div className="space-y-6">
          <Card title="Validation">
            <dl className="space-y-2 text-sm"><div><dt className="label">Verdict</dt><dd>{f.verdict}{f.disputed ? " (disputed - awaiting human review)" : ""}{f.human_reviewed ? " (human reviewed)" : ""}</dd></div>
              <div><dt className="label">Evidence check</dt><dd>{f.evidence_verified ? "Matches source at reported lines" : "Failed"}</dd></div>
              <div><dt className="label">Reasoning</dt><dd className="text-slate-600">{f.validation_reasoning}</dd></div>
              <div><dt className="label">Validator</dt><dd className="text-xs text-slate-500">{f.validator_model}</dd></div></dl>
          </Card>
          <Card title="References">{f.references.length === 0 ? <p className="text-sm text-slate-500">None</p> :
            <ul className="space-y-1 text-sm">{f.references.map((r) => <li key={r.ref_id}>{r.url ? <a className="text-brand-700 hover:underline" href={r.url} target="_blank" rel="noreferrer">{r.title}</a> : r.title}<div className="text-xs text-slate-400">{r.source}</div></li>)}</ul>}
            {f.cwe_id && <a className="mt-3 block text-xs text-brand-700 hover:underline" href={`https://cwe.mitre.org/data/definitions/${f.cwe_id.split("-")[1]}.html`} target="_blank" rel="noreferrer">{f.cwe_id} on cwe.mitre.org</a>}</Card>
          <Card title="Developer feedback">
            {f.feedback.length > 0 && <ul className="mb-3 space-y-2 text-sm">{f.feedback.map((x) => <li key={x.id} className="rounded bg-slate-50 p-2"><b>{x.type}</b> by {x.user_id}<div className="text-xs text-slate-500">{x.comment} - {fmtDate(x.created_at)}</div></li>)}</ul>}
            {can("developer") && <>
              <select className="input" value={type} onChange={(e) => setType(e.target.value)}><option value="FALSE_POSITIVE">False positive</option><option value="ACCEPTED_RISK">Accepted risk</option><option value="FIXED">Fixed</option><option value="COMMENT">Comment</option></select>
              <textarea className="input mt-2" rows={3} placeholder="Explain (helps future validation)" value={comment} onChange={(e) => setComment(e.target.value)} />
              <button className="btn-primary mt-2" onClick={send}>Submit feedback</button>
              <p className="mt-2 text-xs text-slate-500">Feedback is a hint for future validation; it never suppresses a finding automatically.</p></>}
            {msg && <div className="mt-2 text-sm">{msg}</div>}
          </Card>
        </div>
      </div>
    </>
  );
}
