import { useState } from "react";
import { Link } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { Page, Scan } from "../api/types";
import { DecisionBadge, Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate, shortSha } from "../components/ui";

export default function ScanHistory() {
  const [status, setStatus] = useState("");
  const [type, setType] = useState("");
  const [cursor, setCursor] = useState<string | undefined>();
  const params: Record<string, unknown> = { limit: 25 };
  if (status) params.status = status;
  if (type) params.scan_type = type;
  if (cursor) params.cursor = cursor;
  const { data, error, loading, reload } = useApi<Page<Scan>>("/api/v1/scans", params, 8000);
  return (
    <>
      <PageHeader title="Scan history" actions={<>
        <select className="input w-44" value={status} onChange={(e) => { setStatus(e.target.value); setCursor(undefined); }}>
          <option value="">All statuses</option>{["QUEUED", "RUNNING", "AWAITING_APPROVAL", "COMPLETED", "FAILED", "SUPERSEDED", "CANCELLED"].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-32" value={type} onChange={(e) => { setType(e.target.value); setCursor(undefined); }}><option value="">All types</option><option>FULL</option><option>PR</option></select></>} />
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden">
          {!data?.items.length ? <Empty title="No scans match" /> : (
            <table className="w-full"><thead className="bg-slate-50"><tr><th className="th">Repository</th><th className="th">Type</th><th className="th">Commit</th><th className="th">Status</th><th className="th">C / M / m</th><th className="th">Decision</th><th className="th">Created</th></tr></thead>
              <tbody className="divide-y divide-slate-100">{data.items.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50"><td className="td"><Link className="font-medium text-brand-700 hover:underline" to={`/scans/${s.id}`}>{s.repository_name}</Link><div className="text-xs text-slate-400">{s.branch}</div></td>
                  <td className="td">{s.scan_type}{s.pr_number ? ` #${s.pr_number}` : ""}</td><td className="td"><code className="text-xs">{shortSha(s.commit_sha)}</code></td>
                  <td className="td"><StatusBadge status={s.workflow_status} /></td>
                  <td className="td text-xs"><span className="text-red-700">{s.counts_by_severity.CRITICAL ?? 0}</span> / <span className="text-orange-700">{s.counts_by_severity.MAJOR ?? 0}</span> / <span className="text-amber-700">{s.counts_by_severity.MINOR ?? 0}</span></td>
                  <td className="td"><DecisionBadge decision={s.decision} /></td><td className="td text-xs">{fmtDate(s.created_at)}</td></tr>))}</tbody></table>)}
          <div className="flex justify-end gap-2 border-t border-slate-100 p-3">
            {cursor && <button className="btn-secondary" onClick={() => setCursor(undefined)}>First page</button>}
            {data?.next_cursor && <button className="btn-secondary" onClick={() => setCursor(data.next_cursor!)}>Next</button>}
          </div>
        </div>)}
    </>
  );
}
