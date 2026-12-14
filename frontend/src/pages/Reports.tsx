import { Link } from "react-router-dom";
import { openReport } from "../api/client";
import { useApi } from "../hooks/useApi";
import type { Page, ReportMeta } from "../api/types";
import { Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate } from "../components/ui";

export default function Reports() {
  const { data, error, loading, reload } = useApi<Page<ReportMeta>>("/api/v1/reports", { limit: 100 });
  return (
    <>
      <PageHeader title="Reports" subtitle="Every report is independently validated against the scan results before it is published." />
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden">{!data?.items.length ? <Empty title="No reports yet" /> : (
          <table className="w-full"><thead className="bg-slate-50"><tr><th className="th">Report</th><th className="th">Scan</th><th className="th">C / M / m / i</th><th className="th">Validation</th><th className="th">Generated</th><th className="th">Download</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{data.items.map((r) => (
              <tr key={r.id}><td className="td font-mono text-xs">{r.id}</td><td className="td"><Link className="text-brand-700 hover:underline" to={`/scans/${r.scan_id}`}>{r.scan_id.slice(0, 14)}</Link></td>
                <td className="td text-xs">{r.summary_counts.CRITICAL} / {r.summary_counts.MAJOR} / {r.summary_counts.MINOR} / {r.summary_counts.INFORMATIONAL}</td>
                <td className="td"><StatusBadge status={r.validation_status === "VALID" ? "OK" : "FAILED"} />{r.validation_errors.length > 0 && <div className="mt-1 line-clamp-2 text-xs text-red-700">{r.validation_errors.join("; ")}</div>}</td>
                <td className="td text-xs">{fmtDate(r.generated_at)}</td>
                <td className="td">{r.validation_status === "VALID" ? <div className="flex gap-2">{(["html", "pdf", "json"] as const).map((f) => <button key={f} className="btn-secondary px-2 py-1 text-xs" onClick={() => openReport(r.id, f)}>{f.toUpperCase()}</button>)}</div> : <span className="text-xs text-slate-400">rejected</span>}</td></tr>))}</tbody></table>)}</div>)}
    </>
  );
}
