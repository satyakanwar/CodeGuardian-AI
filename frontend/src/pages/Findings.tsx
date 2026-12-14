import { useState } from "react";
import { useApi } from "../hooks/useApi";
import type { Finding, Page } from "../api/types";
import { Empty, ErrorState, Loading, PageHeader } from "../components/ui";
import { FindingRow } from "./ScanDetail";

export default function Findings() {
  const [severity, setSeverity] = useState("");
  const { data, error, loading, reload } = useApi<Page<Finding>>("/api/v1/findings", severity ? { severity, limit: 200 } : { limit: 200 });
  return (
    <>
      <PageHeader title="Security findings" subtitle="Open, validated findings from each repository's latest full scan."
        actions={<select className="input w-48" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>{["CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL"].map((s) => <option key={s}>{s}</option>)}</select>} />
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> :
        !data?.items.length ? <div className="card"><Empty title="No open findings" /></div> :
          <div className="space-y-3">{data.items.map((f) => <div key={f.finding_id}><div className="mb-1 text-xs text-slate-500">{f.repository_name}</div><FindingRow f={f} /></div>)}</div>}
    </>
  );
}
