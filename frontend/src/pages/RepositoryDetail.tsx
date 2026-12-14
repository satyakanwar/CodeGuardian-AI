import { Link, useParams } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { Repository } from "../api/types";
import { Card, DecisionBadge, Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate, shortSha } from "../components/ui";
import { ScoreBadge } from "./Repositories";

export default function RepositoryDetail() {
  const { id } = useParams();
  const { data: r, error, loading, reload } = useApi<Repository>(`/api/v1/repositories/${id}`, undefined, 8000);
  if (loading && !r) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!r) return null;
  return (
    <>
      <PageHeader title={`${r.owner}/${r.name}`} subtitle={r.url}
        actions={<Link className="btn-primary" to={`/scans/new?repository=${r.id}`}>Scan repository</Link>} />
      <div className="grid gap-6 md:grid-cols-4">
        <Card title="Security score"><ScoreBadge score={r.security_score} /><p className="mt-3 text-xs text-slate-500">{r.security_score_formula}</p></Card>
        <Card title="Default branch"><div className="text-lg font-medium">{r.default_branch}</div></Card>
        <Card title="Last scan"><div className="text-sm">{fmtDate(r.last_scan_at)}</div></Card>
        <Card title="Scan status">{r.last_scan_status ? <StatusBadge status={r.last_scan_status} /> : "-"}</Card>
      </div>
      <Card title="Scan history" className="mt-6">
        {!r.recent_scans?.length ? <Empty title="This repository has not been scanned yet" /> : (
          <table className="w-full"><thead><tr><th className="th">Scan</th><th className="th">Type</th><th className="th">Branch / commit</th><th className="th">Status</th><th className="th">Findings</th><th className="th">Decision</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{r.recent_scans.map((s) => (
              <tr key={s.id}><td className="td"><Link className="text-brand-700 hover:underline" to={`/scans/${s.id}`}>{fmtDate(s.created_at)}</Link></td>
                <td className="td">{s.scan_type}{s.pr_number ? ` #${s.pr_number}` : ""}</td><td className="td text-xs">{s.branch} @ <code>{shortSha(s.commit_sha)}</code></td>
                <td className="td"><StatusBadge status={s.workflow_status} /></td><td className="td">{s.finding_count}</td><td className="td"><DecisionBadge decision={s.decision} /></td></tr>))}</tbody></table>)}
      </Card>
    </>
  );
}
