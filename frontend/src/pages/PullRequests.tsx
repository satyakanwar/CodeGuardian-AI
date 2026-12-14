import { Link } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { Page, PullRequestReview } from "../api/types";
import { DecisionBadge, Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate, shortSha } from "../components/ui";

export default function PullRequests() {
  const { data, error, loading, reload } = useApi<Page<PullRequestReview>>("/api/v1/pull-requests", { limit: 100 }, 8000);
  return (
    <>
      <PageHeader title="Pull request reviews" subtitle="Deterministic security gate decisions published as GitHub check runs." />
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden">{!data?.items.length ? <Empty title="No pull request reviews yet" hint="Install the GitHub App and open a pull request." /> : (
          <table className="w-full"><thead className="bg-slate-50"><tr><th className="th">PR</th><th className="th">Repository</th><th className="th">Commit</th><th className="th">Scan</th><th className="th">Blocking</th><th className="th">Decision</th><th className="th">Check</th><th className="th">Decided</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{data.items.map((r) => (
              <tr key={r.id} className="hover:bg-slate-50"><td className="td"><Link className="font-medium text-brand-700 hover:underline" to={`/pull-requests/${r.id}`}>#{r.pr_number}</Link></td>
                <td className="td">{r.repository_name}</td><td className="td"><code className="text-xs">{shortSha(r.commit_sha)}</code></td>
                <td className="td">{r.scan_status ? <StatusBadge status={r.scan_status} /> : "-"}</td><td className="td">{r.blocking_finding_ids.length}</td>
                <td className="td"><DecisionBadge decision={r.decision} />{r.override && <div className="text-[11px] text-violet-700">overridden</div>}</td>
                <td className="td text-xs">{r.check_conclusion ?? "not published"}</td><td className="td text-xs">{fmtDate(r.decided_at)}</td></tr>))}</tbody></table>)}</div>)}
    </>
  );
}
