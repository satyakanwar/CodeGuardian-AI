import { Link } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { Feedback, Page } from "../api/types";
import { Empty, ErrorState, Loading, PageHeader, fmtDate } from "../components/ui";

export default function FeedbackPage() {
  const { data, error, loading, reload } = useApi<Page<Feedback>>("/api/v1/feedback", { limit: 100 });
  return (
    <>
      <PageHeader title="Developer feedback" subtitle="Feedback guides future validation as a hint. Each new occurrence is still validated independently." />
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden">{!data?.items.length ? <Empty title="No feedback yet" hint="Open a finding to mark it as a false positive, accepted risk or fixed." /> : (
          <table className="w-full"><thead className="bg-slate-50"><tr><th className="th">Type</th><th className="th">Finding</th><th className="th">Comment</th><th className="th">User</th><th className="th">When</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{data.items.map((f) => <tr key={f.id}><td className="td font-medium">{f.type}</td>
              <td className="td"><Link className="text-brand-700 hover:underline" to={`/findings/${f.finding_id}`}>{f.finding_id.slice(0, 16)}</Link></td>
              <td className="td text-sm">{f.comment || "-"}</td><td className="td">{f.user_id}</td><td className="td text-xs">{fmtDate(f.created_at)}</td></tr>)}</tbody></table>)}</div>)}
    </>
  );
}
