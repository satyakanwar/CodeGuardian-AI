import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { api, errorMessage } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../auth/AuthContext";
import type { Page, Repository } from "../api/types";
import { Card, Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate } from "../components/ui";

export function ScoreBadge({ score }: { score?: number | null }) {
  if (score === null || score === undefined) return <span className="text-xs text-slate-400">Not scanned</span>;
  const tone = score >= 80 ? "text-emerald-700 bg-emerald-50" : score >= 50 ? "text-amber-700 bg-amber-50" : "text-red-700 bg-red-50";
  return <span className={`rounded-md px-2 py-0.5 text-sm font-semibold ${tone}`}>{score}/100</span>;
}

export default function Repositories() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<Page<Repository>>("/api/v1/repositories", { limit: 100 });
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [msg, setMsg] = useState<string | null>(null);
  const add = async () => {
    setMsg(null);
    try { await api.post("/api/v1/repositories", { url, default_branch: branch }); setUrl(""); reload(); }
    catch (e) { setMsg(errorMessage(e)); }
  };
  return (
    <>
      <PageHeader title="Repositories" subtitle="GitHub repositories connected to CodeGuardian." />
      {can("developer") && (
        <Card title="Connect a repository" className="mb-6">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-72 flex-1"><label className="label">GitHub URL</label><input className="input" placeholder="https://github.com/org/repo" value={url} onChange={(e) => setUrl(e.target.value)} /></div>
            <div className="w-40"><label className="label">Default branch</label><input className="input" value={branch} onChange={(e) => setBranch(e.target.value)} /></div>
            <button className="btn-primary" onClick={add} disabled={!url}><Plus className="h-4 w-4" />Add</button>
          </div>
          {msg && <div className="mt-3 text-sm text-red-700">{msg}</div>}
        </Card>)}
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden">
          {!data?.items.length ? <Empty title="No repositories yet" hint="Connect a repository above, or install the GitHub App and open a pull request." /> : (
            <table className="w-full"><thead className="bg-slate-50"><tr><th className="th">Repository</th><th className="th">Default branch</th><th className="th">Last scan</th><th className="th">Status</th><th className="th">Security score</th></tr></thead>
              <tbody className="divide-y divide-slate-100">{data.items.map((r) => (
                <tr key={r.id} className="hover:bg-slate-50">
                  <td className="td"><Link to={`/repositories/${r.id}`} className="font-medium text-brand-700 hover:underline">{r.owner}/{r.name}</Link><div className="truncate text-xs text-slate-400">{r.url}</div></td>
                  <td className="td">{r.default_branch}</td><td className="td text-xs">{fmtDate(r.last_scan_at)}</td>
                  <td className="td">{r.last_scan_status ? <StatusBadge status={r.last_scan_status} /> : "-"}</td>
                  <td className="td"><ScoreBadge score={r.security_score} /></td></tr>))}</tbody></table>)}
        </div>)}
    </>
  );
}
