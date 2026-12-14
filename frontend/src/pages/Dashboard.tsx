import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { FolderGit2, GitPullRequest, ShieldCheck, ShieldX } from "lucide-react";
import { useApi } from "../hooks/useApi";
import type { DashboardSummary } from "../api/types";
import { Card, DecisionBadge, Empty, ErrorState, Loading, PageHeader, SEV_COLORS, StatCard, StatusBadge, fmtDate } from "../components/ui";

export default function Dashboard() {
  const { data, error, loading, reload } = useApi<DashboardSummary>("/api/v1/dashboard/summary", undefined, 10000);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!data) return null;
  const sevData = data.severity_distribution.filter((s) => s.count > 0);
  return (
    <>
      <PageHeader title="Security dashboard" subtitle="Open findings come from each repository's latest completed full scan." />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <StatCard label="Repositories" value={data.total_repositories} icon={<FolderGit2 className="h-4 w-4" />} />
        <StatCard label="Total scans" value={data.total_scans} />
        <StatCard label="Critical" value={data.critical} tone="text-red-700" />
        <StatCard label="Major" value={data.major} tone="text-orange-700" />
        <StatCard label="Minor" value={data.minor} tone="text-amber-600" />
        <StatCard label="Open findings" value={data.open_findings} />
        <StatCard label="Fixed" value={data.fixed_findings} tone="text-emerald-700" icon={<ShieldCheck className="h-4 w-4" />} />
        <StatCard label="PRs blocked" value={data.prs_blocked} tone="text-red-700" icon={<ShieldX className="h-4 w-4" />} />
        <StatCard label="PRs passed" value={data.prs_passed} tone="text-emerald-700" icon={<GitPullRequest className="h-4 w-4" />} />
        <StatCard label="Informational" value={data.informational} tone="text-sky-700" />
      </div>
      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card title="Severity distribution">
          {sevData.length === 0 ? <Empty title="No open findings" /> : (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart><Pie data={sevData} dataKey="count" nameKey="severity" innerRadius={55} outerRadius={90} paddingAngle={2}>
                {sevData.map((s) => <Cell key={s.severity} fill={SEV_COLORS[s.severity]} />)}</Pie><Tooltip /></PieChart>
            </ResponsiveContainer>)}
          <div className="mt-2 flex flex-wrap gap-3 text-xs">{data.severity_distribution.map((s) => (
            <span key={s.severity} className="flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full" style={{ background: SEV_COLORS[s.severity] }} />{s.severity} {s.count}</span>))}</div>
        </Card>
        <Card title="Vulnerability categories" className="lg:col-span-2">
          {data.category_distribution.length === 0 ? <Empty title="No categories yet" /> : (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.category_distribution} layout="vertical" margin={{ left: 40 }}>
                <CartesianGrid strokeDasharray="3 3" horizontal={false} /><XAxis type="number" allowDecimals={false} />
                <YAxis type="category" dataKey="category" width={160} interval={0} tick={{ fontSize: 12 }} /><Tooltip />
                <Bar dataKey="count" fill="#0f766e" radius={[0, 4, 4, 0]} /></BarChart>
            </ResponsiveContainer>)}
        </Card>
      </div>
      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card title="Scan activity (14 days)">
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={data.scan_activity}><XAxis dataKey="date" tickFormatter={(d) => d.slice(5)} tick={{ fontSize: 11 }} />
              <YAxis allowDecimals={false} /><Tooltip /><Bar dataKey="scans" fill="#1e3a8a" radius={[4, 4, 0, 0]} /></BarChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Recent scans" className="lg:col-span-2">
          {data.recent_scans.length === 0 ? <Empty title="No scans yet" hint="Start a scan or open a pull request on a connected repository."
            action={<Link className="btn-primary mt-2" to="/scans/new">Start a scan</Link>} /> : (
            <table className="w-full"><thead><tr><th className="th">Repository</th><th className="th">Type</th><th className="th">Status</th><th className="th">Decision</th><th className="th">Created</th></tr></thead>
              <tbody className="divide-y divide-slate-100">{data.recent_scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50"><td className="td"><Link className="font-medium text-brand-700 hover:underline" to={`/scans/${s.id}`}>{s.repository_name}</Link>
                  <div className="text-xs text-slate-400">{s.branch}</div></td>
                  <td className="td">{s.scan_type}{s.pr_number ? ` #${s.pr_number}` : ""}</td><td className="td"><StatusBadge status={s.workflow_status} /></td>
                  <td className="td"><DecisionBadge decision={s.decision} /></td><td className="td text-xs">{fmtDate(s.created_at)}</td></tr>))}</tbody></table>)}
        </Card>
      </div>
    </>
  );
}
