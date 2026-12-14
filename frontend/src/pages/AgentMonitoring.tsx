import { Link } from "react-router-dom";
import { CheckCircle2, XCircle } from "lucide-react";
import { useApi } from "../hooks/useApi";
import type { AgentRun, Page } from "../api/types";
import { Card, Empty, ErrorState, Loading, PageHeader, StatusBadge, fmtDate } from "../components/ui";

interface Svc { name: string; url: string; healthy: boolean; ready: { status: string; checks?: Record<string, { ok: boolean; detail: string }> } | null;
  card: { name: string; version: string; description: string; skills: { id: string }[] } | null }

export default function AgentMonitoring() {
  const status = useApi<{ services: Svc[] }>("/api/v1/agents/status", undefined, 15000);
  const runs = useApi<Page<AgentRun>>("/api/v1/agents/runs", { limit: 50 }, 5000);
  return (
    <>
      <PageHeader title="Agent monitoring" subtitle="Live health of every microservice, A2A agent and MCP server, and recent agent task executions." />
      <Card title="Services" className="mb-6">
        {status.loading && !status.data ? <Loading /> : status.error ? <ErrorState message={status.error} /> : (
          <div className="grid gap-3 md:grid-cols-3">{status.data?.services.map((s) => (
            <div key={s.name} className="rounded-lg border border-slate-200 p-3">
              <div className="flex items-center gap-2 font-medium">{s.healthy ? <CheckCircle2 className="h-4 w-4 text-emerald-600" /> : <XCircle className="h-4 w-4 text-red-600" />}{s.name}
                <span className="ml-auto text-xs text-slate-400">{s.card?.version ?? (s.name.startsWith("mcp") ? "MCP" : "")}</span></div>
              <div className="mt-1 text-xs text-slate-500">{s.ready?.status ?? "unreachable"}</div>
              {s.ready?.checks && Object.entries(s.ready.checks).map(([k, v]) => <div key={k} className="truncate text-[11px] text-slate-500">{v.detail}</div>)}
              {s.card && <div className="mt-1 text-[11px] text-slate-500">A2A skill: {s.card.skills.map((x) => x.id).join(", ")}</div>}
            </div>))}</div>)}
      </Card>
      <Card title="Recent agent tasks">
        {runs.loading && !runs.data ? <Loading /> : runs.error ? <ErrorState message={runs.error} /> : !runs.data?.items.length ? <Empty title="No agent activity yet" /> : (
          <table className="w-full"><thead><tr><th className="th">Agent</th><th className="th">Operation</th><th className="th">Scan</th><th className="th">Status</th><th className="th">Attempt</th><th className="th">Execution time</th><th className="th">Started</th><th className="th">Error</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{runs.data.items.map((r) => (
              <tr key={r.id}><td className="td font-medium">{r.agent_name}</td><td className="td">{r.operation}</td>
                <td className="td"><Link className="text-xs text-brand-700 hover:underline" to={`/scans/${r.scan_id}`}>{r.scan_id.slice(0, 14)}</Link></td>
                <td className="td"><StatusBadge status={r.status === "COMPLETED" ? "OK" : r.status} /></td><td className="td">{r.attempt}</td>
                <td className="td">{r.duration_ms !== undefined ? `${(r.duration_ms / 1000).toFixed(1)} s` : "-"}</td><td className="td text-xs">{fmtDate(r.started_at)}</td>
                <td className="td max-w-xs truncate text-xs text-red-700" title={r.error ?? ""}>{r.error ?? ""}</td></tr>))}</tbody></table>)}
      </Card>
    </>
  );
}
