import { useApi } from "../hooks/useApi";
import { Card, ErrorState, Loading, PageHeader } from "../components/ui";

interface S { app_env: string; adapter_mode: string; blob_mode: string; event_bus_mode: string; llm_mode: string; rag_mode: string; github_mode: string; auth_mode: string;
  report_validator_engine: string; check_name: string; limits: Record<string, number>; mock_components: string[];
  policy: { policy_version: string; severity_actions: Record<string, string>; fail_closed: string[]; warning_conclusion: string;
    override: { allowed_roles: string[]; reason_min_length: number; self_approval_allowed: boolean } } }

export default function SettingsPage() {
  const { data: s, error, loading, reload } = useApi<S>("/api/v1/settings");
  if (loading && !s) return <Loading />;
  if (error) return <ErrorState message={error} retry={reload} />;
  if (!s) return null;
  const row = (k: string, v: string | number) => <div key={k} className="flex justify-between border-b border-slate-100 py-2 text-sm"><span className="text-slate-500">{k}</span><span className="font-medium">{v}</span></div>;
  return (
    <>
      <PageHeader title="Settings" subtitle="Read-only view of the running configuration. Change values through environment variables / Key Vault and the policy file." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Runtime modes">{[["Environment", s.app_env], ["Databases (one per service)", s.adapter_mode], ["Report storage (Blob)", s.blob_mode], ["Event bus", s.event_bus_mode], ["LLM", s.llm_mode], ["RAG retriever", s.rag_mode],
          ["GitHub", s.github_mode], ["User auth", s.auth_mode], ["Report validator engine", s.report_validator_engine], ["Check name", s.check_name]].map(([k, v]) => row(k, v))}
          {s.mock_components.length > 0 && <div className="mt-3 rounded bg-amber-50 p-2 text-xs text-amber-900">Mock components: {s.mock_components.join(", ")}</div>}</Card>
        <Card title={`PR security policy ${s.policy.policy_version}`}>
          {Object.entries(s.policy.severity_actions).map(([k, v]) => row(k, v))}
          <div className="mt-3 text-xs text-slate-500">Fail closed on: {s.policy.fail_closed.join(", ")}</div>
          <div className="mt-1 text-xs text-slate-500">Override: roles {s.policy.override.allowed_roles.join(", ")}; reason {"≥"} {s.policy.override.reason_min_length} chars; self-approval {s.policy.override.self_approval_allowed ? "allowed" : "not allowed"}</div></Card>
        <Card title="Limits">{Object.entries(s.limits).map(([k, v]) => row(k, v))}</Card>
      </div>
    </>
  );
}
