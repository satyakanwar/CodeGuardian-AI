import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PlayCircle } from "lucide-react";
import { api, errorMessage } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../auth/AuthContext";
import type { Page, Repository } from "../api/types";
import { Card, ErrorState, PageHeader } from "../components/ui";

export default function NewScan() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const { data } = useApi<Page<Repository>>("/api/v1/repositories", { limit: 200 });
  const [repoId, setRepoId] = useState(params.get("repository") ?? "");
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [sha, setSha] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!can("developer")) return <ErrorState message="Starting scans requires the developer role." />;
  const start = async () => {
    setBusy(true); setError(null);
    try {
      const body: Record<string, unknown> = { branch, scan_type: "FULL" };
      if (repoId) body.repository_id = repoId; else body.repository_url = url;
      if (sha) body.commit_sha = sha;
      const res = await api.post("/api/v1/scans", body);
      nav(`/scans/${res.data.scan_id}`);
    } catch (e) { setError(errorMessage(e)); setBusy(false); }
  };
  return (
    <>
      <PageHeader title="Start a new scan" subtitle="Full repository scans run asynchronously; you can leave this page." />
      <Card className="max-w-2xl">
        <div className="space-y-4">
          <div><label className="label">Repository</label>
            <select className="input" value={repoId} onChange={(e) => { setRepoId(e.target.value); const r = data?.items.find((x) => x.id === e.target.value); if (r) setBranch(r.default_branch); }}>
              <option value="">Enter a GitHub URL instead...</option>
              {data?.items.map((r) => <option key={r.id} value={r.id}>{r.owner}/{r.name}</option>)}
            </select></div>
          {!repoId && <div><label className="label">GitHub URL</label><input className="input" placeholder="https://github.com/org/repo" value={url} onChange={(e) => setUrl(e.target.value)} /></div>}
          <div className="grid gap-4 sm:grid-cols-2">
            <div><label className="label">Branch</label><input className="input" value={branch} onChange={(e) => setBranch(e.target.value)} /></div>
            <div><label className="label">Commit SHA (optional)</label><input className="input font-mono" placeholder="40-character SHA" value={sha} onChange={(e) => setSha(e.target.value.trim())} /></div>
          </div>
          <div className="rounded-lg bg-slate-50 p-3 text-xs text-slate-600">The scan runs Semgrep, Bandit, pip-audit, Gitleaks, Ruff and Pylint in an isolated container. Repository code is never executed.
            Pull request scans start automatically from GitHub webhooks.</div>
          {error && <ErrorState message={error} />}
          <button className="btn-primary" onClick={start} disabled={busy || (!repoId && !url)}><PlayCircle className="h-4 w-4" />{busy ? "Queuing..." : "Start scan"}</button>
        </div>
      </Card>
    </>
  );
}
