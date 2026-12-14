import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useAuth, type Role } from "../auth/AuthContext";
import { errorMessage } from "../api/client";

export default function Login() {
  const { mode, loginDev, loginEntra } = useAuth();
  const [user, setUser] = useState("alice");
  const [role, setRole] = useState<Role>("security_admin");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setBusy(true); setError(null);
    try { mode === "dev" ? await loginDev(user, role) : await loginEntra(); } catch (e) { setError(errorMessage(e)); }
    setBusy(false);
  };
  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-[#0b1f3a] to-[#134e4a] p-6">
      <div className="card w-full max-w-md p-8">
        <div className="mb-6 flex items-center gap-3"><ShieldCheck className="h-9 w-9 text-brand-700" />
          <div><h1 className="text-xl font-semibold">CodeGuardian AI</h1><p className="text-sm text-slate-500">Sign in to continue</p></div></div>
        {mode === "dev" ? (
          <div className="space-y-4">
            <div className="rounded-lg bg-amber-50 p-3 text-xs text-amber-900">Development sign-in (AUTH_MODE=dev). Production uses Microsoft Entra ID.</div>
            <div><label className="label">User name</label><input className="input" value={user} onChange={(e) => setUser(e.target.value)} /></div>
            <div><label className="label">Role</label>
              <select className="input" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                <option value="viewer">Viewer (read only)</option><option value="developer">Developer (scan, feedback)</option>
                <option value="security_admin">Security admin (approvals, overrides)</option>
              </select></div>
          </div>
        ) : <p className="text-sm text-slate-600">Use your organisation account.</p>}
        {error && <div className="mt-4 text-sm text-red-700">{error}</div>}
        <button className="btn-primary mt-6 w-full justify-center" onClick={submit} disabled={busy}>{busy ? "Signing in..." : mode === "dev" ? "Sign in (dev)" : "Sign in with Microsoft"}</button>
      </div>
    </div>
  );
}
