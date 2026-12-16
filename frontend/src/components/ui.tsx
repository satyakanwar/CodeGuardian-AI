import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";
import type { Decision, Severity, WorkflowStatus } from "../api/types";

const SEV: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-800 ring-red-200",
  MAJOR: "bg-orange-100 text-orange-800 ring-orange-200",
  MINOR: "bg-amber-100 text-amber-800 ring-amber-200",
  INFORMATIONAL: "bg-sky-100 text-sky-800 ring-sky-200",
};
export const SEV_COLORS: Record<Severity, string> = {
  CRITICAL: "#b91c1c", MAJOR: "#c2410c", MINOR: "#ca8a04", INFORMATIONAL: "#0284c7",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset ${SEV[severity]}`}>{severity}</span>;
}

const STATUS: Record<string, string> = {
  QUEUED: "bg-slate-100 text-slate-700", RUNNING: "bg-blue-100 text-blue-800",
  AWAITING_APPROVAL: "bg-violet-100 text-violet-800", COMPLETED: "bg-emerald-100 text-emerald-800",
  FAILED: "bg-red-100 text-red-800", SUPERSEDED: "bg-slate-100 text-slate-500", CANCELLED: "bg-orange-100 text-orange-800",
  OK: "bg-emerald-100 text-emerald-800", PENDING: "bg-slate-100 text-slate-600", SKIPPED: "bg-slate-100 text-slate-500",
};
export function StatusBadge({ status }: { status: WorkflowStatus | string }) {
  return <span className={`inline-flex rounded-md px-2 py-0.5 text-xs font-medium ${STATUS[status] ?? "bg-slate-100 text-slate-700"}`}>{status.replace("_", " ")}</span>;
}

const DEC: Record<Decision, string> = {
  APPROVE: "bg-emerald-600 text-white", APPROVE_WITH_WARNING: "bg-amber-500 text-white",
  BLOCK: "bg-red-700 text-white", PENDING_REVIEW: "bg-violet-700 text-white",
};
export function DecisionBadge({ decision }: { decision?: Decision | null }) {
  if (!decision) return <span className="text-xs text-slate-400">-</span>;
  return <span className={`inline-flex rounded-md px-2 py-0.5 text-xs font-bold tracking-wide ${DEC[decision]}`}>{decision.replaceAll("_", " ")}</span>;
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold text-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-500">{subtitle}</p>}
      </div>
      {actions && <div className="flex gap-2">{actions}</div>}
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return <div className="flex items-center gap-2 p-10 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" />{label}...</div>;
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return (
    <div className="card flex items-start gap-3 border-red-200 bg-red-50 p-4 text-sm text-red-800">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="flex-1">{message}</div>
      {retry && <button className="btn-secondary" onClick={retry}>Retry</button>}
    </div>
  );
}

export function Empty({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 p-12 text-center">
      <Inbox className="h-8 w-8 text-slate-300" />
      <div className="font-medium text-slate-700">{title}</div>
      {hint && <div className="max-w-md text-sm text-slate-500">{hint}</div>}
      {action}
    </div>
  );
}

export function StatCard({ label, value, tone, icon }: { label: string; value: ReactNode; tone?: string; icon?: ReactNode }) {
  return (
    <div className="card p-4">
      <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-slate-500">{label}{icon}</div>
      <div className={`mt-2 text-3xl font-semibold ${tone ?? "text-ink"}`}>{value}</div>
    </div>
  );
}

export function Card({ title, children, actions, className = "" }: { title?: string; children: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {title && <div className="flex items-center justify-between border-b border-slate-100 px-5 py-3"><h2 className="text-sm font-semibold text-slate-800">{title}</h2>{actions}</div>}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function shortSha(sha?: string | null) { return sha ? sha.slice(0, 10) : "-"; }
export function fmtDate(s?: string | null) { return s ? new Date(s).toLocaleString() : "-"; }
export function duration(a?: string | null, b?: string | null) {
  if (!a || !b) return "-";
  const ms = new Date(b).getTime() - new Date(a).getTime();
  return ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 60000)} min`;
}
