import { NavLink, Outlet } from "react-router-dom";
import {
  Activity, BookOpen, Bot, FileText, FolderGit2, GitPullRequest, History, LayoutDashboard, LogOut, MessageSquare,
  PlayCircle, Settings, ShieldAlert, ShieldCheck,
} from "lucide-react";
import { useAuth } from "../auth/AuthContext";
import { useApi } from "../hooks/useApi";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/repositories", label: "Repositories", icon: FolderGit2 },
  { to: "/scans/new", label: "Start New Scan", icon: PlayCircle },
  { to: "/scans", label: "Scan History", icon: History, end: true },
  { to: "/findings", label: "Security Findings", icon: ShieldAlert },
  { to: "/pull-requests", label: "Pull Request Reviews", icon: GitPullRequest },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/knowledge", label: "Knowledge Base", icon: BookOpen },
  { to: "/feedback", label: "Developer Feedback", icon: MessageSquare },
  { to: "/agents", label: "Agent Monitoring", icon: Bot },
  { to: "/settings", label: "Settings", icon: Settings },
];

export default function Layout() {
  const { user, roles, logout } = useAuth();
  const { data: settings } = useApi<{ mock_components: string[]; app_env: string }>("/api/v1/settings");
  const mocks = settings?.mock_components ?? [];
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col bg-[#0b1f3a] text-slate-300 md:flex">
        <div className="flex items-center gap-2 px-5 py-5 text-white">
          <ShieldCheck className="h-7 w-7 text-teal-400" />
          <div><div className="font-semibold leading-tight">CodeGuardian AI</div>
            <div className="text-[11px] text-slate-400">Security review platform</div></div>
        </div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end}
              className={({ isActive }) => `flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${isActive ? "bg-white/10 font-medium text-white" : "hover:bg-white/5 hover:text-white"}`}>
              <Icon className="h-4 w-4" />{label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-white/10 p-4 text-xs">
          <div className="font-medium text-white">{user}</div>
          <div className="text-slate-400">{roles.join(", ")}</div>
          <button onClick={logout} className="mt-2 flex items-center gap-1 text-slate-400 hover:text-white"><LogOut className="h-3 w-3" />Sign out</button>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        {mocks.length > 0 && (
          <div className="flex items-center gap-2 border-b border-amber-200 bg-amber-50 px-6 py-2 text-xs text-amber-900">
            <Activity className="h-3.5 w-3.5" />
            <span><b>Development mode.</b> Mock/local components in use: {mocks.join(", ")}. Results from mock components are labelled and are not production results.</span>
          </div>
        )}
        <main className="mx-auto w-full max-w-7xl flex-1 px-6 py-8"><Outlet /></main>
      </div>
    </div>
  );
}
