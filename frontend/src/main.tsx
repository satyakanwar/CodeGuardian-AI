import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import "./index.css";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import Layout from "./components/Layout";
import { Loading } from "./components/ui";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Repositories from "./pages/Repositories";
import RepositoryDetail from "./pages/RepositoryDetail";
import NewScan from "./pages/NewScan";
import ScanHistory from "./pages/ScanHistory";
import ScanDetail from "./pages/ScanDetail";
import Findings from "./pages/Findings";
import FindingDetail from "./pages/FindingDetail";
import PullRequests from "./pages/PullRequests";
import PullRequestDetail from "./pages/PullRequestDetail";
import Reports from "./pages/Reports";
import KnowledgeBase from "./pages/KnowledgeBase";
import FeedbackPage from "./pages/Feedback";
import AgentMonitoring from "./pages/AgentMonitoring";
import SettingsPage from "./pages/Settings";

function Gate() {
  const { ready, user } = useAuth();
  if (!ready) return <Loading label="Starting" />;
  if (!user) return <Login />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="repositories" element={<Repositories />} />
        <Route path="repositories/:id" element={<RepositoryDetail />} />
        <Route path="scans/new" element={<NewScan />} />
        <Route path="scans" element={<ScanHistory />} />
        <Route path="scans/:id" element={<ScanDetail />} />
        <Route path="findings" element={<Findings />} />
        <Route path="findings/:id" element={<FindingDetail />} />
        <Route path="pull-requests" element={<PullRequests />} />
        <Route path="pull-requests/:id" element={<PullRequestDetail />} />
        <Route path="reports" element={<Reports />} />
        <Route path="knowledge" element={<KnowledgeBase />} />
        <Route path="feedback" element={<FeedbackPage />} />
        <Route path="agents" element={<AgentMonitoring />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<div className="text-slate-500">Page not found.</div>} />
      </Route>
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode><AuthProvider><BrowserRouter><Gate /></BrowserRouter></AuthProvider></StrictMode>,
);
