import { useState } from "react";
import { Search } from "lucide-react";
import { api, errorMessage } from "../api/client";
import { useApi } from "../hooks/useApi";
import { Card, ErrorState, Loading, PageHeader } from "../components/ui";

interface Doc { source: string; title: string; url?: string; cwe_ids: string[]; owasp: string[]; chunks: number }
interface Hit { id: string; title: string; content: string; source: string; source_url?: string; score: number; cwe_ids: string[] }

export default function KnowledgeBase() {
  const { data, error, loading, reload } = useApi<{ retriever: string; documents: Doc[] }>("/api/v1/knowledge/documents");
  const [q, setQ] = useState("sql injection parameterised query");
  const [hits, setHits] = useState<Hit[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const search = async () => {
    try { setHits((await api.get("/api/v1/knowledge/search", { params: { q } })).data.results); setErr(null); } catch (e) { setErr(errorMessage(e)); }
  };
  return (
    <>
      <PageHeader title="Knowledge base" subtitle={`RAG sources used to ground explanations. Retriever: ${data?.retriever ?? "..."}`} />
      <Card title="Test retrieval" className="mb-6">
        <div className="flex gap-2"><input className="input" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && search()} />
          <button className="btn-primary" onClick={search}><Search className="h-4 w-4" />Search</button></div>
        {err && <div className="mt-2"><ErrorState message={err} /></div>}
        {hits && <ol className="mt-4 space-y-3">{hits.map((h) => <li key={h.id} className="rounded-lg border border-slate-200 p-3"><div className="flex justify-between text-sm font-medium">{h.title}<span className="text-xs text-slate-400">score {h.score}</span></div><p className="mt-1 line-clamp-3 text-xs text-slate-600">{h.content}</p></li>)}</ol>}
      </Card>
      {loading && !data ? <Loading /> : error ? <ErrorState message={error} retry={reload} /> : (
        <div className="card overflow-hidden"><table className="w-full"><thead className="bg-slate-50"><tr><th className="th">Document</th><th className="th">CWE</th><th className="th">OWASP</th><th className="th">Chunks</th></tr></thead>
          <tbody className="divide-y divide-slate-100">{data?.documents.map((d) => <tr key={d.source}><td className="td">{d.url ? <a className="text-brand-700 hover:underline" href={d.url} target="_blank" rel="noreferrer">{d.title}</a> : d.title}<div className="text-xs text-slate-400">{d.source}</div></td>
            <td className="td text-xs">{d.cwe_ids.join(", ")}</td><td className="td text-xs">{d.owasp.join(", ")}</td><td className="td">{d.chunks}</td></tr>)}</tbody></table></div>)}
    </>
  );
}
