"""Repository Scanner Agent: clone -> inventory -> run analysers (via MCP) -> normalise -> explain with RAG."""
from __future__ import annotations

import asyncio
import logging

from codeguardian.a2a_support import AgentFailure, build_agent_app, build_agent_card
from codeguardian.common.config import get_settings
from codeguardian.llm.adapters import get_llm
from codeguardian.mcp_support import McpToolClient, ToolCallError
from codeguardian.policy.severity import load_severity_map, merge_duplicates, normalise
from codeguardian.rag.pipeline import get_retriever
from codeguardian.schemas.v1 import AgentTask, Finding, Reference, ToolResult

log = logging.getLogger(__name__)
NAME = "scanner"
SECURITY_TOOLS = ("semgrep", "bandit", "gitleaks", "pip-audit")  # failure of any => scan incomplete
QUALITY_TOOLS = ("ruff", "pylint")  # failure recorded, not fatal
MAX_EXPLAINED = 200


def _clients():
    s = get_settings()
    return (McpToolClient(s.mcp_repository_url, "mcp-repository", NAME, s.tool_timeout_seconds + 60),
            McpToolClient(s.mcp_analysis_url, "mcp-analysis", NAME, s.tool_timeout_seconds + 60))


async def _run_tool(analysis: McpToolClient, tool: str, ws: str) -> ToolResult:
    try:
        return ToolResult.model_validate(await analysis.call(f"run_{tool.replace('-', '_')}", {"workspace_id": ws}))
    except (ToolCallError, Exception) as e:  # noqa: BLE001
        return ToolResult(tool=tool, status="FAILED", errors=[f"MCP call failed: {str(e)[:300]}"])


async def _explain(findings: list[Finding]) -> list[Finding]:
    llm, retriever = get_llm(), get_retriever()
    sem = asyncio.Semaphore(get_settings().llm_max_concurrency)

    async def one(f: Finding) -> Finding:
        async with sem:
            refs = await retriever.retrieve(f"{f.title} {f.cwe_id or ''} {f.category}", [f.cwe_id] if f.cwe_id else None, k=3)
            exp = await llm.explain(f, refs)
        cited = [r for r in refs if r.id in exp.cited_refs] or refs[:1]
        return f.model_copy(update={
            "explanation": exp.explanation,
            "references": [Reference(ref_id=r.id, title=r.title, source=r.source, url=r.source_url) for r in cited]})

    head = [f for f in findings if f.severity.rank >= 2][:MAX_EXPLAINED]
    explained = {f.finding_id: f for f in await asyncio.gather(*(one(f) for f in head))}
    return [explained.get(f.finding_id, f) for f in findings]


async def handle(task: AgentTask) -> dict:
    repo_client, analysis = _clients()
    p = task.payload
    if task.operation == "cleanup":
        try:
            await repo_client.call("delete_workspace", {"workspace_id": p["workspace_id"]})
        except ToolCallError:
            pass
        return {"deleted": p.get("workspace_id")}
    if task.operation != "scan":
        raise AgentFailure("unknown_operation", task.operation)

    try:
        ws = await repo_client.call("clone_repository", {
            "url": p["repository_url"], "ref": p.get("branch"), "commit_sha": task.commit_sha, "base_sha": p.get("base_sha")})
    except ToolCallError as e:
        raise AgentFailure("clone_failed", str(e), retryable="timed out" in str(e) or "Connection" in str(e)) from e
    ws_id = ws["workspace_id"]
    languages = await repo_client.call("identify_languages", {"workspace_id": ws_id})

    results = await asyncio.gather(*(_run_tool(analysis, t, ws_id) for t in SECURITY_TOOLS + QUALITY_TOOLS))
    failed_security = [r for r in results if r.tool in SECURITY_TOOLS and r.status == "FAILED"]
    tool_summary = [{"tool": r.tool, "version": r.version, "status": r.status, "findings": len(r.findings),
                     "duration_ms": r.duration_ms, "errors": r.errors[:3]} for r in results]
    if failed_security:
        names = ", ".join(f"{r.tool} ({'; '.join(r.errors)[:200]})" for r in failed_security)
        raise AgentFailure("tool_failed", f"security analysers failed: {names}", retryable=True)

    smap = load_severity_map(str(get_settings().severity_map_file))
    findings = [normalise(r.tool, tf, task.scan_id, smap) for r in results for tf in r.findings]
    findings = merge_duplicates(findings)

    changed = p.get("changed_files")
    if p.get("scan_type") == "PR" and changed is not None:
        scope = set(changed)
        findings = [f for f in findings if f.file_path in scope]

    findings = await _explain(findings)
    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.start_line))
    return {
        "workspace_id": ws_id,
        "commit_sha": ws["commit_sha"],
        "languages": languages,
        "tools": tool_summary,
        "llm": get_llm().name,
        "retriever": get_retriever().name,
        "findings": [f.model_dump(mode="json") for f in findings],
    }


def create_app():
    s = get_settings()
    card = build_agent_card(NAME, "Clones the repository and runs Semgrep, Bandit, pip-audit, Gitleaks, Ruff and Pylint "
                                  "through MCP; returns normalised candidate findings with RAG-grounded explanations.",
                            s.a2a_scanner_url, "scan_repository", "Scan a repository (FULL) or changed files (PR).")
    return build_agent_app(NAME, card, handle, allowed_callers={"orchestrator"})
