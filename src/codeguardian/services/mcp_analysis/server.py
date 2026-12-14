"""Analysis MCP server: runs static analysers against a workspace (read-only) and returns ToolResults."""
from __future__ import annotations

from mcp.server.fastmcp import Context

from codeguardian.common.config import get_settings
from codeguardian.common.workspace import WorkspaceError, WorkspaceManager
from codeguardian.mcp_support import build_mcp_app, new_fastmcp, require_caller
from codeguardian.schemas.v1 import ToolResult
from codeguardian.services.mcp_analysis.tools import TOOLS, Runner

SERVICE = "mcp-analysis"
ALLOWED = {"scanner"}
_TOOLS: list = []


def tool(fn):
    _TOOLS.append(fn)
    return fn


async def _run(name: str, workspace_id: str, ctx: Context) -> ToolResult:
    require_caller(ctx, ALLOWED)
    s = get_settings()
    try:
        repo = WorkspaceManager(s).repo_path(workspace_id)
    except WorkspaceError as e:
        raise ValueError(str(e)) from e
    return await Runner(s.rules_dir, s.tool_timeout_seconds).run(name, repo)


@tool
async def run_semgrep(workspace_id: str, ctx: Context) -> ToolResult:
    """Run Semgrep with the vendored CodeGuardian ruleset (offline, nosemgrep comments ignored)."""
    return await _run("semgrep", workspace_id, ctx)


@tool
async def run_bandit(workspace_id: str, ctx: Context) -> ToolResult:
    """Run Bandit on Python files with the platform config (# nosec ignored)."""
    return await _run("bandit", workspace_id, ctx)


@tool
async def run_pip_audit(workspace_id: str, ctx: Context) -> ToolResult:
    """Audit pinned Python requirements for known vulnerabilities without installing or building anything."""
    return await _run("pip-audit", workspace_id, ctx)


@tool
async def run_gitleaks(workspace_id: str, ctx: Context) -> ToolResult:
    """Detect hardcoded secrets with Gitleaks (platform config; values redacted)."""
    return await _run("gitleaks", workspace_id, ctx)


@tool
async def run_ruff(workspace_id: str, ctx: Context) -> ToolResult:
    """Run Ruff (pyflakes/bugbear) in isolated mode for bugs and code smells."""
    return await _run("ruff", workspace_id, ctx)


@tool
async def run_pylint(workspace_id: str, ctx: Context) -> ToolResult:
    """Run Pylint with the platform rcfile (errors and selected warnings only)."""
    return await _run("pylint", workspace_id, ctx)


async def _ready() -> tuple[bool, str]:
    import shutil

    missing = [t for t in TOOLS if shutil.which(t) is None]
    return (not missing, "all tools present" if not missing else f"missing: {', '.join(missing)}")


def create_app():
    server = new_fastmcp(SERVICE, "Static analysis tools for CodeGuardian. Never executes repository code.")
    for fn in _TOOLS:
        server.add_tool(fn)
    return build_mcp_app(server, SERVICE, allowed_callers=ALLOWED, checks=[_ready])
