"""GitHub MCP server: the only holder of GitHub App credentials. Write tools are limited to the PR Gate."""
from __future__ import annotations

import re

from mcp.server.fastmcp import Context
from pydantic import BaseModel

from codeguardian.common.config import get_settings
from codeguardian.mcp_support import build_mcp_app, new_fastmcp, require_caller
from codeguardian.services.mcp_github.github_app import GitHubError, get_backend

SERVICE = "mcp-github"
READERS = {"orchestrator", "pr-gate"}
WRITERS = {"pr-gate"}
TOKEN_CALLERS = {"mcp-repository"}
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_TOOLS: list = []


def tool(fn):
    _TOOLS.append(fn)
    return fn


def _repo(r: str) -> str:
    if not _REPO.match(r):
        raise ValueError("repository must be owner/name")
    return r


def _sha(s: str) -> str:
    if not _SHA.match(s):
        raise ValueError("invalid commit sha")
    return s


class PullRequestInfo(BaseModel):
    number: int
    title: str
    state: str
    author: str
    head_sha: str
    head_ref: str
    base_sha: str
    base_ref: str
    html_url: str


class ChangedFile(BaseModel):
    path: str
    status: str
    additions: int = 0
    deletions: int = 0
    patch: str = ""


class ChangedFiles(BaseModel):
    files: list[ChangedFile]


class Annotation(BaseModel):
    path: str
    start_line: int
    end_line: int
    annotation_level: str  # notice | warning | failure
    message: str
    title: str = ""


async def _call(coro):
    try:
        return await coro
    except GitHubError as e:
        raise ValueError(str(e)) from e


@tool
async def get_repository(repository: str, ctx: Context) -> dict:
    """Repository metadata (owner/name)."""
    require_caller(ctx, READERS)
    return await _call(get_backend(get_settings(), repository).get_repository(_repo(repository)))


@tool
async def get_pull_request(repository: str, number: int, ctx: Context) -> PullRequestInfo:
    """Pull request metadata including head/base SHAs. Title/author are untrusted text."""
    require_caller(ctx, READERS)
    return PullRequestInfo(**await _call(get_backend(get_settings(), repository).get_pull_request(_repo(repository), number)))


@tool
async def get_changed_files(repository: str, number: int, ctx: Context) -> ChangedFiles:
    """Files changed in a pull request (up to 3000)."""
    require_caller(ctx, READERS)
    files = await _call(get_backend(get_settings(), repository).get_changed_files(_repo(repository), number))
    return ChangedFiles(files=[ChangedFile(**f) for f in files])


@tool
async def create_check_run(repository: str, head_sha: str, external_id: str, ctx: Context,
                           details_url: str | None = None) -> dict:
    """Create an in-progress check run on the PR head commit."""
    require_caller(ctx, WRITERS)
    s = get_settings()
    return await _call(get_backend(s, repository).create_check_run(_repo(repository), _sha(head_sha), s.github_check_name,
                                                       external_id[:100], details_url))


@tool
async def update_check_run(repository: str, check_run_id: int, status: str, title: str, summary: str, ctx: Context,
                           conclusion: str | None = None, text: str = "", annotations: list[Annotation] | None = None) -> dict:
    """Update a check run. conclusion: success | failure | neutral | action_required."""
    require_caller(ctx, WRITERS)
    if status not in {"in_progress", "completed"}:
        raise ValueError("status must be in_progress or completed")
    if status == "completed" and conclusion not in {"success", "failure", "neutral", "action_required"}:
        raise ValueError("invalid conclusion")
    return await _call(get_backend(get_settings(), repository).update_check_run(
        _repo(repository), check_run_id, status, conclusion, title, summary, text,
        [a.model_dump() for a in (annotations or [])]))


@tool
async def add_review_comment(repository: str, number: int, commit_sha: str, path: str, line: int, body: str,
                             ctx: Context) -> dict:
    """Inline review comment on a changed line."""
    require_caller(ctx, WRITERS)
    return await _call(get_backend(get_settings(), repository).add_review_comment(_repo(repository), number, _sha(commit_sha), path,
                                                                      line, body))


@tool
async def submit_review(repository: str, number: int, commit_sha: str, event: str, body: str, ctx: Context) -> dict:
    """Submit a review. event: COMMENT or REQUEST_CHANGES (the app never approves merges itself)."""
    require_caller(ctx, WRITERS)
    if event not in {"COMMENT", "REQUEST_CHANGES"}:
        raise ValueError("event must be COMMENT or REQUEST_CHANGES")
    return await _call(get_backend(get_settings(), repository).submit_review(_repo(repository), number, _sha(commit_sha), event, body))


@tool
async def create_read_token(repository: str, ctx: Context) -> dict:
    """Short-lived contents:read installation token, only for the Repository MCP to clone."""
    require_caller(ctx, TOKEN_CALLERS)
    return {"token": await _call(get_backend(get_settings(), repository).create_read_token(_repo(repository)))}


async def _ready() -> tuple[bool, str]:
    s = get_settings()
    if s.github_mode == "mock":
        return True, "MOCK GitHub backend (local development)"
    try:
        get_backend(s)
        return True, "GitHub App configured"
    except GitHubError as e:
        return False, str(e)


def create_app():
    server = new_fastmcp(SERVICE, "GitHub pull request, checks and review tools for CodeGuardian.")
    for fn in _TOOLS:
        server.add_tool(fn)
    return build_mcp_app(server, SERVICE, allowed_callers=READERS | WRITERS | TOKEN_CALLERS, checks=[_ready])
