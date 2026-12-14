"""Repository service: registered repositories and their security score (updated from scan.completed events)."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.common.platform import file_url_to_path
from codeguardian.schemas.v1 import (
    Event,
    EventType,
    Repository,
    RepositoryCreate,
    repository_id_for,
    utcnow,
    validate_repo_url,
)
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.audit import emit_audit
from codeguardian.services.common.http import (
    ApiError,
    PageOut,
    current_user,
    internal_only,
    page_params,
    require,
)
from codeguardian.storage import get_store

NAME = "repository"
router = APIRouter(prefix="/api/v1", tags=["repositories"])
internal = APIRouter(prefix="/internal", tags=["internal"])
SCORE_FORMULA = ("100 - (25*CRITICAL + 10*MAJOR + 2*MINOR) over open validated findings of the latest completed FULL "
                 "scan of the default branch; floor 0; null if never scanned")


def parse_repo_url(url: str) -> tuple[str, str, str]:
    url = validate_repo_url(url, get_settings().allow_local_repos)
    if url.startswith("file://"):
        return "demo", file_url_to_path(url).name, "local"
    owner, name = url.removeprefix("https://github.com/").split("/", 1)
    return owner, name, "github"


async def ensure_repository(url: str, default_branch: str = "main", installation_id: int | None = None,
                            full_name: str | None = None) -> tuple[dict, bool]:
    owner, name, provider = parse_repo_url(url)
    if full_name and "/" in full_name:
        owner, name = full_name.split("/", 1)
    rid = repository_id_for(owner, name)
    existing = await get_store().get("repositories", rid)
    if existing:
        return existing, False
    repo = Repository(id=rid, provider=provider, owner=owner, name=name, url=url, default_branch=default_branch,
                      installation_id=installation_id).model_dump(mode="json")
    await get_store().upsert("repositories", repo)
    return repo, True


def security_score(counts: dict[str, int]) -> int:
    return max(0, 100 - (25 * counts.get("CRITICAL", 0) + 10 * counts.get("MAJOR", 0) + 2 * counts.get("MINOR", 0)))


@router.post("/repositories", status_code=201)
async def create_repository(body: RepositoryCreate, user: Principal = Depends(require("developer"))):
    try:
        repo, created = await ensure_repository(body.url, body.default_branch, body.installation_id)
    except ValueError as e:
        raise ApiError(422, "invalid_repository", str(e)) from e
    if created:
        await emit_audit(user.name, "repository_registered", "repository", repo["id"])
    return repo


@router.get("/repositories", response_model=PageOut)
async def list_repositories(page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("repositories", order_by="created_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


@router.get("/repositories/{repo_id}")
async def get_repository(repo_id: str, _: Principal = Depends(current_user)):
    repo = await get_store().get("repositories", repo_id)
    if not repo:
        raise ApiError(404, "not_found", "repository not found")
    return {**repo, "security_score_formula": SCORE_FORMULA}


class EnsureIn(BaseModel):
    url: str
    default_branch: str = "main"
    installation_id: int | None = None
    full_name: str | None = None


@internal.post("/repositories/ensure", dependencies=[Depends(internal_only("gateway"))])
async def ensure(body: EnsureIn):
    try:
        repo, _ = await ensure_repository(body.url, body.default_branch, body.installation_id, body.full_name)
    except ValueError as e:
        raise ApiError(422, "invalid_repository", str(e)) from e
    return repo


@internal.get("/repositories/{repo_id}", dependencies=[Depends(internal_only("gateway", "orchestrator"))])
async def internal_get(repo_id: str):
    repo = await get_store().get("repositories", repo_id)
    if not repo:
        raise ApiError(404, "not_found", "repository not found")
    return repo


@internal.get("/stats", dependencies=[Depends(internal_only("gateway"))])
async def stats():
    return {"total_repositories": len(await get_store().query_all("repositories", max_items=100000))}


async def on_event(event: Event) -> None:
    store = get_store()
    if event.event_type == EventType.PULL_REQUEST_OPENED:
        r = event.data["repository"]
        await ensure_repository(r["url"], r.get("default_branch", "main"), r.get("installation_id"), r["full_name"])
    elif event.event_type == EventType.SCAN_COMPLETED:
        d = event.data
        repo = await store.get("repositories", d["repository_id"])
        if not repo:
            return
        repo.update(last_scan_id=d["scan_id"], last_scan_status=d["workflow_status"], last_scan_at=utcnow().isoformat())
        if d["scan_type"] == "FULL" and d["workflow_status"] == "COMPLETED" and d["branch"] == repo.get("default_branch"):
            repo["security_score"] = security_score(d.get("counts", {}))
        await store.upsert("repositories", repo)


def create_app():
    return create_service_app(NAME, [router, internal], allowed_callers={"gateway", "orchestrator"},
                              description="Connected repositories and security scores.", consumer=on_event)
