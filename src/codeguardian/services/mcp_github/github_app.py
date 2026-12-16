"""GitHub access: real GitHub App client and a LOCAL MOCK (state kept in the local store)."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

import httpx
import jwt

from codeguardian.common.config import Settings
from codeguardian.schemas.v1 import new_id, utcnow
from codeguardian.storage import get_store

MAX_CHANGED_FILES = 3000
MOCK_OWNER = "mcp-github"  # the mock GitHub state lives in the GitHub MCP server's own database
ANNOTATION_LIMIT = 50


class GitHubError(Exception):
    pass


class GitHubBackend(ABC):
    @abstractmethod
    async def get_repository(self, repo: str) -> dict: ...

    @abstractmethod
    async def get_pull_request(self, repo: str, number: int) -> dict: ...

    @abstractmethod
    async def get_changed_files(self, repo: str, number: int) -> list[dict]: ...

    @abstractmethod
    async def create_check_run(self, repo: str, head_sha: str, name: str, external_id: str, details_url: str | None) -> dict: ...

    @abstractmethod
    async def update_check_run(self, repo: str, check_run_id: int, status: str, conclusion: str | None,
                               title: str, summary: str, text: str, annotations: list[dict]) -> dict: ...

    @abstractmethod
    async def add_review_comment(self, repo: str, number: int, commit_sha: str, path: str, line: int, body: str) -> dict: ...

    @abstractmethod
    async def submit_review(self, repo: str, number: int, commit_sha: str, event: str, body: str) -> dict: ...

    @abstractmethod
    async def create_read_token(self, repo: str) -> str | None: ...


class GitHubAppBackend(GitHubBackend):
    """Authenticates as a GitHub App; installation tokens are minted per call (valid 1 hour)."""

    def __init__(self, s: Settings):
        self.s = s
        key = s.github_app_private_key
        if not key and s.github_app_private_key_path:
            with open(s.github_app_private_key_path, encoding="utf-8") as fh:
                key = fh.read()
        if not (s.github_app_id and key):
            raise GitHubError("GITHUB_APP_ID and a private key are required when GITHUB_MODE=app")
        self._key = key
        self._installations: dict[str, int] = {}

    def _app_jwt(self) -> str:
        now = int(time.time())
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.s.github_app_id}, self._key, algorithm="RS256")

    async def _request(self, method: str, path: str, token: str, **kw) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "codeguardian-ai"}
        async with httpx.AsyncClient(base_url=self.s.github_api_url, timeout=30) as c:
            r = await c.request(method, path, headers=headers, **kw)
        if r.status_code >= 400:
            raise GitHubError(f"GitHub {method} {path} -> {r.status_code}: {r.text[:300]}")
        return r

    async def _installation_token(self, repo: str, permissions: dict[str, str] | None = None) -> str:
        if repo not in self._installations:
            r = await self._request("GET", f"/repos/{repo}/installation", self._app_jwt())
            self._installations[repo] = r.json()["id"]
        body: dict[str, Any] = {"repositories": [repo.split("/", 1)[1]]}
        if permissions:
            body["permissions"] = permissions
        r = await self._request("POST", f"/app/installations/{self._installations[repo]}/access_tokens",
                                self._app_jwt(), json=body)
        return r.json()["token"]

    async def get_repository(self, repo):
        r = (await self._request("GET", f"/repos/{repo}", await self._installation_token(repo))).json()
        return {"full_name": r["full_name"], "default_branch": r["default_branch"], "private": r["private"],
                "html_url": r["html_url"]}

    async def get_pull_request(self, repo, number):
        r = (await self._request("GET", f"/repos/{repo}/pulls/{number}", await self._installation_token(repo))).json()
        return {"number": r["number"], "title": r["title"][:300], "state": r["state"], "author": r["user"]["login"],
                "head_sha": r["head"]["sha"], "head_ref": r["head"]["ref"], "base_sha": r["base"]["sha"],
                "base_ref": r["base"]["ref"], "html_url": r["html_url"]}

    async def get_changed_files(self, repo, number):
        token = await self._installation_token(repo)
        files, page = [], 1
        while len(files) < MAX_CHANGED_FILES:
            batch = (await self._request("GET", f"/repos/{repo}/pulls/{number}/files", token,
                                         params={"per_page": 100, "page": page})).json()
            files += [{"path": f["filename"], "status": f["status"], "additions": f["additions"],
                       "deletions": f["deletions"], "patch": (f.get("patch") or "")[:20000]} for f in batch]
            if len(batch) < 100:
                break
            page += 1
        return files

    async def create_check_run(self, repo, head_sha, name, external_id, details_url):
        body = {"name": name, "head_sha": head_sha, "status": "in_progress", "external_id": external_id,
                "started_at": utcnow().isoformat()}
        if details_url and details_url.startswith(("https://", "http://")):  # GitHub rejects relative links
            body["details_url"] = details_url
        r = await self._request("POST", f"/repos/{repo}/check-runs", await self._installation_token(repo), json=body)
        return {"id": r.json()["id"], "html_url": r.json().get("html_url")}

    async def update_check_run(self, repo, check_run_id, status, conclusion, title, summary, text, annotations):
        body: dict[str, Any] = {"status": status, "output": {"title": title[:255], "summary": summary[:65000],
                                                             "text": text[:65000],
                                                             "annotations": annotations[:ANNOTATION_LIMIT]}}
        if status == "completed":
            body["conclusion"] = conclusion
            body["completed_at"] = utcnow().isoformat()
        r = await self._request("PATCH", f"/repos/{repo}/check-runs/{check_run_id}", await self._installation_token(repo),
                                json=body)
        return {"id": r.json()["id"], "conclusion": r.json().get("conclusion")}

    async def add_review_comment(self, repo, number, commit_sha, path, line, body):
        r = await self._request("POST", f"/repos/{repo}/pulls/{number}/comments", await self._installation_token(repo),
                                json={"body": body[:65000], "commit_id": commit_sha, "path": path, "line": line,
                                      "side": "RIGHT"})
        return {"id": r.json()["id"]}

    async def submit_review(self, repo, number, commit_sha, event, body):
        r = await self._request("POST", f"/repos/{repo}/pulls/{number}/reviews", await self._installation_token(repo),
                                json={"commit_id": commit_sha, "event": event, "body": body[:65000]})
        return {"id": r.json()["id"], "state": r.json().get("state")}

    async def create_read_token(self, repo):
        return await self._installation_token(repo, {"contents": "read", "metadata": "read"})

    async def diagnose(self, repo: str | None = None) -> dict:
        """For `codeguardian check-github`: proves the App ID and key, shows permissions and events, and checks
        the App is installed on `repo`. Never returns a token or key."""
        app = (await self._request("GET", "/app", self._app_jwt())).json()
        need = {"checks": "write", "pull_requests": "write", "contents": "read", "metadata": "read"}
        have = app.get("permissions") or {}
        missing = [f"{k}: {v}" for k, v in need.items() if not (have.get(k) == v or (v == "read" and have.get(k) == "write"))]
        out: dict[str, Any] = {"app": app.get("slug"), "app_id": app.get("id"), "permissions": have,
                               "missing_permissions": missing, "events": app.get("events") or [],
                               "pull_request_events": "pull_request" in (app.get("events") or [])}
        if repo:
            try:
                await self._installation_token(repo, {"contents": "read", "metadata": "read"})
                out["installed_on_repo"] = repo
            except GitHubError as exc:
                out["installed_on_repo"] = None
                out["install_error"] = str(exc)[:300]
        return out


class MockGitHubBackend(GitHubBackend):
    """LOCAL MOCK of the GitHub API for development and tests. Records every write in the local store.

    PR fixtures are registered with `register_pull_request` (used by the demo seeder and tests).
    """

    C = "github_mock"

    @staticmethod
    async def register_pull_request(repo: str, number: int, head_sha: str, base_sha: str, author: str,
                                    changed_files: list[dict], title: str = "Demo PR") -> None:
        await get_store(MOCK_OWNER).upsert(MockGitHubBackend.C, {
            "id": f"pr:{repo}#{number}", "kind": "pr", "repo": repo, "number": number, "head_sha": head_sha,
            "base_sha": base_sha, "author": author, "changed_files": changed_files, "title": title})

    async def _pr(self, repo, number):
        doc = await get_store(MOCK_OWNER).get(self.C, f"pr:{repo}#{number}")
        if not doc:
            raise GitHubError(f"[mock] pull request {repo}#{number} not registered")
        return doc

    async def get_repository(self, repo):
        return {"full_name": repo, "default_branch": "main", "private": False, "html_url": f"https://github.com/{repo}"}

    async def get_pull_request(self, repo, number):
        pr = await self._pr(repo, number)
        return {"number": number, "title": pr["title"], "state": "open", "author": pr["author"], "head_sha": pr["head_sha"],
                "head_ref": "feature", "base_sha": pr["base_sha"], "base_ref": "main",
                "html_url": f"https://github.com/{repo}/pull/{number}"}

    async def get_changed_files(self, repo, number):
        return (await self._pr(repo, number))["changed_files"]

    async def create_check_run(self, repo, head_sha, name, external_id, details_url):
        check_id = int(time.time() * 1000) % 2_000_000_000
        await get_store(MOCK_OWNER).upsert(self.C, {"id": f"check:{check_id}", "kind": "check_run", "repo": repo,
                                          "head_sha": head_sha, "name": name, "external_id": external_id,
                                          "status": "in_progress", "conclusion": None, "history": []})
        return {"id": check_id, "html_url": None}

    async def update_check_run(self, repo, check_run_id, status, conclusion, title, summary, text, annotations):
        doc = await get_store(MOCK_OWNER).get(self.C, f"check:{check_run_id}")
        if not doc:
            raise GitHubError("[mock] unknown check run")
        doc["history"].append({"status": status, "conclusion": conclusion, "title": title, "at": utcnow().isoformat()})
        doc.update(status=status, conclusion=conclusion, title=title, summary=summary, text=text[:5000],
                   annotations=annotations[:ANNOTATION_LIMIT])
        await get_store(MOCK_OWNER).upsert(self.C, doc)
        return {"id": check_run_id, "conclusion": conclusion}

    async def add_review_comment(self, repo, number, commit_sha, path, line, body):
        cid = new_id("cmt")
        await get_store(MOCK_OWNER).upsert(self.C, {"id": f"comment:{cid}", "kind": "comment", "repo": repo, "number": number,
                                          "commit_sha": commit_sha, "path": path, "line": line, "body": body})
        return {"id": cid}

    async def submit_review(self, repo, number, commit_sha, event, body):
        rid = new_id("rev")
        await get_store(MOCK_OWNER).upsert(self.C, {"id": f"review:{rid}", "kind": "review", "repo": repo, "number": number,
                                          "commit_sha": commit_sha, "event": event, "body": body})
        return {"id": rid, "state": event}

    async def create_read_token(self, repo):
        return None


def get_backend(s: Settings, repository: str | None = None) -> GitHubBackend:
    """Real GitHub in app mode. The local demo repositories ("demo/...", only when local repos are allowed)
    always use the mock, so seed-demo and pr-test keep working next to real pull requests."""
    if s.github_mode == "app" and not (s.allow_local_repos and (repository or "").startswith("demo/")):
        return GitHubAppBackend(s)
    return MockGitHubBackend()
