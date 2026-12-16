"""GitHub App backend against a fake GitHub API: auth flow, check runs, comments, reviews, diagnostics."""
import asyncio
import json

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from codeguardian.common.config import Settings
from codeguardian.services.mcp_github import github_app
from codeguardian.services.mcp_github.github_app import GitHubAppBackend, GitHubError

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
PUB = KEY.public_key()


class FakeGitHub:
    def __init__(self, installed=("acme/shop",), permissions=None, events=("pull_request",)):
        self.calls, self.installed = [], set(installed)
        self.permissions = permissions or {"checks": "write", "pull_requests": "write", "contents": "read", "metadata": "read"}
        self.events = list(events)

    def __call__(self, req: httpx.Request) -> httpx.Response:
        auth = req.headers["authorization"].removeprefix("Bearer ")
        path, method = req.url.path, req.method
        body = json.loads(req.content) if req.content else None
        self.calls.append((method, path, body, auth))
        if path == "/app" or path.endswith("/installation") or path.endswith("/access_tokens"):
            claims = jwt.decode(auth, PUB, algorithms=["RS256"])        # app JWT must be signed with our key
            assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] <= 600
        if path == "/app":
            return httpx.Response(200, json={"id": 12345, "slug": "codeguardian-test", "permissions": self.permissions, "events": self.events})
        if path.endswith("/installation"):
            repo = path.removeprefix("/repos/").removesuffix("/installation")
            return httpx.Response(200, json={"id": 777}) if repo in self.installed else httpx.Response(404, json={"message": "Not Found"})
        if path == "/app/installations/777/access_tokens":
            return httpx.Response(201, json={"token": "ghs_installation_token"})
        assert auth == "ghs_installation_token", "repository calls must use the installation token"
        if path == "/repos/acme/shop/check-runs" and method == "POST":
            return httpx.Response(201, json={"id": 99, "html_url": "https://github.com/acme/shop/runs/99"})
        if path == "/repos/acme/shop/check-runs/99" and method == "PATCH":
            return httpx.Response(200, json={"id": 99, "conclusion": body.get("conclusion")})
        if path == "/repos/acme/shop/pulls/7/files":
            return httpx.Response(200, json=[{"filename": "app.py", "status": "modified", "additions": 3, "deletions": 1, "patch": "@@"}])
        if path == "/repos/acme/shop/pulls/7/comments":
            return httpx.Response(201, json={"id": 5})
        if path == "/repos/acme/shop/pulls/7/reviews":
            return httpx.Response(200, json={"id": 6, "state": "CHANGES_REQUESTED"})
        return httpx.Response(404, json={"message": "unexpected " + path})


@pytest.fixture
def fake(monkeypatch):
    gh = FakeGitHub()
    real = httpx.AsyncClient
    monkeypatch.setattr(github_app.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(gh), **kw))
    return gh


def backend(**kw):
    return GitHubAppBackend(Settings(github_mode="app", github_app_id="12345", github_app_private_key=PEM, **kw))


def test_check_run_flow_uses_app_jwt_then_installation_token(fake):
    b = backend()

    async def run():
        run_ = await b.create_check_run("acme/shop", "abc123", "CodeGuardian / security-gate", "scan_1", "/scans/scan_1")
        done = await b.update_check_run("acme/shop", run_["id"], "completed", "failure", "Blocked", "2 critical", "details", [])
        files = await b.get_changed_files("acme/shop", 7)
        c = await b.add_review_comment("acme/shop", 7, "abc123", "app.py", 3, "SQL injection")
        r = await b.submit_review("acme/shop", 7, "abc123", "REQUEST_CHANGES", "Blocked by CodeGuardian")
        return run_, done, files, c, r

    run_, done, files, c, r = asyncio.run(run())
    assert run_["id"] == 99 and done["conclusion"] == "failure" and files[0]["path"] == "app.py"
    assert c["id"] == 5 and r["state"] == "CHANGES_REQUESTED"
    create = next(body for m, p, body, _ in fake.calls if m == "POST" and p.endswith("/check-runs"))
    assert "details_url" not in create            # a relative link would be rejected by GitHub, so it is left out
    token_req = next(body for m, p, body, _ in fake.calls if p.endswith("/access_tokens"))
    assert token_req["repositories"] == ["shop"]   # tokens are scoped to the one repository


def test_absolute_details_link_is_sent(fake):
    asyncio.run(backend().create_check_run("acme/shop", "abc", "n", "scan_1", "https://cg.example.com/scans/scan_1"))
    create = next(body for m, p, body, _ in fake.calls if m == "POST" and p.endswith("/check-runs"))
    assert create["details_url"] == "https://cg.example.com/scans/scan_1"


def test_read_token_is_read_only(fake):
    assert asyncio.run(backend().create_read_token("acme/shop")) == "ghs_installation_token"
    token_req = next(body for m, p, body, _ in fake.calls if p.endswith("/access_tokens"))
    assert token_req["permissions"] == {"contents": "read", "metadata": "read"}


def test_not_installed_repository_gives_a_clear_error(fake):
    with pytest.raises(GitHubError, match="404"):
        asyncio.run(backend().create_check_run("acme/other", "abc", "n", "s", None))


def test_diagnose_reports_installation_and_missing_permissions(monkeypatch):
    gh = FakeGitHub(permissions={"checks": "read", "pull_requests": "write", "contents": "read", "metadata": "read"}, events=[])
    real = httpx.AsyncClient
    monkeypatch.setattr(github_app.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(gh), **kw))
    out = asyncio.run(backend().diagnose("acme/shop"))
    assert out["app"] == "codeguardian-test" and out["installed_on_repo"] == "acme/shop"
    assert out["missing_permissions"] == ["checks: write"] and out["pull_request_events"] is False
    out2 = asyncio.run(backend().diagnose("acme/not-installed"))
    assert out2["installed_on_repo"] is None and "404" in out2["install_error"]
    assert "ghs_" not in json.dumps(out) + json.dumps(out2)     # no token is ever returned


def test_missing_key_is_refused():
    with pytest.raises(GitHubError, match="GITHUB_APP_ID"):
        GitHubAppBackend(Settings(github_mode="app", github_app_id="", github_app_private_key=""))
