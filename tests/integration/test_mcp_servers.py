import shutil

import pytest

from codeguardian.common.config import get_settings, reset_settings_cache
from codeguardian.devtools.demo import build_demo_repo
from codeguardian.mcp_support import McpToolClient, ToolCallError
from codeguardian.services.mcp_analysis.server import create_app as analysis_app
from codeguardian.services.mcp_github.github_app import MockGitHubBackend
from codeguardian.services.mcp_github.server import create_app as github_app
from codeguardian.services.mcp_repository.server import create_app as repo_app
from codeguardian.storage import get_store
from tests.helpers import ServerThread


@pytest.fixture
def demo(tmp_path, monkeypatch):
    root = tmp_path / "demo-repos"
    monkeypatch.setenv("ALLOW_LOCAL_REPOS", "true")
    monkeypatch.setenv("LOCAL_REPO_ROOTS", str(root))
    reset_settings_cache()
    return build_demo_repo(root)


async def test_repository_mcp_clone_read_and_confinement(demo):
    with ServerThread(repo_app()) as srv:
        scanner = McpToolClient(srv.url + "/mcp", "mcp-repository", "scanner")
        tools = await scanner.list_tools()
        assert {"clone_repository", "read_file", "get_pull_request_diff", "identify_languages"} <= set(tools)
        ws = await scanner.call("clone_repository", {"url": demo["url"], "commit_sha": demo["head_sha"],
                                                     "base_sha": demo["base_sha"]})
        assert ws["commit_sha"] == demo["head_sha"]
        wid = ws["workspace_id"]
        files = await scanner.call("list_files", {"workspace_id": wid})
        assert any(f["path"] == "app/db.py" for f in files["files"])
        assert not any(f["path"].startswith(".git") for f in files["files"])
        content = await scanner.call("read_file", {"workspace_id": wid, "path": "app/db.py", "start_line": 15, "end_line": 15})
        assert "execute(f" in content["lines"][0]["text"]
        langs = await scanner.call("identify_languages", {"workspace_id": wid})
        assert langs["languages"]["Python"] >= 5 and "requirements.txt" in langs["dependency_manifests"]
        diff = await scanner.call("get_pull_request_diff", {"workspace_id": wid, "base_sha": demo["base_sha"],
                                                            "head_sha": demo["head_sha"]})
        assert {f["path"] for f in diff["files"]} >= {"app/db.py", "app/config.py"}
        for bad in ["../../etc/passwd", "/etc/passwd", ".git/config", "app/../../x"]:
            with pytest.raises(ToolCallError):
                await scanner.call("read_file", {"workspace_id": wid, "path": bad})
        with pytest.raises(ToolCallError):
            await scanner.call("read_file", {"workspace_id": "ws_../../", "path": "a"})
        # validator may read but may not clone
        validator = McpToolClient(srv.url + "/mcp", "mcp-repository", "validator")
        assert (await validator.call("read_file", {"workspace_id": wid, "path": "app/db.py"}))["total_lines"] > 10
        with pytest.raises(ToolCallError):
            await validator.call("clone_repository", {"url": demo["url"]})
        # a caller outside the allowlist is rejected at the HTTP layer
        with pytest.raises(Exception):
            await McpToolClient(srv.url + "/mcp", "mcp-repository", "pr-gate").call("list_files", {"workspace_id": wid})
        # a token for a different audience is rejected
        with pytest.raises(Exception):
            await McpToolClient(srv.url + "/mcp", "mcp-analysis", "scanner").call("list_files", {"workspace_id": wid})


async def test_repository_mcp_refuses_unapproved_urls(demo):
    with ServerThread(repo_app()) as srv:
        scanner = McpToolClient(srv.url + "/mcp", "mcp-repository", "scanner")
        for url in ["file:///etc", "https://evil.example.com/a/b", "git@github.com:a/b.git", "ext::sh -c id"]:
            with pytest.raises(ToolCallError):
                await scanner.call("clone_repository", {"url": url})


@pytest.mark.tools
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="analysis tools not installed")
async def test_analysis_mcp_runs_tools_via_workspace(demo):
    with ServerThread(repo_app()) as r, ServerThread(analysis_app()) as a:
        ws = await McpToolClient(r.url + "/mcp", "mcp-repository", "scanner").call(
            "clone_repository", {"url": demo["url"], "commit_sha": demo["head_sha"]})
        analysis = McpToolClient(a.url + "/mcp", "mcp-analysis", "scanner")
        res = await analysis.call("run_bandit", {"workspace_id": ws["workspace_id"]})
        assert res["status"] == "OK"
        assert any(f["rule_id"] == "B608" and f["file_path"] == "app/db.py" for f in res["findings"])
        with pytest.raises(Exception):
            await McpToolClient(a.url + "/mcp", "mcp-analysis", "validator").call("run_bandit", {"workspace_id": ws["workspace_id"]})


async def test_github_mcp_mock_and_permissions():
    await MockGitHubBackend.register_pull_request("demo/shop", 7, "a" * 40, "b" * 40, "alice",
                                                  [{"path": "app/db.py", "status": "modified"}])
    with ServerThread(github_app()) as srv:
        orch = McpToolClient(srv.url + "/mcp", "mcp-github", "orchestrator")
        pr = await orch.call("get_pull_request", {"repository": "demo/shop", "number": 7})
        assert pr["head_sha"] == "a" * 40 and pr["author"] == "alice"
        files = await orch.call("get_changed_files", {"repository": "demo/shop", "number": 7})
        assert files["files"][0]["path"] == "app/db.py"
        with pytest.raises(ToolCallError):  # orchestrator cannot write to GitHub
            await orch.call("create_check_run", {"repository": "demo/shop", "head_sha": "a" * 40, "external_id": "x"})
        gate = McpToolClient(srv.url + "/mcp", "mcp-github", "pr-gate")
        run = await gate.call("create_check_run", {"repository": "demo/shop", "head_sha": "a" * 40, "external_id": "scan_1"})
        await gate.call("update_check_run", {"repository": "demo/shop", "check_run_id": run["id"], "status": "completed",
                                             "conclusion": "failure", "title": "Blocked", "summary": "2 critical"})
        doc = await get_store("mcp-github").get("github_mock", f"check:{run['id']}")
        assert doc["conclusion"] == "failure"
        with pytest.raises(ToolCallError):
            await gate.call("submit_review", {"repository": "demo/shop", "number": 7, "commit_sha": "a" * 40,
                                              "event": "APPROVE", "body": "x"})
    assert get_settings().github_mode == "mock"
