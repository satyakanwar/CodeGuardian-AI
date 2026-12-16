"""codeguardian CLI: run services, seed demo data, ingest knowledge, evaluate detection quality."""
from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import signal
import subprocess
import sys
import time

# service -> (module, default port, database owner). "none" = owns no database (agents, gateway, MCP tools).
SERVICES = {
    "gateway": ("codeguardian.services.gateway.app", 8000, "none"),
    "auth": ("codeguardian.services.auth.app", 8010, "auth"),
    "repository": ("codeguardian.services.repository.app", 8011, "repository"),
    "scan": ("codeguardian.services.scan.app", 8012, "scan"),
    "findings": ("codeguardian.services.findings.app", 8013, "findings"),
    "reporting": ("codeguardian.services.reporting.app", 8014, "reporting"),
    "github-integration": ("codeguardian.services.github_integration.app", 8015, "github-integration"),
    "knowledge": ("codeguardian.services.knowledge.app", 8016, "none"),
    "memory": ("codeguardian.services.memory.app", 8017, "memory"),
    "orchestrator": ("codeguardian.services.orchestrator.worker", 8100, "orchestrator"),
    "scanner": ("codeguardian.services.agents.scanner", 8101, "none"),
    "validator": ("codeguardian.services.agents.validator", 8102, "none"),
    "reporter": ("codeguardian.services.agents.reporter", 8103, "none"),
    "report-validator": ("codeguardian.services.agents.report_validator", 8104, "none"),
    "pr-gate": ("codeguardian.services.agents.pr_gate", 8105, "none"),
    "mcp-repository": ("codeguardian.services.mcp_repository.server", 8201, "none"),
    "mcp-analysis": ("codeguardian.services.mcp_analysis.server", 8202, "none"),
    "mcp-github": ("codeguardian.services.mcp_github.server", 8203, "mcp-github"),
}


def serve(service: str, host: str, port: int | None) -> None:
    import uvicorn

    from codeguardian.common.config import get_settings
    from codeguardian.common.logging import configure_logging

    module, default_port, owner = SERVICES[service]
    # identity and database ownership come from the service being started (overridable by env)
    os.environ.setdefault("SERVICE_NAME", service)
    os.environ.setdefault("DB_OWNER", owner)
    s = get_settings()
    configure_logging(service, s.log_level)
    if s.applicationinsights_connection_string:  # pragma: no cover - Azure only
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(connection_string=s.applicationinsights_connection_string)
    app = importlib.import_module(module).create_app()
    if s.metrics_enabled:  # GET /metrics for Prometheus (see codeguardian.common.metrics)
        from codeguardian.common.metrics import install

        app = install(app, service)
    uvicorn.run(app, host=host, port=port or int(os.environ.get("PORT", default_port)), log_level="warning",
                proxy_headers=True, forwarded_allow_ips="*")


def dev_up(services: list[str]) -> None:
    """Run every service as its own process (local development without Docker)."""
    procs = []
    for name in services:
        # localhost only: no Windows Firewall prompt, nothing exposed on the network during development
        procs.append(subprocess.Popen([sys.executable, "-m", "codeguardian.cli", "serve", name, "--host", "127.0.0.1"]))
        print(f"started {name} on :{SERVICES[name][1]}")
        time.sleep(0.2)
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.send_signal(signal.SIGTERM)
        for p in procs:
            p.wait(timeout=20)


async def _send_pr_webhook(api_url: str, full_name: str, clone_url: str, number: int, head_sha: str, head_ref: str,
                           base_sha: str, base_ref: str, action: str = "opened") -> dict:
    """Send a pull_request webhook signed with GITHUB_WEBHOOK_SECRET, exactly as GitHub would."""
    import hashlib
    import hmac

    import httpx

    from codeguardian.common.config import get_settings

    s = get_settings()
    body = json.dumps({"action": action, "number": number, "installation": {"id": 1},
                       "repository": {"full_name": full_name, "clone_url": clone_url, "default_branch": base_ref,
                                      "html_url": clone_url},
                       "pull_request": {"number": number, "head": {"sha": head_sha, "ref": head_ref},
                                        "base": {"sha": base_sha, "ref": base_ref},
                                        "user": {"login": "demo-dev"}}}).encode()
    sig = "sha256=" + hmac.new(s.github_webhook_secret.encode(), body, hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{api_url}/webhooks/github", content=body, headers={
            "X-Hub-Signature-256": sig, "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": os.urandom(8).hex(),
            "Content-Type": "application/json"})
    return {"webhook_status": r.status_code, "webhook_response": r.json()}


async def _pr_test(repo: str, branch: str, base: str, number: int | None, api_url: str) -> dict:
    """Open a (mock) pull request from any branch of a local repository under LOCAL_REPO_ROOTS and send its webhook."""
    import zlib
    from pathlib import Path

    from codeguardian.common.config import get_settings
    from codeguardian.common.platform import path_to_file_url
    from codeguardian.devtools.demo import _git
    from codeguardian.services.mcp_github.github_app import MockGitHubBackend

    s = get_settings()
    roots = [Path(r) for r in s.local_repo_roots.split(os.pathsep) if r]
    path = next((r / repo for r in roots if (r / repo / ".git").exists()), None)
    if path is None:
        raise SystemExit(f"No git repository named {repo!r} in LOCAL_REPO_ROOTS ({s.local_repo_roots}).")
    try:
        head_sha = _git(["rev-parse", "--verify", f"{branch}^{{commit}}"], path)
        base_sha = _git(["rev-parse", "--verify", f"{base}^{{commit}}"], path)
    except subprocess.CalledProcessError:
        branches = _git(["branch", "--format=%(refname:short)"], path).split()
        raise SystemExit(f"Branch {branch!r} or {base!r} not found in {repo}. Branches: {', '.join(branches)}") from None
    if head_sha == base_sha:
        raise SystemExit(f"{branch} has no changes compared with {base}: nothing to review.")
    changed = []
    for line in _git(["diff", "--name-status", "--no-renames", f"{base_sha}...{head_sha}"], path).splitlines():
        status, _, file = line.partition("\t")
        changed.append({"path": file, "status": {"A": "added", "D": "removed"}.get(status, "modified"),
                        "additions": 0, "deletions": 0, "patch": ""})
    number = number or 2 + zlib.crc32(branch.encode()) % 998   # stable per branch, never 1 (seed-demo's PR)
    full_name = f"demo/{repo}"
    await MockGitHubBackend.register_pull_request(full_name, number, head_sha, base_sha, "demo-dev", changed,
                                                  f"{branch} -> {base}")
    out = {"full_name": full_name, "pr_number": number, "branch": branch, "base": base, "head_sha": head_sha,
           "base_sha": base_sha, "changed_files": [c["path"] for c in changed]}
    out.update(await _send_pr_webhook(api_url, full_name, path_to_file_url(path), number, head_sha, branch,
                                      base_sha, base, action="synchronize"))
    return out


async def _seed_demo(webhook: bool, api_url: str) -> dict:
    """Create the local demo repo, register the repository and a mock PR, optionally fire a signed webhook."""
    from codeguardian.common.config import get_settings
    from codeguardian.devtools.demo import build_demo_repo
    from codeguardian.services.mcp_github.github_app import MockGitHubBackend

    s = get_settings()
    root = s.local_repo_roots.split(os.pathsep)[0]
    from pathlib import Path

    demo = build_demo_repo(Path(root))
    await MockGitHubBackend.register_pull_request(demo["full_name"], 1, demo["head_sha"], demo["base_sha"], "demo-dev",
                                                  demo["changed_files"], "Quick fixes")
    out = {"repo_url": demo["url"], "full_name": demo["full_name"], "head_sha": demo["head_sha"], "base_sha": demo["base_sha"]}
    if webhook:
        out.update(await _send_pr_webhook(api_url, demo["full_name"], demo["url"], 1, demo["head_sha"],
                                          "feature/quick-fixes", demo["base_sha"], "main"))
    return out


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="codeguardian")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve", help="run one service")
    sp.add_argument("service", choices=sorted(SERVICES))
    sp.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))  # noqa: S104 - containers bind all interfaces
    sp.add_argument("--port", type=int)
    up = sub.add_parser("dev-up", help="run all services locally as processes")
    up.add_argument("--only", nargs="*", default=list(SERVICES))
    sd = sub.add_parser("seed-demo", help="create the demo repo + mock PR (local mode)")
    sd.add_argument("--webhook", action="store_true", help="also send a signed pull_request webhook to the API")
    sd.add_argument("--api-url", default="http://127.0.0.1:8000")
    pt = sub.add_parser("pr-test", help="open a mock PR from any branch of a local repo (LOCAL_REPO_ROOTS) and scan it")
    pt.add_argument("branch", help="head branch, e.g. feature/safe-change")
    pt.add_argument("--repo", default="demo-shop", help="folder name under LOCAL_REPO_ROOTS (default demo-shop)")
    pt.add_argument("--base", default="main")
    pt.add_argument("--number", type=int, help="PR number (default: a stable number derived from the branch)")
    pt.add_argument("--api-url", default="http://127.0.0.1:8000")
    sub.add_parser("ingest", help="index knowledge/ into Azure AI Search (RAG_MODE=azure)")
    sub.add_parser("check-azure", help="test the Azure OpenAI chat/embedding deployments, Azure AI Search and Blob Storage")
    cg = sub.add_parser("check-github", help="test the GitHub App settings (GITHUB_MODE=app)")
    cg.add_argument("--repo", help="owner/name of a repository the App should be installed on")
    ev = sub.add_parser("evaluate", help="measure precision/recall and PR decision accuracy on the samples")
    ev.add_argument("--out", default="evaluation-results.json")
    a = p.parse_args(argv)
    if a.cmd == "serve":
        serve(a.service, a.host, a.port)
    elif a.cmd == "dev-up":
        dev_up(a.only)
    elif a.cmd == "seed-demo":
        print(json.dumps(asyncio.run(_seed_demo(a.webhook, a.api_url)), indent=2, default=str))
    elif a.cmd == "pr-test":
        print(json.dumps(asyncio.run(_pr_test(a.repo, a.branch, a.base, a.number, a.api_url)), indent=2))
    elif a.cmd == "ingest":
        from codeguardian.common.config import get_settings
        from codeguardian.rag.pipeline import ingest_to_azure

        try:
            print(json.dumps(asyncio.run(ingest_to_azure(get_settings())), indent=2))
        except (ValueError, RuntimeError) as exc:  # configuration problems: plain message, no traceback
            print(f"ingest failed: {exc}", file=sys.stderr)
            print("Run 'codeguardian check-azure' to test each Azure setting.", file=sys.stderr)
            sys.exit(1)
    elif a.cmd == "check-github":
        from codeguardian.common.config import get_settings
        from codeguardian.services.mcp_github.github_app import GitHubAppBackend, GitHubError

        s = get_settings()
        try:
            result = asyncio.run(GitHubAppBackend(s).diagnose(a.repo))
        except (GitHubError, OSError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)[:400]}, indent=2))
            sys.exit(1)
        ok = not result["missing_permissions"] and result["pull_request_events"] and (not a.repo or result.get("installed_on_repo"))
        print(json.dumps({"ok": bool(ok), "github_mode": s.github_mode, "webhook_secret_set": bool(s.github_webhook_secret
                          and s.github_webhook_secret != "dev-webhook-secret"), **result}, indent=2))  # noqa: S105 - compares with the dev default
        sys.exit(0 if ok else 1)
    elif a.cmd == "check-azure":
        from codeguardian.common.azure_check import check_all
        from codeguardian.common.config import get_settings

        result = asyncio.run(check_all(get_settings()))
        print(json.dumps(result, indent=2))
        sys.exit(0 if all(v.get("ok") is not False for k, v in result.items() if isinstance(v, dict)) else 1)
    elif a.cmd == "evaluate":
        from codeguardian.devtools.evaluate import main as evaluate_main

        evaluate_main(a.out)


if __name__ == "__main__":
    main()
