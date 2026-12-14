"""End-to-end stack: every service runs as its own OS process and talks over real HTTP (A2A + MCP)."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from codeguardian.cli import SERVICES as ALL_SERVICES
from codeguardian.common.config import reset_settings_cache
from codeguardian.storage import reset_adapters
from tests.helpers import free_port

SERVICES = list(ALL_SERVICES)  # gateway + 8 domain services + orchestrator + 5 agents + 3 MCP servers


class Stack:
    def __init__(self, root: Path):
        self.root = root
        self.ports = {s: free_port() for s in SERVICES}
        p = self.ports
        self.env = {
            **os.environ,
            "DATA_DIR": str(root / "data"), "WORKSPACE_ROOT": str(root / "data" / "workspaces"),
            "CG_ADAPTER_MODE": "local", "LLM_MODE": "mock", "RAG_MODE": "local", "GITHUB_MODE": "mock",
            "AUTH_MODE": "dev", "ALLOW_LOCAL_REPOS": "true", "LOCAL_REPO_ROOTS": str(root / "demo-repos"),
            "MAX_RETRIES": "1", "RETRY_BACKOFF_SECONDS": "0.2", "AGENT_TASK_TIMEOUT_SECONDS": "240",
            "PR_SCAN_TIMEOUT_SECONDS": "400", "SCAN_TIMEOUT_SECONDS": "400", "LOG_LEVEL": "WARNING",
            "ORCHESTRATOR_URL": f"http://127.0.0.1:{p['orchestrator']}",
            "GATEWAY_URL": f"http://127.0.0.1:{p['gateway']}",
            "AUTH_SERVICE_URL": f"http://127.0.0.1:{p['auth']}",
            "REPOSITORY_SERVICE_URL": f"http://127.0.0.1:{p['repository']}",
            "SCAN_SERVICE_URL": f"http://127.0.0.1:{p['scan']}",
            "FINDINGS_SERVICE_URL": f"http://127.0.0.1:{p['findings']}",
            "REPORTING_SERVICE_URL": f"http://127.0.0.1:{p['reporting']}",
            "GITHUB_INTEGRATION_URL": f"http://127.0.0.1:{p['github-integration']}",
            "KNOWLEDGE_SERVICE_URL": f"http://127.0.0.1:{p['knowledge']}",
            "MEMORY_SERVICE_URL": f"http://127.0.0.1:{p['memory']}",
            "EVENT_BUS_MODE": os.environ.get("E2E_EVENT_BUS_MODE", "local"),
            "A2A_SCANNER_URL": f"http://127.0.0.1:{p['scanner']}", "A2A_VALIDATOR_URL": f"http://127.0.0.1:{p['validator']}",
            "A2A_REPORTER_URL": f"http://127.0.0.1:{p['reporter']}",
            "A2A_REPORT_VALIDATOR_URL": f"http://127.0.0.1:{p['report-validator']}",
            "A2A_PR_GATE_URL": f"http://127.0.0.1:{p['pr-gate']}",
            "MCP_REPOSITORY_URL": f"http://127.0.0.1:{p['mcp-repository']}/mcp",
            "MCP_ANALYSIS_URL": f"http://127.0.0.1:{p['mcp-analysis']}/mcp",
            "MCP_GITHUB_URL": f"http://127.0.0.1:{p['mcp-github']}/mcp",
        }
        self.procs: dict[str, subprocess.Popen] = {}
        self.logs = root / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)

    def url(self, service: str) -> str:
        return f"http://127.0.0.1:{self.ports[service]}"

    def start(self, service: str) -> None:
        log = open(self.logs / f"{service}.log", "ab")  # noqa: SIM115
        self.procs[service] = subprocess.Popen(
            [sys.executable, "-m", "codeguardian.cli", "serve", service, "--host", "127.0.0.1", "--port", str(self.ports[service])],
            env=self.env, stdout=log, stderr=subprocess.STDOUT)

    def wait_healthy(self, services, timeout=120) -> None:
        deadline = time.time() + timeout
        for s in services:
            while True:
                try:
                    if httpx.get(self.url(s) + "/health", timeout=2).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                if time.time() > deadline:
                    raise RuntimeError(f"{s} did not become healthy; see {self.logs / (s + '.log')}")
                time.sleep(0.3)

    def stop(self, service: str) -> None:
        p = self.procs.pop(service, None)
        if p:
            p.terminate()
            p.wait(timeout=20)


@pytest.fixture(scope="session")
def stack(tmp_path_factory):
    root = tmp_path_factory.mktemp("stack")
    st = Stack(root)
    for s in SERVICES:
        st.start(s)
    try:
        st.wait_healthy(SERVICES)
        yield st
    finally:
        for s in list(st.procs):
            st.stop(s)


@pytest.fixture(autouse=True)
def isolated_env(stack, monkeypatch):
    """Point the test process at the stack's data so tests can inspect stored state."""
    for k in ("DATA_DIR", "WORKSPACE_ROOT", "CG_ADAPTER_MODE", "LLM_MODE", "RAG_MODE", "GITHUB_MODE", "AUTH_MODE",
              "ALLOW_LOCAL_REPOS", "LOCAL_REPO_ROOTS", "A2A_PR_GATE_URL", "MCP_GITHUB_URL", "EVENT_BUS_MODE"):
        monkeypatch.setenv(k, stack.env[k])
    reset_settings_cache()
    reset_adapters()
    yield
    reset_settings_cache()
    reset_adapters()
