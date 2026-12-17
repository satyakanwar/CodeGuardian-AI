"""MCP servers accept their Docker/Compose host names (the SDK default allows only localhost -> 421)."""
from __future__ import annotations

import httpx
import pytest

from codeguardian.common.config import Settings
from codeguardian.mcp_support import allowed_mcp_hosts, new_fastmcp


def test_allowed_hosts_cover_service_and_configured_urls():
    s = Settings(service_name="mcp-analysis", mcp_repository_url="http://mcp-repository:8201/mcp",
                 mcp_analysis_url="http://mcp-analysis:8202/mcp", mcp_github_url="http://mcp-github:8203/mcp",
                 mcp_allowed_hosts="cg-mcp.internal.example")
    hosts = allowed_mcp_hosts(s)
    for h in ("mcp-repository:*", "mcp-analysis:*", "mcp-github:*", "localhost:*", "cg-mcp.internal.example"):
        assert h in hosts


@pytest.mark.parametrize(("host", "status"), [("mcp-repository:8201", 200), ("127.0.0.1:8201", 200),
                                              ("evil.example:8201", 421)])
async def test_host_header_check(monkeypatch, host, status):
    monkeypatch.setenv("MCP_REPOSITORY_URL", "http://mcp-repository:8201/mcp")
    from codeguardian.common.config import get_settings
    get_settings.cache_clear()
    try:
        m = new_fastmcp("probe", "test")
        app = m.streamable_http_app()
        async with m.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=f"http://{host}") as c:
                r = await c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                 headers={"accept": "application/json, text/event-stream"})
        assert r.status_code == status
    finally:
        get_settings.cache_clear()
