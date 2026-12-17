"""MCP plumbing: authenticated Streamable-HTTP servers with per-tool caller allowlists, and a client."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.server.fastmcp import Context, FastMCP
from starlette.applications import Starlette

from codeguardian.common import metrics
from codeguardian.common.auth import issue_service_token
from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var, scan_id_var
from codeguardian.common.service_app import ReadinessCheck, ServiceAuthMiddleware, health_routes

log = logging.getLogger(__name__)


class ToolPermissionError(Exception):
    pass


class ToolCallError(Exception):
    """The tool ran and reported an error (e.g. file not found)."""

    def __init__(self, tool: str, message: str):
        super().__init__(f"{tool}: {message}")
        self.tool = tool


class McpTransportError(Exception):
    """The MCP server could not be reached or the connection failed: the tool's answer is unknown."""

    def __init__(self, url: str, tool: str, cause: BaseException):
        super().__init__(f"{tool} at {url}: {root_cause(cause)}")
        self.tool = tool


def root_cause(exc: BaseException) -> str:
    """Readable cause; anyio wraps connection failures in (nested) ExceptionGroups."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"[:300]


def caller_of(ctx: Context) -> str:
    req = ctx.request_context.request
    return getattr(req.state, "caller", "") if req is not None else ""


def require_caller(ctx: Context, allowed: set[str]) -> str:
    caller = caller_of(ctx)
    if caller not in allowed:
        log.warning("tool permission denied for caller=%s", caller)
        raise ToolPermissionError(f"caller '{caller}' may not use this tool")
    return caller


def build_mcp_app(mcp: FastMCP, service: str, allowed_callers: set[str],
                  checks: list[ReadinessCheck] | None = None) -> Starlette:
    inner = mcp.streamable_http_app()
    for route in health_routes(service, checks):
        inner.router.routes.append(route)
    inner.add_middleware(ServiceAuthMiddleware, audience=service, allowed_callers=allowed_callers)
    return inner


def allowed_mcp_hosts(s=None) -> list[str]:
    """Host headers the MCP servers accept (MCP SDK DNS-rebinding protection; anything else gets 421).

    The SDK default allows only localhost, which breaks every other network: in Docker the scanner calls
    http://mcp-repository:8201/mcp. Allowed: localhost, this service's own name, the hosts of the configured
    MCP_*_URL values and MCP_ALLOWED_HOSTS (comma separated, e.g. for Azure Container Apps host names).
    """
    from urllib.parse import urlsplit

    s = s or get_settings()
    hosts = {"127.0.0.1", "localhost", "[::1]", s.service_name}
    for u in (s.mcp_repository_url, s.mcp_analysis_url, s.mcp_github_url):
        h = urlsplit(u).hostname
        if h:
            hosts.add(f"[{h}]" if ":" in h else h)
    hosts |= {h.strip() for h in s.mcp_allowed_hosts.split(",") if h.strip()}
    return sorted(hosts | {f"{h}:*" for h in hosts})


def new_fastmcp(name: str, instructions: str) -> FastMCP:
    from mcp.server.transport_security import TransportSecuritySettings

    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed_mcp_hosts())
    return FastMCP(name, instructions=instructions, stateless_http=True, json_response=True,
                   transport_security=security)


class McpToolClient:
    """Calls tools on one MCP server as a named caller, with a fresh short-lived service token."""

    def __init__(self, url: str, audience: str, caller: str, timeout: float = 600):
        self.url = url
        self.audience = audience
        self.caller = caller
        self.timeout = timeout

    async def call(self, tool: str, arguments: dict[str, Any], attempts: int = 3) -> dict[str, Any]:
        """Transient connection failures are retried with backoff; tool errors are not."""
        me = get_settings().service_name
        tool_label = tool[:60] if tool.replace("_", "").isalnum() else "invalid"
        for attempt in range(1, attempts + 1):
            started = time.perf_counter()
            try:
                result = await self._call_once(tool, arguments)
            except ToolCallError:
                self._observe(me, tool_label, "tool_error", started)
                raise
            except Exception as exc:  # connection refused/reset, timeouts, ExceptionGroup from the transport
                self._observe(me, tool_label, "transport_error", started)
                if attempt == attempts:
                    raise McpTransportError(self.url, tool, exc) from exc
                metrics.MCP_RETRIES.labels(me, self.audience, tool_label).inc()
                await asyncio.sleep(0.5 * 2 ** (attempt - 1))
            else:
                self._observe(me, tool_label, "success", started)
                return result
        raise AssertionError("unreachable")

    def _observe(self, me: str, tool: str, outcome: str, started: float) -> None:
        metrics.MCP_CALLS.labels(me, self.audience, tool, outcome).inc()
        metrics.MCP_DURATION.labels(me, self.audience, tool).observe(time.perf_counter() - started)

    async def _call_once(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        token = issue_service_token(self.caller, self.audience)
        headers = {
            "Authorization": f"Bearer {token}",
            "X-Service-Token": token,  # FastAPI-hosted MCP endpoints (Knowledge service) read this header
            "x-correlation-id": correlation_id_var.get(),
            "x-scan-id": scan_id_var.get(),
        }
        async with streamablehttp_client(self.url, headers=headers, timeout=30, sse_read_timeout=self.timeout) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                res = await session.call_tool(tool, arguments)
        if res.isError:
            text = " ".join(getattr(c, "text", "") for c in res.content)[:500]
            raise ToolCallError(tool, text or "tool error")
        if res.structuredContent is not None:
            data = res.structuredContent
            # FastMCP wraps non-object return types as {"result": ...}
            return data
        text = "".join(getattr(c, "text", "") for c in res.content)
        return json.loads(text) if text else {}

    async def list_tools(self) -> list[str]:
        headers = {"Authorization": f"Bearer {issue_service_token(self.caller, self.audience)}"}
        async with streamablehttp_client(self.url, headers=headers) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                return [t.name for t in (await session.list_tools()).tools]
