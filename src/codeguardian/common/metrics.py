"""Prometheus metrics for every CodeGuardian service (scraped by Prometheus, shown in Grafana).

Each service is one process, so the default registry is used (it also exports process_* CPU/memory/fd metrics
and python_* GC/info metrics). `/metrics` is answered by `MetricsMiddleware`, a pure ASGI wrapper installed by
`codeguardian serve` around every app (FastAPI services, A2A agents and MCP servers alike).

Cardinality rules (keep every label set small and bounded):
  * HTTP routes are the route *template* (`/api/v1/scans/{scan_id}`), never the raw path; unmatched paths are
    recorded as `unmatched`, so scanners probing random URLs cannot create series.
  * No repository, scan, customer or user IDs, no file paths and no raw error messages in labels. Errors are
    recorded by a short code (`timeout`, `transport_error`, `invalid_input`, ...).
  * Model labels are the configured deployment name (one or two values).
Only real events are recorded: nothing here is pre-filled or simulated. The deterministic mock LLM records no
LLM metrics, because it does not call a model.
"""
from __future__ import annotations

import logging
import time
from contextlib import contextmanager

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

log = logging.getLogger(__name__)

NS = "codeguardian"
# Request latencies: 5 ms .. 60 s. Agent / LLM / scan work runs much longer, so it has its own buckets.
HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60)
WORK_BUCKETS = (0.1, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 1200, 1800)
LLM_BUCKETS = (0.25, 0.5, 1, 2, 4, 8, 15, 30, 60, 120, 180)

# ------------------------------------------------------------------ service / HTTP
SERVICE_INFO = Gauge(f"{NS}_service_info", "Constant 1 per running service; labels identify it.",
                     ["service", "version", "event_bus", "llm_mode"])
HTTP_REQUESTS = Counter(f"{NS}_http_requests_total", "HTTP requests handled, by route template and status code.",
                        ["service", "method", "route", "status"])
HTTP_DURATION = Histogram(f"{NS}_http_request_duration_seconds", "HTTP request handling time.",
                          ["service", "method", "route"], buckets=HTTP_BUCKETS)
HTTP_IN_FLIGHT = Gauge(f"{NS}_http_requests_in_flight", "HTTP requests currently being handled.", ["service"])
HTTP_RECEIVED = Counter(f"{NS}_http_request_bytes_total", "Request body bytes received.", ["service"])
HTTP_SENT = Counter(f"{NS}_http_response_bytes_total", "Response body bytes sent.", ["service"])

# ------------------------------------------------------------------ inter-service calls (client side)
CLIENT_REQUESTS = Counter(f"{NS}_service_client_requests_total",
                          "Synchronous REST calls this service made to another service.",
                          ["service", "target", "outcome"])
CLIENT_DURATION = Histogram(f"{NS}_service_client_request_duration_seconds",
                            "Duration of REST calls to other services.", ["service", "target"], buckets=HTTP_BUCKETS)
MCP_CALLS = Counter(f"{NS}_mcp_tool_calls_total", "MCP tool calls made by this service.",
                    ["service", "server", "tool", "outcome"])
MCP_DURATION = Histogram(f"{NS}_mcp_tool_call_duration_seconds", "MCP tool call duration.",
                         ["service", "server", "tool"], buckets=WORK_BUCKETS)
MCP_RETRIES = Counter(f"{NS}_mcp_tool_call_retries_total", "MCP tool calls retried after a transient error.",
                      ["service", "server", "tool"])

# ------------------------------------------------------------------ AI agents (agent side: the A2A server)
AGENT_EXECUTIONS = Counter(f"{NS}_agent_executions_total", "Agent task executions, by outcome.",
                           ["agent", "operation", "outcome"])
AGENT_FAILURES = Counter(f"{NS}_agent_failures_total", "Failed agent executions by error code.",
                         ["agent", "operation", "error_code"])
AGENT_DURATION = Histogram(f"{NS}_agent_execution_duration_seconds", "Agent task execution time.",
                           ["agent", "operation"], buckets=WORK_BUCKETS)
AGENT_ACTIVE = Gauge(f"{NS}_agent_active_executions", "Agent tasks currently executing.", ["agent"])

# ------------------------------------------------------------------ AI agents (orchestrator side: the A2A client)
AGENT_CALLS = Counter(f"{NS}_orchestrator_agent_calls_total",
                      "A2A calls from the orchestrator to an agent (one per attempt), by outcome.",
                      ["agent", "operation", "outcome"])
AGENT_CALL_DURATION = Histogram(f"{NS}_orchestrator_agent_call_duration_seconds",
                                "Round-trip time of one A2A call attempt.", ["agent", "operation"],
                                buckets=WORK_BUCKETS)
AGENT_RETRIES = Counter(f"{NS}_orchestrator_agent_retries_total", "Agent calls retried by the orchestrator.",
                        ["agent", "operation"])

# ------------------------------------------------------------------ workflow
SCANS_FINISHED = Counter(f"{NS}_scans_finished_total",
                         "Scan workflow runs that reached a terminal or paused state.", ["scan_type", "status"])
SCAN_DURATION = Histogram(f"{NS}_scan_duration_seconds", "Wall-clock time from scan start to terminal state.",
                          ["scan_type", "status"], buckets=WORK_BUCKETS)
SCANS_ACTIVE = Gauge(f"{NS}_orchestrator_active_scans", "Scan workflows currently running in the orchestrator.")
PR_DECISIONS = Counter(f"{NS}_pr_decisions_total", "PR gate decisions published.", ["decision"])
FINDINGS_VALIDATED = Counter(f"{NS}_findings_validated_total", "Findings triaged by the Code Validation Agent.",
                             ["verdict"])

# ------------------------------------------------------------------ LLM (Azure OpenAI)
LLM_REQUESTS = Counter(f"{NS}_llm_requests_total", "LLM / embedding requests, by outcome.",
                       ["operation", "model", "outcome"])
LLM_DURATION = Histogram(f"{NS}_llm_request_duration_seconds", "LLM / embedding request latency.",
                         ["operation", "model"], buckets=LLM_BUCKETS)
LLM_TOKENS = Counter(f"{NS}_llm_tokens_total", "Tokens reported by the model provider.", ["model", "type"])


def error_code(exc: BaseException) -> str:
    """A short, bounded label for an exception (its class name, never its message)."""
    name = type(exc).__name__
    return name[:40] if name.isidentifier() else "error"


@contextmanager
def track_llm(operation: str, model: str):
    """Times one model request and counts its outcome. Use `record_tokens` for usage."""
    started = time.perf_counter()
    try:
        yield
    except BaseException as e:
        LLM_REQUESTS.labels(operation, model, "error_" + _llm_error_kind(e)).inc()
        raise
    else:
        LLM_REQUESTS.labels(operation, model, "success").inc()
    finally:
        LLM_DURATION.labels(operation, model).observe(time.perf_counter() - started)


def _llm_error_kind(e: BaseException) -> str:
    name = type(e).__name__.lower()
    for kind in ("ratelimit", "timeout", "authentication", "notfound", "badrequest", "connection"):
        if kind in name:
            return kind
    status = getattr(e, "status_code", None)
    return f"http_{status}" if isinstance(status, int) else "other"


def record_tokens(model: str, usage) -> None:
    """Accepts a LangChain usage_metadata dict or an OpenAI usage object; ignores missing values."""
    if not usage:
        return
    get = usage.get if isinstance(usage, dict) else (lambda k, d=None: getattr(usage, k, d))
    prompt = get("input_tokens") or get("prompt_tokens") or 0
    completion = get("output_tokens") or get("completion_tokens") or 0
    if prompt:
        LLM_TOKENS.labels(model, "prompt").inc(prompt)
    if completion:
        LLM_TOKENS.labels(model, "completion").inc(completion)


# ------------------------------------------------------------------ ASGI middleware
class MetricsMiddleware:
    """Serves GET /metrics and records request count, latency, size and in-flight requests.

    /metrics is refused when the request came through a reverse proxy (X-Forwarded-For present): Prometheus
    scrapes services directly on the private Docker network, while public traffic always passes Caddy/nginx.
    """

    def __init__(self, app, service: str):
        self.app = app
        self.service = service

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["path"] == "/metrics":
            return await self._metrics(scope, send)
        method = scope.get("method", "GET")
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            method = "OTHER"
        status = {"code": 500}
        received = {"n": 0}

        async def counting_receive():
            message = await receive()
            if message["type"] == "http.request":
                received["n"] += len(message.get("body", b""))
            return message

        async def counting_send(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            elif message["type"] == "http.response.body":
                HTTP_SENT.labels(self.service).inc(len(message.get("body", b"")))
            await send(message)

        in_flight = HTTP_IN_FLIGHT.labels(self.service)
        in_flight.inc()
        started = time.perf_counter()
        try:
            await self.app(scope, counting_receive, counting_send)
        finally:
            in_flight.dec()
            route = _route_template(scope)
            HTTP_DURATION.labels(self.service, method, route).observe(time.perf_counter() - started)
            HTTP_REQUESTS.labels(self.service, method, route, str(status["code"])).inc()
            if received["n"]:
                HTTP_RECEIVED.labels(self.service).inc(received["n"])

    async def _metrics(self, scope, send):
        headers = {k.decode("latin-1").lower() for k, _ in scope.get("headers", [])}
        if "x-forwarded-for" in headers or scope.get("method") not in ("GET", "HEAD"):
            body, status, ctype = b'{"error":{"code":"not_found","message":"not found"}}', 404, b"application/json"
        else:
            body, status, ctype = generate_latest(), 200, CONTENT_TYPE_LATEST.encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", ctype), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def _route_template(scope) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None) or getattr(route, "path_format", None)
    if path:  # FastAPI: the matched route template
        return path[:100]
    if "endpoint" in scope and not scope.get("path_params"):  # Starlette route without parameters: path is fixed
        return scope["path"][:100]
    return "unmatched"


# Operations each agent performs (the orchestrator's A2A calls). Used to create every known series at 0 when a
# service starts: Prometheus' increase()/rate() can only count an event after it has seen the counter's earlier
# value, so a series that first appears already at 1 would hide that first event (e.g. "0 successful runs").
AGENT_OPERATIONS = {
    "scanner": ["scan", "cleanup"],
    "validator": ["validate"],
    "reporter": ["generate"],
    "report-validator": ["validate_report"],
    "pr-gate": ["open_check", "decide"],
}
CALL_OUTCOMES = ["success", "agent_error", "timeout", "transport_error", "protocol_error"]


def prime(service: str) -> None:
    """Creates this service's known label combinations with value 0 (real zeros: nothing has happened yet)."""
    from codeguardian.schemas.v1 import Decision, ScanType, Verdict, WorkflowStatus

    if service in AGENT_OPERATIONS:
        AGENT_ACTIVE.labels(service)
        for op in AGENT_OPERATIONS[service]:
            AGENT_DURATION.labels(service, op)
            for outcome in ("success", "failure"):
                AGENT_EXECUTIONS.labels(service, op, outcome)
    if service == "validator":
        for verdict in [*Verdict, "validation_unavailable"]:
            FINDINGS_VALIDATED.labels(str(verdict))
    if service == "orchestrator":
        for agent, ops in AGENT_OPERATIONS.items():
            for op in ops:
                AGENT_RETRIES.labels(agent, op)
                AGENT_CALL_DURATION.labels(agent, op)
                for outcome in CALL_OUTCOMES:
                    AGENT_CALLS.labels(agent, op, outcome)
        for decision in Decision:
            PR_DECISIONS.labels(decision.value)
        for scan_type in ScanType:
            for status in (WorkflowStatus.COMPLETED, WorkflowStatus.FAILED, WorkflowStatus.CANCELLED,
                           WorkflowStatus.AWAITING_APPROVAL, WorkflowStatus.SUPERSEDED):
                SCANS_FINISHED.labels(scan_type.value, status.value)


def install(app, service: str):
    """Wraps an ASGI app, publishes the service-info series and primes known series. Returns the wrapped app."""
    from codeguardian.common.config import get_settings

    s = get_settings()
    SERVICE_INFO.labels(service, _version(), s.event_bus_mode, s.llm_mode).set(1)
    prime(service)
    return MetricsMiddleware(app, service)


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("codeguardian")
    except Exception:  # noqa: BLE001
        return "dev"
