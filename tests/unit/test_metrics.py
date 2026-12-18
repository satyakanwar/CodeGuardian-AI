"""Prometheus instrumentation: /metrics, route templates (low cardinality), agent and LLM metrics."""
from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from prometheus_client import REGISTRY
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from codeguardian.common import metrics


def value(name: str, **labels) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://svc")


def _fastapi_app() -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/scans/{scan_id}")
    async def get_scan(scan_id: str):
        if scan_id == "boom":
            raise RuntimeError("boom")
        return {"id": scan_id}

    @app.post("/api/v1/echo")
    async def echo(body: dict):
        return body

    return app


async def test_metrics_endpoint_serves_prometheus_text():
    app = metrics.MetricsMiddleware(_fastapi_app(), "unit-a")
    async with _client(app) as c:
        await c.get("/api/v1/scans/1")
        r = await c.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert "codeguardian_http_requests_total" in r.text
    assert "process_cpu_seconds_total" in r.text or "python_info" in r.text


async def test_routes_are_templates_and_ids_never_become_labels():
    app = metrics.MetricsMiddleware(_fastapi_app(), "unit-b")
    async with _client(app) as c:
        for i in range(5):
            await c.get(f"/api/v1/scans/scan-{i}")
        await c.get("/no/such/path/xyz-123")
    assert value("codeguardian_http_requests_total", service="unit-b", method="GET",
                 route="/api/v1/scans/{scan_id}", status="200") == 5
    assert value("codeguardian_http_requests_total", service="unit-b", method="GET",
                 route="unmatched", status="404") == 1
    text = (await _client(metrics.MetricsMiddleware(_fastapi_app(), "x")).get("/metrics")).text
    assert "scan-3" not in text and "xyz-123" not in text


async def test_server_errors_counted_as_500_and_bytes_recorded():
    app = metrics.MetricsMiddleware(_fastapi_app(), "unit-c")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
                                 base_url="http://svc") as c:
        await c.get("/api/v1/scans/boom")
        await c.post("/api/v1/echo", json={"hello": "world"})
    assert value("codeguardian_http_requests_total", service="unit-c", method="GET",
                 route="/api/v1/scans/{scan_id}", status="500") == 1
    assert value("codeguardian_http_request_bytes_total", service="unit-c") >= len('{"hello":"world"}')
    assert value("codeguardian_http_response_bytes_total", service="unit-c") > 0
    assert value("codeguardian_http_requests_in_flight", service="unit-c") == 0


async def test_metrics_refused_through_reverse_proxy():
    app = metrics.MetricsMiddleware(_fastapi_app(), "unit-d")
    async with _client(app) as c:
        r = await c.get("/metrics", headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 404


async def test_starlette_fixed_routes_keep_their_path():
    async def health(_):
        return JSONResponse({"ok": True})

    app = metrics.MetricsMiddleware(Starlette(routes=[Route("/health", health)]), "unit-e")
    async with _client(app) as c:
        await c.get("/health")
    assert value("codeguardian_http_requests_total", service="unit-e", method="GET", route="/health",
                 status="200") == 1


def test_llm_tracking_counts_outcomes_and_tokens():
    with metrics.track_llm("triage", "unit-model"):
        pass
    with pytest.raises(TimeoutError), metrics.track_llm("triage", "unit-model"):
        raise TimeoutError
    metrics.record_tokens("unit-model", {"input_tokens": 120, "output_tokens": 30})

    class Usage:  # OpenAI SDK usage object
        prompt_tokens, completion_tokens = 5, 0

    metrics.record_tokens("unit-model", Usage())
    metrics.record_tokens("unit-model", None)
    assert value("codeguardian_llm_requests_total", operation="triage", model="unit-model", outcome="success") == 1
    assert value("codeguardian_llm_requests_total", operation="triage", model="unit-model",
                 outcome="error_timeout") == 1
    assert value("codeguardian_llm_tokens_total", model="unit-model", type="prompt") == 125
    assert value("codeguardian_llm_tokens_total", model="unit-model", type="completion") == 30
    assert value("codeguardian_llm_request_duration_seconds_count", operation="triage", model="unit-model") == 2


async def test_agent_executions_success_and_failure_are_recorded():
    from codeguardian.a2a_support import AgentFailure, _Executor

    calls = {"n": 0}

    async def handler(task):
        calls["n"] += 1
        if task.operation == "explode":
            raise AgentFailure("tool_failed", "the tool failed")
        return {"ok": True}

    ex = _Executor("unit-agent", handler)
    for op in ("scan", "explode"):
        await _run_executor(ex, op)
    assert calls["n"] == 2
    assert value("codeguardian_agent_executions_total", agent="unit-agent", operation="scan", outcome="success") == 1
    assert value("codeguardian_agent_executions_total", agent="unit-agent", operation="explode",
                 outcome="failure") == 1
    assert value("codeguardian_agent_failures_total", agent="unit-agent", operation="explode",
                 error_code="tool_failed") == 1
    assert value("codeguardian_agent_active_executions", agent="unit-agent") == 0
    assert value("codeguardian_agent_execution_duration_seconds_count", agent="unit-agent", operation="scan") == 1


async def _run_executor(ex, operation: str) -> None:
    from a2a.server.events import EventQueue
    from a2a.types import Message, Part, Role

    from codeguardian.a2a_support import JSON, make_task

    task = make_task("unit-agent", {"id": "s1", "correlation_id": "c1", "repository_id": "r1"}, operation, {}, 1)

    class Ctx:
        current_task = None
        message = Message(message_id="m1", role=Role.ROLE_USER, parts=[Part(text=task.model_dump_json(),
                                                                                 media_type=JSON)])

    queue = EventQueue()
    await ex.execute(Ctx(), queue)
    await asyncio.sleep(0)


async def test_azure_llm_records_tokens_and_rejects_unparsed_output():
    """The real adapter path with a stand-in chat model (no network): tokens come from the raw AIMessage."""
    from langchain_core.messages import AIMessage

    from codeguardian.llm.adapters import AzureOpenAILLM, Explanation

    class FakeModel:
        def __init__(self, parsed):
            self.parsed = parsed

        def with_structured_output(self, schema, include_raw=False):
            assert include_raw is True
            model = self

            class Runnable:
                async def ainvoke(self, _messages):
                    raw = AIMessage(content="{}", usage_metadata={"input_tokens": 40, "output_tokens": 9,
                                                                  "total_tokens": 49})
                    return {"raw": raw, "parsed": model.parsed, "parsing_error": None}
            return Runnable()

    llm = AzureOpenAILLM.__new__(AzureOpenAILLM)
    llm.deployment, llm._sem = "unit-gpt", asyncio.Semaphore(2)
    llm.model = FakeModel(Explanation(explanation="x"))
    out = await llm._structured(Explanation, "hi", "explain")
    assert out.explanation == "x"
    assert value("codeguardian_llm_tokens_total", model="unit-gpt", type="prompt") == 40
    assert value("codeguardian_llm_requests_total", operation="explain", model="unit-gpt", outcome="success") == 1

    llm.model = FakeModel(None)
    with pytest.raises(ValueError):
        await llm._structured(Explanation, "hi", "explain")
    assert value("codeguardian_llm_requests_total", operation="explain", model="unit-gpt",
                 outcome="invalid_output") == 1


def test_known_series_start_at_zero_so_the_first_event_is_counted():
    """A counter that first appears already at 1 hides its first event from increase(); primed series exist at 0."""
    metrics.prime("scanner")
    metrics.prime("orchestrator")
    metrics.prime("validator")
    assert REGISTRY.get_sample_value("codeguardian_agent_executions_total",
                                     {"agent": "scanner", "operation": "scan", "outcome": "success"}) is not None
    assert REGISTRY.get_sample_value("codeguardian_pr_decisions_total", {"decision": "BLOCK"}) is not None
    assert REGISTRY.get_sample_value("codeguardian_scans_finished_total",
                                     {"scan_type": "PR", "status": "COMPLETED"}) is not None
    assert REGISTRY.get_sample_value("codeguardian_findings_validated_total",
                                     {"verdict": "FALSE_POSITIVE"}) is not None
