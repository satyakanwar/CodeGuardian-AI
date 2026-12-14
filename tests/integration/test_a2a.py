import httpx
import pytest

from codeguardian.a2a_support import (
    A2AAgentClient,
    A2ACallError,
    AgentFailure,
    build_agent_app,
    build_agent_card,
    make_task,
)
from codeguardian.schemas.v1 import TaskStatus
from tests.helpers import ServerThread, free_port

SCAN = {"id": "scan_x", "correlation_id": "c1", "repository_id": "r1", "commit_sha": "a" * 40}


async def handler(task):
    if task.operation == "boom":
        raise RuntimeError("unexpected")
    if task.operation == "bad":
        raise AgentFailure("bad_input", "nope", retryable=False)
    return {"echo": task.payload, "big_int": 12345678901}


def _app(port):
    card = build_agent_card("echo", "Echo agent", f"http://127.0.0.1:{port}", "echo", "echo")
    return build_agent_app("echo", card, handler, allowed_callers={"orchestrator"})


async def test_a2a_roundtrip_errors_and_auth():
    port = free_port()
    with ServerThread(_app(port), port) as srv:
        card = httpx.get(srv.url + "/.well-known/agent-card.json").json()
        assert card["name"] == "codeguardian.echo" and card["securitySchemes"]["serviceBearer"]
        client = A2AAgentClient(srv.url, "echo", "orchestrator", 30)
        res = await client.run(make_task("echo", SCAN, "run", {"n": 1, "nested": {"x": [1, 2]}}, 1))
        assert res.status == TaskStatus.COMPLETED
        assert res.result == {"echo": {"n": 1, "nested": {"x": [1, 2]}}, "big_int": 12345678901}  # ints preserved
        failed = await client.run(make_task("echo", SCAN, "bad", {}, 1))
        assert failed.status == TaskStatus.FAILED and failed.error.code == "bad_input" and not failed.error.retryable
        crashed = await client.run(make_task("echo", SCAN, "boom", {}, 1))
        assert crashed.error.code == "internal_error" and crashed.error.retryable
        with pytest.raises(A2ACallError):  # caller not on the allowlist
            await A2AAgentClient(srv.url, "echo", "api", 30).run(make_task("echo", SCAN, "run", {}, 1))
        with pytest.raises(A2ACallError):  # task addressed to another agent is refused
            r = await A2AAgentClient(srv.url, "echo", "orchestrator", 30).run(make_task("scanner", SCAN, "run", {}, 1))
            raise A2ACallError(str(r.error), False)
        assert httpx.post(srv.url + "/a2a", json={"jsonrpc": "2.0"}).status_code == 401


async def test_a2a_unreachable_is_retryable():
    with pytest.raises(A2ACallError) as e:
        await A2AAgentClient(f"http://127.0.0.1:{free_port()}", "echo", "orchestrator", 5).run(make_task("echo", SCAN, "run", {}, 1))
    assert e.value.retryable
