"""A transport or LLM failure on one finding must not fail the scan, and must never hide the finding."""
import asyncio

import pytest

from codeguardian.mcp_support import McpToolClient, McpTransportError, ToolCallError, root_cause
from codeguardian.schemas.v1 import Finding, Severity, Verdict
from codeguardian.services.agents import validator


def _finding(fp="fp1"):
    return Finding(scan_id="scan_1", category="secrets", severity=Severity.MAJOR, file_path="app.py", start_line=3,
                   end_line=3, title="Hard-coded password", rule_id="bandit:B105", source_tool="bandit",
                   evidence="PASSWORD = 'x'", cwe_id="798", fingerprint=fp)


def test_root_cause_unwraps_nested_exception_groups():
    exc = ExceptionGroup("unhandled errors in a TaskGroup", [ExceptionGroup("inner", [ConnectionResetError("reset by peer")])])
    assert root_cause(exc) == "ConnectionResetError: reset by peer"


def test_mcp_client_retries_transient_errors_then_reports_the_cause(monkeypatch):
    client = McpToolClient("http://127.0.0.1:1/mcp", "mcp-repository", "validator")
    calls = []

    async def flaky(tool, args):
        calls.append(tool)
        raise ExceptionGroup("unhandled errors in a TaskGroup", [ConnectionRefusedError("refused")])

    monkeypatch.setattr(client, "_call_once", flaky)
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda s: real_sleep(0))
    with pytest.raises(McpTransportError, match="ConnectionRefusedError: refused"):
        asyncio.run(client.call("read_file", {}))
    assert len(calls) == 3


def test_mcp_client_does_not_retry_tool_errors(monkeypatch):
    client = McpToolClient("http://x/mcp", "mcp-repository", "validator")
    calls = []

    async def tool_error(tool, args):
        calls.append(tool)
        raise ToolCallError(tool, "no such file")

    monkeypatch.setattr(client, "_call_once", tool_error)
    with pytest.raises(ToolCallError):
        asyncio.run(client.call("read_file", {}))
    assert len(calls) == 1


def test_one_failing_finding_stays_open_and_the_batch_completes(monkeypatch):
    async def boom(f, ws, repo, feedback):
        if f.fingerprint == "bad":
            raise McpTransportError("http://x", "read_file", ExceptionGroup("g", [TimeoutError("timed out")]))
        return validator.ValidatedFinding(**f.model_dump(), verdict=Verdict.TRUE_POSITIVE, evidence_verified=True)

    monkeypatch.setattr(validator, "_validate_one", boom)
    sem = asyncio.Semaphore(2)

    async def run():
        return await asyncio.gather(*(validator.validate_one(_finding(fp), "ws", None, {}, sem) for fp in ["ok", "bad"]))

    ok, bad = asyncio.run(run())
    assert ok.verdict == Verdict.TRUE_POSITIVE
    assert bad.verdict == Verdict.UNCERTAIN and bad.counts_as_open
    assert "TimeoutError: timed out" in bad.validation_reasoning


def test_validator_limits_concurrency(monkeypatch):
    active, peak = 0, 0

    async def slow(f, ws, repo, feedback):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return validator.ValidatedFinding(**f.model_dump(), verdict=Verdict.TRUE_POSITIVE, evidence_verified=True)

    monkeypatch.setattr(validator, "_validate_one", slow)

    async def run():
        sem = asyncio.Semaphore(4)
        await asyncio.gather(*(validator.validate_one(_finding(f"fp{i}"), "ws", None, {}, sem) for i in range(40)))

    asyncio.run(run())
    assert peak <= 4
