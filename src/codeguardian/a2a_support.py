"""A2A plumbing on top of the official a2a-sdk (A2A protocol 1.0, JSON-RPC binding).

Server side: every agent implements `handle(task: AgentTask) -> dict` and is wrapped into an
A2A AgentExecutor + agent card + JSON-RPC routes, behind service-token auth.
Client side: `A2AAgentClient.run()` sends an AgentTask as a JSON message part and returns the
AgentResult artifact. Payloads are JSON text parts (application/json) so integer fields survive
(proto Struct values would turn them into floats).
"""
from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import uuid4

import httpx
from a2a.client import ClientConfig, ClientFactory
from a2a.helpers.proto_helpers import get_text_parts, new_task_from_user_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentProvider,
    AgentSkill,
    HTTPAuthSecurityScheme,
    Message,
    Part,
    Role,
    SecurityRequirement,
    SecurityScheme,
    SendMessageRequest,
    StringList,
    TaskState,
)
from pydantic import ValidationError
from starlette.applications import Starlette

from codeguardian.common import metrics
from codeguardian.common.auth import issue_service_token
from codeguardian.common.logging import correlation_id_var, scan_id_var
from codeguardian.common.service_app import ReadinessCheck, ServiceAuthMiddleware, health_routes
from codeguardian.mcp_support import root_cause
from codeguardian.schemas.v1 import SCHEMA_VERSION, AgentError, AgentResult, AgentTask, TaskStatus

log = logging.getLogger(__name__)
JSON = "application/json"
RPC_PATH = "/a2a"


class AgentFailure(Exception):
    """Raised by agent handlers for expected, typed failures."""

    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


Handler = Callable[[AgentTask], Awaitable[dict[str, Any]]]


class _Executor(AgentExecutor):
    def __init__(self, agent_name: str, handler: Handler):
        self.agent_name = agent_name
        self.handler = handler

    async def execute(self, context: RequestContext, event_queue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        if not context.current_task:
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.start_work()
        started = time.monotonic()
        agent_task: AgentTask | None = None
        active = metrics.AGENT_ACTIVE.labels(self.agent_name)
        active.inc()
        try:
            raw = "".join(get_text_parts(context.message.parts))
            agent_task = AgentTask.model_validate_json(raw)
            correlation_id_var.set(agent_task.correlation_id)
            scan_id_var.set(agent_task.scan_id)
            if agent_task.agent_name != self.agent_name:
                raise AgentFailure("wrong_agent", f"task addressed to {agent_task.agent_name}")
            result_payload = await self.handler(agent_task)
            result = AgentResult(task_id=agent_task.task_id, scan_id=agent_task.scan_id,
                                 correlation_id=agent_task.correlation_id, agent_name=self.agent_name,
                                 status=TaskStatus.COMPLETED, result=result_payload,
                                 duration_ms=int((time.monotonic() - started) * 1000))
            await updater.add_artifact([Part(text=result.model_dump_json(), media_type=JSON)], name="agent-result")
            await updater.complete()
            self._observe(agent_task.operation, started, None)
        except (AgentFailure, ValidationError, Exception) as e:  # noqa: BLE001 - every failure is reported
            if isinstance(e, AgentFailure):
                err = AgentError(code=e.code, message=str(e)[:2000], retryable=e.retryable)
            elif isinstance(e, ValidationError):
                err = AgentError(code="invalid_input", message=str(e)[:2000], retryable=False)
            else:
                log.exception("agent %s crashed", self.agent_name)
                err = AgentError(code="internal_error", message=root_cause(e), retryable=True)
            result = AgentResult(task_id=agent_task.task_id if agent_task else "unknown",
                                 scan_id=agent_task.scan_id if agent_task else "unknown",
                                 correlation_id=agent_task.correlation_id if agent_task else "unknown",
                                 agent_name=self.agent_name, status=TaskStatus.FAILED, error=err,
                                 duration_ms=int((time.monotonic() - started) * 1000))
            await updater.add_artifact([Part(text=result.model_dump_json(), media_type=JSON)], name="agent-result")
            await updater.failed()
            self._observe(agent_task.operation if agent_task else "unknown", started, err.code)
        finally:
            active.dec()

    def _observe(self, operation: str, started: float, error: str | None) -> None:
        operation = operation[:40] if operation.replace("_", "").replace("-", "").isalnum() else "invalid"
        metrics.AGENT_DURATION.labels(self.agent_name, operation).observe(time.monotonic() - started)
        metrics.AGENT_EXECUTIONS.labels(self.agent_name, operation, "failure" if error else "success").inc()
        if error:
            metrics.AGENT_FAILURES.labels(self.agent_name, operation, error[:40]).inc()

    async def cancel(self, context: RequestContext, event_queue) -> None:
        if context.current_task:
            await TaskUpdater(event_queue, context.current_task.id, context.current_task.context_id).cancel()


def build_agent_card(name: str, description: str, url: str, skill_id: str, skill_description: str,
                     version: str = "1.0.0") -> AgentCard:
    return AgentCard(
        name=f"codeguardian.{name}",
        description=description,
        version=version,
        provider=AgentProvider(organization="CodeGuardian AI", url="https://github.com/"),
        supported_interfaces=[AgentInterface(url=url.rstrip("/") + RPC_PATH, protocol_binding="JSONRPC",
                                             protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False, push_notifications=False),
        security_schemes={"serviceBearer": SecurityScheme(http_auth_security_scheme=HTTPAuthSecurityScheme(
            scheme="bearer", bearer_format="JWT",
            description="Short-lived service token (Entra ID managed identity in Azure)"))},
        security_requirements=[SecurityRequirement(schemes={"serviceBearer": StringList(list=[])})],
        default_input_modes=[JSON],
        default_output_modes=[JSON],
        skills=[AgentSkill(id=skill_id, name=skill_id, description=skill_description, tags=["security", name],
                           input_modes=[JSON], output_modes=[JSON],
                           examples=[f"AgentTask schema {SCHEMA_VERSION} with agent_name={name}"])],
    )


def build_agent_app(name: str, card: AgentCard, handler: Handler, allowed_callers: set[str],
                    checks: list[ReadinessCheck] | None = None) -> Starlette:
    request_handler = DefaultRequestHandlerV2(agent_executor=_Executor(name, handler), task_store=InMemoryTaskStore(),
                                              agent_card=card)
    routes = create_agent_card_routes(card) + create_jsonrpc_routes(request_handler, rpc_url=RPC_PATH)
    routes += health_routes(name, checks)
    app = Starlette(routes=routes)
    app.add_middleware(ServiceAuthMiddleware, audience=name, allowed_callers=allowed_callers)
    return app


class A2ACallError(Exception):
    def __init__(self, message: str, retryable: bool):
        super().__init__(message)
        self.retryable = retryable


class A2AAgentClient:
    """Sends AgentTasks to a remote agent over A2A JSON-RPC and returns the AgentResult."""

    def __init__(self, base_url: str, agent_name: str, caller: str, timeout: float):
        self.base_url = base_url.rstrip("/")
        self.agent_name = agent_name
        self.caller = caller
        self.timeout = timeout

    async def run(self, task: AgentTask) -> AgentResult:
        token = issue_service_token(self.caller, self.agent_name)
        headers = {"Authorization": f"Bearer {token}", "x-correlation-id": task.correlation_id, "x-scan-id": task.scan_id}
        try:
            async with httpx.AsyncClient(headers=headers, timeout=httpx.Timeout(self.timeout, connect=10)) as hc:
                client = await ClientFactory(ClientConfig(streaming=False, httpx_client=hc)).create_from_url(self.base_url)
                request = SendMessageRequest(message=Message(
                    message_id=uuid4().hex, role=Role.ROLE_USER,
                    parts=[Part(text=task.model_dump_json(), media_type=JSON)],
                    metadata=None,
                ))
                final = None
                async for event in client.send_message(request):
                    if event.HasField("task"):
                        final = event.task
                    elif event.HasField("message"):
                        raise A2ACallError("agent replied with a message instead of a task", retryable=False)
                await client.close()
        except A2ACallError:
            raise
        except (httpx.TimeoutException, httpx.TransportError) as e:
            raise A2ACallError(f"transport error calling {self.agent_name}: {type(e).__name__}", retryable=True) from e
        except Exception as e:  # noqa: BLE001
            raise A2ACallError(f"A2A error calling {self.agent_name}: {type(e).__name__}: {str(e)[:300]}",
                               retryable=True) from e
        if final is None:
            raise A2ACallError("no task returned", retryable=True)
        texts = [t for a in final.artifacts if a.name == "agent-result" for t in get_text_parts(a.parts)]
        if not texts:
            raise A2ACallError(f"task ended in state {TaskState.Name(final.status.state)} without a result", retryable=True)
        try:
            result = AgentResult.model_validate_json(texts[-1])
        except ValidationError as e:
            raise A2ACallError(f"invalid AgentResult from {self.agent_name}: {e}", retryable=False) from e
        if result.task_id != task.task_id or result.agent_name != self.agent_name:
            raise A2ACallError("AgentResult does not match the task sent", retryable=False)
        return result


def make_task(agent_name: str, scan: dict, operation: str, payload: dict, attempt: int) -> AgentTask:
    return AgentTask(task_id=f"{scan['id']}:{agent_name}:{operation}:{attempt}", scan_id=scan["id"],
                     correlation_id=scan["correlation_id"], repository_id=scan["repository_id"],
                     commit_sha=scan.get("commit_sha"), agent_name=agent_name, operation=operation, payload=payload)
