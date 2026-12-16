"""Typed-ish REST clients for synchronous service-to-service calls.

Every call carries a short-lived service token addressed to the target service (X-Service-Token), the
correlation ID, and optionally the end user's bearer token so the target can re-check roles.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx

from codeguardian.common import metrics
from codeguardian.common.auth import issue_service_token
from codeguardian.common.config import get_settings
from codeguardian.common.logging import correlation_id_var

log = logging.getLogger(__name__)

SERVICE_URL_SETTINGS = {
    "auth": "auth_service_url",
    "repository": "repository_service_url",
    "scan": "scan_service_url",
    "findings": "findings_service_url",
    "reporting": "reporting_service_url",
    "github-integration": "github_integration_url",
    "knowledge": "knowledge_service_url",
    "memory": "memory_service_url",
    "orchestrator": "orchestrator_url",
}


class ServiceCallError(Exception):
    def __init__(self, service: str, status: int, code: str, message: str):
        super().__init__(f"{service}: {status} {code}: {message}")
        self.service, self.status, self.code, self.message = service, status, code, message


def service_url(target: str) -> str:
    return getattr(get_settings(), SERVICE_URL_SETTINGS[target]).rstrip("/")


class ServiceClient:
    def __init__(self, target: str, user_token: str | None = None, timeout: float = 30):
        self.target = target
        self.user_token = user_token
        self.timeout = timeout

    def _headers(self, extra: dict | None = None) -> dict:
        h = {"X-Service-Token": issue_service_token(get_settings().service_name, self.target),
             "X-Correlation-ID": correlation_id_var.get()}
        if self.user_token:
            h["Authorization"] = f"Bearer {self.user_token}"
        h.update(extra or {})
        return h

    async def raw(self, method: str, path: str, *, params=None, json=None, content=None, headers=None) -> httpx.Response:
        url = service_url(self.target) + path
        me = get_settings().service_name
        last: Exception | None = None
        for attempt in range(3):
            started = time.perf_counter()
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as c:
                    r = await c.request(method, url, params=params, json=json, content=content,
                                        headers=self._headers(headers))
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadError) as e:  # transient: retry
                last = e
                metrics.CLIENT_REQUESTS.labels(me, self.target, "connection_error").inc()
                await asyncio.sleep(0.3 * (attempt + 1))
            except httpx.HTTPError:
                metrics.CLIENT_REQUESTS.labels(me, self.target, "error").inc()
                raise
            else:
                metrics.CLIENT_DURATION.labels(me, self.target).observe(time.perf_counter() - started)
                metrics.CLIENT_REQUESTS.labels(me, self.target, f"{r.status_code // 100}xx").inc()
                return r
        raise ServiceCallError(self.target, 503, "service_unavailable", f"{self.target} unreachable: {type(last).__name__}")

    async def call(self, method: str, path: str, **kw) -> Any:
        r = await self.raw(method, path, **kw)
        if r.status_code >= 400:
            try:
                err = r.json().get("error", {})
            except ValueError:
                err = {}
            raise ServiceCallError(self.target, r.status_code, err.get("code", "error"), err.get("message", r.text[:200]))
        if r.status_code == 204 or not r.content:
            return None
        return r.json()

    async def get(self, path: str, **kw):
        return await self.call("GET", path, **kw)

    async def post(self, path: str, **kw):
        return await self.call("POST", path, **kw)

    async def put(self, path: str, **kw):
        return await self.call("PUT", path, **kw)

    async def patch(self, path: str, **kw):
        return await self.call("PATCH", path, **kw)
