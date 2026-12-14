"""Shared helpers for internal services: health/readiness routes and service-token middleware."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from codeguardian.common.auth import AuthError, verify_service_token
from codeguardian.common.logging import correlation_id_var, scan_id_var

log = logging.getLogger(__name__)

PUBLIC_PATHS = ("/health", "/ready", "/.well-known/agent-card.json")

ReadinessCheck = Callable[[], Awaitable[tuple[bool, str]]]


class ServiceAuthMiddleware(BaseHTTPMiddleware):
    """Requires a valid service token addressed to this service; optional caller allowlist."""

    def __init__(self, app, audience: str, allowed_callers: Iterable[str] | None = None):
        super().__init__(app)
        self.audience = audience
        self.allowed = set(allowed_callers) if allowed_callers else None

    async def dispatch(self, request: Request, call_next):
        if request.url.path in PUBLIC_PATHS:
            return await call_next(request)
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return JSONResponse({"error": {"code": "unauthorized", "message": "missing bearer token"}}, 401)
        try:
            principal = verify_service_token(header.split(" ", 1)[1], self.audience)
        except AuthError as e:
            log.warning("rejected service call: %s", e)
            return JSONResponse({"error": {"code": "unauthorized", "message": "invalid service token"}}, 401)
        if self.allowed is not None and principal.name not in self.allowed:
            log.warning("caller %s not allowed on %s", principal.name, self.audience)
            return JSONResponse({"error": {"code": "forbidden", "message": "caller not allowed"}}, 403)
        request.state.caller = principal.name
        correlation_id_var.set(request.headers.get("x-correlation-id", "-"))
        scan_id_var.set(request.headers.get("x-scan-id", "-"))
        return await call_next(request)


def health_routes(service: str, checks: list[ReadinessCheck] | None = None) -> list[Route]:
    async def health(_: Request):
        return JSONResponse({"status": "ok", "service": service})

    async def ready(_: Request):
        results = {}
        ok = True
        for check in checks or []:
            try:
                passed, detail = await check()
            except Exception as e:  # readiness must never raise
                passed, detail = False, f"{type(e).__name__}"
            results[check.__name__] = {"ok": passed, "detail": detail}
            ok &= passed
        return JSONResponse({"status": "ready" if ok else "not_ready", "service": service, "checks": results},
                            status_code=200 if ok else 503)

    return [Route("/health", health), Route("/ready", ready)]
