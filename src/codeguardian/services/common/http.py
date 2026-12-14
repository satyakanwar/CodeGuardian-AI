"""Shared HTTP conventions for every FastAPI service: error envelope, correlation IDs, user and service auth."""
from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from codeguardian.common.auth import AuthError, Principal, verify_service_token, verify_user_token
from codeguardian.common.logging import correlation_id_var

log = logging.getLogger(__name__)
SERVICE_TOKEN_HEADER = "x-service-token"  # noqa: S105 - header name
PUBLIC_PATHS = {"/health", "/ready", "/openapi.json", "/docs", "/docs/oauth2-redirect"}
bearer = HTTPBearer(auto_error=False)


class ApiError(HTTPException):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(status_code=status, detail={"code": code, "message": message, "details": details})


class PageOut(BaseModel):
    items: list[dict]
    next_cursor: str | None = None


def page_params(limit: int = 50, cursor: str | None = None) -> dict:
    if not 1 <= limit <= 200:
        raise ApiError(422, "invalid_limit", "limit must be between 1 and 200")
    return {"limit": limit, "cursor": cursor}


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if creds is None:
        raise ApiError(401, "unauthorized", "missing bearer token")
    try:
        return verify_user_token(creds.credentials)
    except AuthError as e:
        raise ApiError(401, "unauthorized", "invalid or expired token") from e


def require(role: str):
    def dep(user: Principal = Depends(current_user)) -> Principal:
        if not user.has_role(role):
            raise ApiError(403, "forbidden", f"requires role {role}")
        return user
    return dep


def caller_of(request: Request) -> str:
    return getattr(request.state, "caller", "")


def internal_only(*callers: str):
    """Route dependency: only the named services may call this (in addition to the app-wide check)."""
    def dep(request: Request) -> str:
        c = caller_of(request)
        if c not in callers:
            raise ApiError(403, "forbidden", f"caller '{c}' may not use this endpoint")
        return c
    return dep


def correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", "-")


def install_common(app: FastAPI, service: str, allowed_callers: set[str] | None) -> None:
    """Correlation IDs, service-token enforcement and the uniform error envelope."""

    @app.middleware("http")
    async def _middleware(request: Request, call_next):
        cid = request.headers.get("x-correlation-id") or uuid4().hex
        cid = cid[:64] if cid.replace("-", "").isalnum() else uuid4().hex
        request.state.correlation_id = cid
        correlation_id_var.set(cid)
        if allowed_callers is not None and request.url.path not in PUBLIC_PATHS:
            token = request.headers.get(SERVICE_TOKEN_HEADER, "")
            try:
                principal = verify_service_token(token, service)
            except AuthError:
                return JSONResponse({"error": {"code": "unauthorized", "message": "missing or invalid service token",
                                               "correlation_id": cid}}, status_code=401)
            if principal.name not in allowed_callers:
                return JSONResponse({"error": {"code": "forbidden", "message": f"caller '{principal.name}' not allowed",
                                               "correlation_id": cid}}, status_code=403)
            request.state.caller = principal.name
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = cid
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    def envelope(request: Request, status: int, code: str, message: str, details=None):
        return JSONResponse({"error": {"code": code, "message": message, "details": details,
                                       "correlation_id": getattr(request.state, "correlation_id", "-")}}, status_code=status)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        if isinstance(exc.detail, dict) and "code" in exc.detail:
            return envelope(request, exc.status_code, exc.detail["code"], exc.detail["message"], exc.detail.get("details"))
        return envelope(request, exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        details = [{"loc": e.get("loc"), "msg": e.get("msg")} for e in exc.errors()][:20]
        return envelope(request, 422, "validation_error", "request validation failed", details)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        from codeguardian.services.common.clients import ServiceCallError

        if isinstance(exc, ServiceCallError):  # propagate a downstream service's error envelope
            return envelope(request, exc.status, exc.code, exc.message)
        log.exception("unhandled error in %s", service)
        return envelope(request, 500, "internal_error", "an internal error occurred")
