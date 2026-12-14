"""Factory for CodeGuardian FastAPI microservices: common middleware, health/readiness, outbox relay and
event consumer lifecycle."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse

from codeguardian.bus import Handler, get_bus, idempotent, relay_outbox
from codeguardian.common.config import get_settings
from codeguardian.services.common.http import install_common
from codeguardian.storage import get_store

log = logging.getLogger(__name__)
ReadyCheck = Callable[[], Awaitable[tuple[bool, str]]]


def create_service_app(name: str, routers: list[APIRouter], *, allowed_callers: set[str] | None,
                       description: str, consumer: Handler | None = None, owns_data: bool = True,
                       ready_checks: list[ReadyCheck] | None = None, extra_lifespan=None) -> FastAPI:
    stop = asyncio.Event()
    tasks: list[asyncio.Task] = []

    @asynccontextmanager
    async def lifespan(_):
        if owns_data:
            tasks.append(asyncio.create_task(relay_outbox(stop)))
        if consumer is not None:
            tasks.append(asyncio.create_task(_consume(name, consumer, stop)))
        if extra_lifespan is not None:
            async with extra_lifespan():
                yield
        else:
            yield
        stop.set()
        for t in tasks:
            try:
                await asyncio.wait_for(t, timeout=10)
            except (TimeoutError, asyncio.CancelledError):
                t.cancel()

    app = FastAPI(title=f"CodeGuardian {name} service", version="1.0.0", description=description, lifespan=lifespan)
    install_common(app, name, allowed_callers)

    @app.get("/health", tags=["health"])
    async def health():
        return {"status": "ok", "service": name}

    @app.get("/ready", tags=["health"])
    async def ready():
        checks: dict[str, dict] = {}
        if owns_data:
            try:
                await get_store().query("processed_events", limit=1)
                checks["database"] = {"ok": True, "detail": f"db owner {get_settings().db_owner}"}
            except Exception as e:  # noqa: BLE001
                checks["database"] = {"ok": False, "detail": type(e).__name__}
        for check in ready_checks or []:
            try:
                ok, detail = await check()
            except Exception as e:  # noqa: BLE001
                ok, detail = False, type(e).__name__
            checks[check.__name__] = {"ok": ok, "detail": detail}
        if consumer is not None:
            checks["event_bus"] = {"ok": True, "detail": get_bus().name}
        ok = all(c["ok"] for c in checks.values())
        return JSONResponse({"status": "ready" if ok else "not_ready", "service": name, "checks": checks},
                            status_code=200 if ok else 503)

    for r in routers:
        app.include_router(r)
    return app


async def _consume(name: str, handler: Handler, stop: asyncio.Event) -> None:
    wrapped = idempotent(handler)
    while not stop.is_set():
        try:
            await get_bus().consume(name, wrapped, stop)
        except Exception:  # noqa: BLE001 - broker restarts must not kill the service
            log.exception("event consumer for %s stopped; reconnecting", name)
            try:
                await asyncio.wait_for(stop.wait(), timeout=3)
            except TimeoutError:
                pass
