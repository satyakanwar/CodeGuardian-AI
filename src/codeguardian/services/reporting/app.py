"""Reporting service: owns report metadata and the report files (blob container 'reports')."""
from __future__ import annotations

import hashlib
import re

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel

from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.schemas.v1 import Report
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.http import ApiError, PageOut, current_user, internal_only, page_params
from codeguardian.storage import get_blob_store, get_store

NAME = "reporting"
router = APIRouter(prefix="/api/v1", tags=["reports"])
internal = APIRouter(prefix="/internal", tags=["internal"])
CONTENT_TYPES = {"json": "application/json", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}
_ID = re.compile(r"^(rpt|scan|repo)_[0-9a-f]{20}$")
MAX_FILE = 20 * 1024 * 1024


def _check_id(*ids: str) -> None:
    for i in ids:
        if not _ID.match(i):
            raise ApiError(422, "invalid_id", "invalid identifier")


async def _report(report_id: str) -> dict:
    rep = await get_store().get("reports", report_id)
    if not rep:
        raise ApiError(404, "not_found", "report not found")
    return rep


async def _content(rep: dict, fmt: str) -> tuple[bytes, dict]:
    meta = rep["formats"].get(fmt)
    if not meta:
        raise ApiError(404, "not_found", f"no {fmt} rendition")
    content = await get_blob_store().get(meta["blob_uri"])
    if hashlib.sha256(content).hexdigest() != meta["sha256"]:
        raise ApiError(500, "integrity_error", "stored report failed its integrity check")
    return content, meta


@router.get("/reports", response_model=PageOut)
async def list_reports(scan_id: str | None = None, page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("reports", {"scan_id": scan_id} if scan_id else None, order_by="generated_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


@router.get("/reports/{report_id}")
async def get_report(report_id: str, format: str | None = Query(None, pattern="^(json|html|pdf)$"),
                     _: Principal = Depends(current_user)):
    rep = await _report(report_id)
    if not format:
        return rep
    content, meta = await _content(rep, format)
    headers = {"Content-Disposition": f'{"inline" if format != "pdf" else "attachment"}; filename="{report_id}.{format}"',
               "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:"}
    return Response(content, media_type=meta["content_type"], headers=headers)


@internal.put("/files/{repository_id}/{scan_id}/{report_id}.{fmt}", dependencies=[Depends(internal_only("reporter"))])
async def put_file(repository_id: str, scan_id: str, report_id: str, fmt: str, request: Request):
    _check_id(repository_id, scan_id, report_id)
    if fmt not in CONTENT_TYPES:
        raise ApiError(422, "invalid_format", "format must be json, html or pdf")
    content = await request.body()
    if len(content) > MAX_FILE:
        raise ApiError(413, "too_large", "report file too large")
    uri = await get_blob_store().put(get_settings().reports_container, f"{repository_id}/{scan_id}/{report_id}.{fmt}",
                                     content, CONTENT_TYPES[fmt])
    return {"blob_uri": uri, "sha256": hashlib.sha256(content).hexdigest(), "content_type": CONTENT_TYPES[fmt],
            "size_bytes": len(content)}


@internal.post("/reports", status_code=201, dependencies=[Depends(internal_only("reporter"))])
async def create_report(report: Report):
    doc = report.model_dump(mode="json")
    await get_store().upsert("reports", {**doc, "id": report.id})
    return doc


@internal.get("/reports/{report_id}/files/{fmt}", dependencies=[Depends(internal_only("report-validator"))])
async def get_file(report_id: str, fmt: str):
    rep = await _report(report_id)
    meta = rep["formats"].get(fmt)
    if not meta:
        raise ApiError(404, "not_found", f"no {fmt} rendition")
    # raw bytes, no integrity check here: the Report Validation agent verifies hashes itself
    return Response(await get_blob_store().get(meta["blob_uri"]), media_type="application/octet-stream")


class ValidationIn(BaseModel):
    status: str
    errors: list[str] = []


@internal.patch("/reports/{report_id}/validation", dependencies=[Depends(internal_only("orchestrator"))])
async def set_validation(report_id: str, body: ValidationIn):
    rep = await _report(report_id)
    if body.status not in ("VALID", "REJECTED", "ERROR"):
        raise ApiError(422, "invalid_status", "status must be VALID, REJECTED or ERROR")
    rep.update(validation_status=body.status, validation_errors=body.errors[:100])
    await get_store().upsert("reports", rep)
    return rep


@internal.get("/reports", dependencies=[Depends(internal_only("gateway"))])
async def by_scan(scan_id: str):
    p = await get_store().query("reports", {"scan_id": scan_id}, order_by="generated_at", limit=1)
    return {"items": p.items}


def create_app():
    return create_service_app(NAME, [router, internal],
                              allowed_callers={"gateway", "orchestrator", "reporter", "report-validator"},
                              description="Report metadata and files (JSON, HTML, PDF) with integrity checks.")
