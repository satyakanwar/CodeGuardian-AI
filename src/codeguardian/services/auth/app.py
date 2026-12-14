"""Authentication service: development sign-in, current user, and Entra group -> role mappings.

User tokens are stateless JWTs, so the gateway and every service verify them locally with the shared
codeguardian.common.auth module; this service never sits on the request path of other calls.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from codeguardian.common.auth import Principal, issue_dev_user_token
from codeguardian.common.config import get_settings
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.audit import emit_audit
from codeguardian.services.common.http import ApiError, current_user, require
from codeguardian.storage import get_store

NAME = "auth"
router = APIRouter(prefix="/api/v1", tags=["auth"])


class DevTokenIn(BaseModel):
    user: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.@-]+$")
    role: str = Field(pattern=r"^(viewer|developer|security_admin)$")


class RoleMappingIn(BaseModel):
    group_id: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9-]+$")
    role: str = Field(pattern=r"^(viewer|developer|security_admin)$")


@router.post("/auth/dev-token", summary="DEV ONLY: issue a local user token")
async def dev_token(body: DevTokenIn):
    if get_settings().auth_mode != "dev":
        raise ApiError(404, "not_found", "dev tokens are disabled")
    return {"access_token": issue_dev_user_token(body.user, [body.role]), "token_type": "bearer",
            "warning": "development token - AUTH_MODE=dev"}


@router.get("/me")
async def me(user: Principal = Depends(current_user)):
    return {"subject": user.subject, "name": user.name, "roles": sorted(user.roles)}


@router.get("/auth/role-mappings", summary="Entra group -> CodeGuardian role mappings")
async def list_mappings(_: Principal = Depends(require("security_admin"))):
    return {"items": await get_store().query_all("role_mappings", order_by="group_id", descending=False)}


@router.put("/auth/role-mappings", summary="Map an Entra group to a role (security_admin, audited)")
async def put_mapping(body: RoleMappingIn, user: Principal = Depends(require("security_admin"))):
    doc = {"id": body.group_id, "group_id": body.group_id, "role": body.role, "updated_by": user.name}
    await get_store().upsert("role_mappings", doc)
    await emit_audit(user.name, "role_mapping_set", "role_mapping", body.group_id, after={"role": body.role})
    return doc


def create_app():
    return create_service_app(NAME, [router], allowed_callers={"gateway"},
                              description="Sign-in (dev), current user and role mappings.")
