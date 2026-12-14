"""Authentication for users (API) and services (A2A / MCP internal calls).

Users:
  * AUTH_MODE=dev   -> HS256 tokens issued by /api/v1/auth/dev-token (DEV ONLY, refused when APP_ENV=azure)
  * AUTH_MODE=entra -> Microsoft Entra ID access tokens validated against the tenant JWKS; app roles claim.
Services:
  * INTERNAL_AUTH_MODE=shared_secret    -> short-lived HS256 JWT (sub=caller, aud=target) (local/dev)
  * INTERNAL_AUTH_MODE=managed_identity -> Entra token from the caller's managed identity, audience per service
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from functools import lru_cache

import jwt

from codeguardian.common.config import Settings, get_settings

SERVICE_TOKEN_TTL = 300


class AuthError(Exception):
    pass


@dataclass
class Principal:
    subject: str
    roles: set[str] = field(default_factory=set)
    name: str = ""
    kind: str = "user"  # user | service

    def has_role(self, role: str) -> bool:
        order = ["viewer", "developer", "security_admin"]
        if role in self.roles:
            return True
        if role in order:
            return any(r in order and order.index(r) >= order.index(role) for r in self.roles)
        return False


# ------------------------------------------------------------------ service-to-service
def issue_service_token(caller: str, audience: str, settings: Settings | None = None) -> str:
    s = settings or get_settings()
    if s.internal_auth_mode == "managed_identity":
        return _mi_token(f"{s.internal_token_audience_prefix}/{audience}/.default", s.azure_client_id)
    now = int(time.time())
    payload = {"sub": caller, "aud": f"cg:{audience}", "iat": now, "exp": now + SERVICE_TOKEN_TTL, "typ": "svc"}
    return jwt.encode(payload, s.internal_service_secret, algorithm="HS256")


def _mi_token(scope: str, client_id: str) -> str:  # pragma: no cover - requires Azure
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential(managed_identity_client_id=client_id or None).get_token(scope).token


def verify_service_token(token: str, audience: str, settings: Settings | None = None) -> Principal:
    s = settings or get_settings()
    try:
        if s.internal_auth_mode == "managed_identity":  # pragma: no cover - requires Azure
            claims = _verify_entra(token, f"{s.internal_token_audience_prefix}/{audience}", s)
            caller = claims.get("azp") or claims.get("appid") or claims.get("oid", "")
            # The caller's service name is carried as an app role assigned to its identity.
            roles = set(claims.get("roles", []))
            name = next((r.removeprefix("svc.") for r in roles if r.startswith("svc.")), caller)
            return Principal(subject=caller, roles=roles, name=name, kind="service")
        claims = jwt.decode(token, s.internal_service_secret, algorithms=["HS256"], audience=f"cg:{audience}")
        if claims.get("typ") != "svc":
            raise AuthError("not a service token")
        return Principal(subject=claims["sub"], name=claims["sub"], kind="service")
    except jwt.PyJWTError as e:
        raise AuthError(f"invalid service token: {e}") from e


# ------------------------------------------------------------------ users
def issue_dev_user_token(user: str, roles: list[str], settings: Settings | None = None, ttl: int = 8 * 3600) -> str:
    s = settings or get_settings()
    if s.auth_mode != "dev":
        raise AuthError("dev tokens are disabled")
    now = int(time.time())
    return jwt.encode(
        {"sub": user, "name": user, "roles": roles, "iat": now, "exp": now + ttl, "aud": "cg-api", "typ": "dev-user"},
        s.dev_jwt_secret,
        algorithm="HS256",
    )


def verify_user_token(token: str, settings: Settings | None = None) -> Principal:
    s = settings or get_settings()
    try:
        if s.auth_mode == "dev":
            claims = jwt.decode(token, s.dev_jwt_secret, algorithms=["HS256"], audience="cg-api")
            if claims.get("typ") != "dev-user":
                raise AuthError("not a user token")
        else:  # pragma: no cover - requires Entra
            claims = _verify_entra(token, s.entra_api_audience, s)
        return Principal(subject=claims["sub"], roles=set(claims.get("roles", [])),
                         name=claims.get("name") or claims.get("preferred_username") or claims["sub"])
    except jwt.PyJWTError as e:
        raise AuthError(f"invalid token: {e}") from e


@lru_cache
def _jwks_client(tenant_id: str):  # pragma: no cover - requires Entra
    return jwt.PyJWKClient(f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys")


def _verify_entra(token: str, audience: str, s: Settings) -> dict:  # pragma: no cover - requires Entra
    key = _jwks_client(s.entra_tenant_id).get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        key.key,
        algorithms=["RS256"],
        audience=audience,
        issuer=[f"https://login.microsoftonline.com/{s.entra_tenant_id}/v2.0", f"https://sts.windows.net/{s.entra_tenant_id}/"],
    )
