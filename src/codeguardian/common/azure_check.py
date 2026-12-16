"""Connectivity checks for the Azure OpenAI / Azure AI Search settings.

Used by `codeguardian check-azure` and by `codeguardian ingest` to turn the services' generic
"404 Resource not found" into an explanation of which setting is wrong. Never prints keys.
"""
from __future__ import annotations

from urllib.parse import urlparse

from codeguardian.common.config import Settings

OPENAI_HOST_SUFFIXES = (".openai.azure.com", ".cognitiveservices.azure.com", ".services.ai.azure.com")


class AzureConfigError(ValueError):
    """A setting is wrong; the message says which one and how to fix it."""


def openai_endpoint(s: Settings) -> str:
    """Validate AZURE_OPENAI_ENDPOINT and return it as https://<host>/ (the form the OpenAI client expects)."""
    raw = (s.azure_openai_endpoint or "").strip()
    u = urlparse(raw)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host.endswith(OPENAI_HOST_SUFFIXES):
        raise AzureConfigError(
            f"AZURE_OPENAI_ENDPOINT must look like https://<resource-name>.openai.azure.com/ (got {host or raw!r}).")
    if u.path not in ("", "/"):
        raise AzureConfigError(
            f"AZURE_OPENAI_ENDPOINT must be the resource address only, without a path (found {u.path!r}). "
            f"Use https://{host}/ . A Foundry *project* endpoint (/api/projects/...) or a full deployment "
            "URL (/openai/deployments/...) will not work here.")
    return f"https://{host}/"


V1 = "v1"  # AZURE_OPENAI_API_VERSION=v1 -> the Foundry /openai/v1/ API (works for every Foundry chat model)
NEWER_PREVIEW = "2025-04-01-preview"


def is_reasoning_model(s: Settings) -> bool:
    """gpt-5 / o-series models reject temperature and take reasoning_effort instead."""
    name = (s.azure_openai_chat_model or s.azure_openai_chat_deployment).lower()
    return name.startswith(("gpt-5", "o1", "o3", "o4"))


def openai_client(s: Settings, api_version: str | None = None):
    """Async OpenAI client for the configured endpoint; api_version 'v1' uses the /openai/v1/ API."""
    from openai import AsyncAzureOpenAI, AsyncOpenAI

    version = api_version or s.azure_openai_api_version
    endpoint = openai_endpoint(s)
    if version == V1:
        if not s.azure_openai_api_key:
            raise AzureConfigError("AZURE_OPENAI_API_VERSION=v1 needs AZURE_OPENAI_API_KEY.")
        return AsyncOpenAI(base_url=f"{endpoint}openai/v1/", api_key=s.azure_openai_api_key)
    return AsyncAzureOpenAI(azure_endpoint=endpoint, api_key=s.azure_openai_api_key or None, api_version=version)


def explain_openai_error(exc: Exception, setting: str, deployment: str) -> str:
    status = getattr(exc, "status_code", None)
    text = str(exc)
    if status == 404 and "DeploymentNotFound" in text:
        return (f"{setting}={deployment!r} does not exist on this resource. Use the exact deployment name shown in "
                "Azure AI Foundry > Deployments (it can differ from the model name).")
    if status == 404:
        return ("Azure OpenAI answered 404 'Resource not found'. Usually AZURE_OPENAI_ENDPOINT points at the wrong "
                "resource (copy the endpoint from Foundry > your deployment > 'Target URI', keep only "
                "https://<name>.openai.azure.com/) or AZURE_OPENAI_API_VERSION is not supported "
                "(2024-10-21 is GA). Also check the deployment name in " + setting + ".")
    if status in (401, 403):
        return "Azure OpenAI rejected the key. AZURE_OPENAI_API_KEY must be a key of the same resource as the endpoint."
    if status == 400 and "dimensions" in text.lower():
        return ("The embedding model does not accept a custom size. Use text-embedding-3-small/-large, or set "
                "EMBEDDING_DIMENSIONS to the model's native size.")
    return f"{type(exc).__name__}: {text[:300]}"


async def _try_chat(s: Settings, version: str) -> str:
    client = openai_client(s, version)
    r = await client.chat.completions.create(model=s.azure_openai_chat_deployment,
                                             messages=[{"role": "user", "content": "Reply with OK"}])
    return r.model


async def check_chat(s: Settings) -> dict:
    if not s.azure_openai_chat_deployment:
        return {"ok": False, "error": "AZURE_OPENAI_CHAT_DEPLOYMENT is empty."}
    base = {"deployment": s.azure_openai_chat_deployment, "api_version": s.azure_openai_api_version}
    try:
        return {"ok": True, **base, "model": await _try_chat(s, s.azure_openai_api_version)}
    except AzureConfigError as exc:
        return {"ok": False, **base, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - reported to the user, not swallowed
        first = exc
    if getattr(first, "status_code", None) == 404:
        # same endpoint/key/deployment, different API: tells "wrong name" apart from "model needs a newer API"
        for version in (NEWER_PREVIEW, V1):
            if version == s.azure_openai_api_version:
                continue
            try:
                model = await _try_chat(s, version)
                return {"ok": False, **base, "works_with_api_version": version, "model": model,
                        "error": f"The deployment works with AZURE_OPENAI_API_VERSION={version}. "
                                 f"Set that in .env (the embeddings keep working with it too)."}
            except Exception:  # noqa: BLE001, S112 - diagnostic probe
                continue
    return {"ok": False, **base, "error": explain_openai_error(first, "AZURE_OPENAI_CHAT_DEPLOYMENT",
                                                              s.azure_openai_chat_deployment)}


async def check_embeddings(s: Settings) -> dict:
    if not s.azure_openai_embedding_deployment:
        return {"ok": False, "error": "AZURE_OPENAI_EMBEDDING_DEPLOYMENT is empty."}
    try:
        client = openai_client(s)
        r = await client.embeddings.create(model=s.azure_openai_embedding_deployment, input=["ping"],
                                           dimensions=s.embedding_dimensions)
        return {"ok": True, "deployment": s.azure_openai_embedding_deployment, "dimensions": len(r.data[0].embedding)}
    except AzureConfigError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": explain_openai_error(exc, "AZURE_OPENAI_EMBEDDING_DEPLOYMENT",
                                                          s.azure_openai_embedding_deployment)}


async def check_search(s: Settings) -> dict:
    from azure.core.credentials import AzureKeyCredential
    from azure.core.exceptions import ResourceNotFoundError
    from azure.search.documents.indexes.aio import SearchIndexClient

    from codeguardian.rag.pipeline import search_endpoint

    if not s.azure_search_api_key:
        return {"ok": False, "error": "AZURE_SEARCH_API_KEY is empty."}
    try:
        endpoint = search_endpoint(s)
        async with SearchIndexClient(endpoint, AzureKeyCredential(s.azure_search_api_key),
                                     api_version=s.azure_search_api_version) as ic:
            await ic.get_service_statistics()
            try:
                await ic.get_index(s.azure_search_knowledge_index)
                present = True
            except ResourceNotFoundError:
                present = False
        return {"ok": True, "endpoint": endpoint, "knowledge_index": s.azure_search_knowledge_index,
                "knowledge_index_present": present}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        status = getattr(exc, "status_code", None)
        if status in (401, 403):
            return {"ok": False, "error": "Azure AI Search rejected AZURE_SEARCH_API_KEY (use an ADMIN key)."}
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}


async def check_blob(s: Settings) -> dict:
    from codeguardian.storage import blob_mode

    if blob_mode() != "azure":
        return {"ok": None, "skipped": "BLOB_MODE is local (reports stored on disk)"}
    if not (s.azure_storage_connection_string or s.azure_storage_account_url):
        return {"ok": False, "error": "Set AZURE_STORAGE_CONNECTION_STRING (local) or AZURE_STORAGE_ACCOUNT_URL (managed identity)."}
    try:
        from codeguardian.storage.azure import AzureBlobStore

        store = AzureBlobStore(s.azure_storage_account_url, s.azure_storage_connection_string, s.azure_client_id, "reporting")
        return {"ok": True, "account": await store.check()}
    except Exception as exc:  # noqa: BLE001
        status = getattr(exc, "status_code", None)
        if status in (401, 403):
            return {"ok": False, "error": "Blob Storage rejected the credentials: check the connection string / account key."}
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}


async def check_all(s: Settings) -> dict:
    out = {"endpoint": None, "chat": await check_chat(s), "embeddings": await check_embeddings(s)}
    try:
        out["endpoint"] = openai_endpoint(s)
    except AzureConfigError:
        pass
    out["search"] = await check_search(s) if s.azure_search_endpoint else {"ok": None, "skipped": "no endpoint set"}
    out["blob_storage"] = await check_blob(s)
    return out
