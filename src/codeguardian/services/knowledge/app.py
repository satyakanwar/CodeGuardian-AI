"""Knowledge (RAG) service: owns the security knowledge index.

REST for the UI and internal callers; MCP (tool `search_security_knowledge`) for the agents.
RAG_MODE=local uses the labelled BM25 development retriever; RAG_MODE=azure uses Azure AI Search hybrid retrieval.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, Query
from mcp.server.fastmcp import Context
from pydantic import BaseModel, Field

from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.mcp_support import new_fastmcp, require_caller
from codeguardian.rag.pipeline import load_corpus, local_retriever
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.http import current_user, internal_only, require

NAME = "knowledge"
router = APIRouter(prefix="/api/v1", tags=["knowledge"])
internal = APIRouter(prefix="/internal", tags=["internal"])
AGENTS = {"scanner", "validator"}


class Hit(BaseModel):
    id: str
    title: str
    content: str
    source: str
    source_url: str | None = None
    cwe_ids: list[str] = []
    owasp: list[str] = []
    doc_type: str = "guidance"
    score: float = 0.0


class Hits(BaseModel):
    retriever: str
    results: list[Hit]


class RetrieveIn(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    cwe_ids: list[str] | None = None
    k: int = Field(default=4, ge=1, le=10)


async def _retrieve(query: str, cwe_ids: list[str] | None, k: int) -> Hits:
    r = local_retriever()
    chunks = await r.retrieve(query, cwe_ids, k)
    return Hits(retriever=r.name, results=[Hit(**c.__dict__) for c in chunks])


@router.get("/knowledge/documents")
async def documents(_: Principal = Depends(current_user)):
    docs: dict[str, dict] = {}
    for c in load_corpus(get_settings().knowledge_dir):
        d = docs.setdefault(c.source, {"source": c.source, "title": c.title, "url": c.source_url, "cwe_ids": c.cwe_ids,
                                       "owasp": c.owasp, "chunks": 0})
        d["chunks"] += 1
    return {"retriever": local_retriever().name, "documents": sorted(docs.values(), key=lambda d: d["source"])}


@router.get("/knowledge/search")
async def search(q: str = Query(min_length=2, max_length=300), cwe: str | None = None, _: Principal = Depends(current_user)):
    hits = await _retrieve(q, [cwe] if cwe else None, 5)
    return {"retriever": hits.retriever, "results": [{**h.model_dump(), "content": h.content[:800]} for h in hits.results]}


@router.post("/knowledge/ingest", summary="Index knowledge/ into Azure AI Search (security_admin, RAG_MODE=azure)")
async def ingest(_: Principal = Depends(require("security_admin"))):
    from codeguardian.rag.pipeline import ingest_to_azure

    return await ingest_to_azure(get_settings())


@internal.post("/retrieve", response_model=Hits, dependencies=[Depends(internal_only("scanner", "validator", "gateway"))])
async def retrieve(body: RetrieveIn):
    return await _retrieve(body.query, body.cwe_ids, body.k)


async def search_security_knowledge(query: str, ctx: Context, cwe_ids: list[str] | None = None, k: int = 4) -> Hits:
    """Retrieve OWASP/CWE/internal secure-coding guidance relevant to a finding."""
    require_caller(ctx, AGENTS)
    return await _retrieve(query[:1000], cwe_ids, max(1, min(k, 10)))


def create_app():
    server = new_fastmcp(NAME, "Security knowledge retrieval (OWASP, CWE, internal standards) for CodeGuardian agents.")
    server.add_tool(search_security_knowledge)
    mcp_app = server.streamable_http_app()

    @asynccontextmanager
    async def mcp_lifespan():
        async with server.session_manager.run():
            yield

    app = create_service_app(NAME, [router, internal], allowed_callers={"gateway", "scanner", "validator"},
                             description="RAG over OWASP/CWE/internal guidance: REST and MCP.", owns_data=False,
                             extra_lifespan=mcp_lifespan)

    # MCP endpoint at /tools/mcp; the app-wide X-Service-Token check authenticates the caller first.
    app.mount("/tools", mcp_app)
    return app
