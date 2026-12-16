"""RAG pipeline: extraction, heading-aware chunking, retrieval (local BM25 or Azure AI Search hybrid).

Local mode (RAG_MODE=local) is a clearly labelled development retriever; Azure mode uses an Azure OpenAI
embedding deployment and Azure AI Search hybrid (BM25 + vector, RRF) retrieval.
"""
from __future__ import annotations

import hashlib
import html
import logging
import math
import re
import xml.etree.ElementTree as ET  # noqa: S405 - parsing trusted, operator-supplied CWE XML
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from codeguardian.common.config import Settings, get_settings

log = logging.getLogger(__name__)
CHUNK_TOKENS = 800
OVERLAP_TOKENS = 100


@dataclass
class Chunk:
    id: str
    title: str
    content: str
    source: str
    source_url: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    doc_type: str = "guidance"
    score: float = 0.0


# ------------------------------------------------------------------ extraction & chunking
def _front_matter(text: str) -> tuple[dict, str]:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            return yaml.safe_load(text[3:end]) or {}, text[end + 4:]
    return {}, text


def extract(path: Path) -> list[tuple[dict, str]]:
    """Return (metadata, text) documents for a source file."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".xml":
        return _extract_cwe_xml(raw)
    if path.suffix in {".html", ".htm"}:
        raw = html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style).*?</\1>", " ", raw)))
    meta, body = _front_matter(raw)
    meta.setdefault("title", path.stem)
    return [(meta, body)]


def _extract_cwe_xml(raw: str) -> list[tuple[dict, str]]:
    docs = []
    root = ET.fromstring(raw)  # noqa: S314 - trusted MITRE catalogue supplied by operators
    for w in root.iter():
        if not w.tag.endswith("Weakness"):
            continue
        cwe = f"CWE-{w.get('ID')}"
        desc = " ".join(t.strip() for t in w.itertext() if t.strip())[:6000]
        docs.append(({"title": f"{cwe} {w.get('Name')}", "cwe": [cwe], "url": f"https://cwe.mitre.org/data/definitions/{w.get('ID')}.html"},
                     f"# {cwe}: {w.get('Name')}\n{desc}"))
    return docs


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+(?:-[0-9]+)?", text.lower())


def chunk(meta: dict, text: str, source: str) -> list[Chunk]:
    sections, current, heading = [], [], meta.get("title", source)
    for line in text.splitlines():
        if re.match(r"^#{1,3} ", line) and current:
            sections.append((heading, "\n".join(current)))
            current = []
        if re.match(r"^#{1,3} ", line):
            heading = line.lstrip("# ").strip()
        current.append(line)
    if current:
        sections.append((heading, "\n".join(current)))
    out: list[Chunk] = []
    buf: list[str] = []
    for _, body in sections:
        # turn markdown headings into "Heading:" labels so retrieved text reads as prose
        body = "\n".join(re.sub(r"^#{1,6}\s*(.+?)\s*$", r"\1:", ln) if re.match(r"^#{1,6} ", ln) else ln
                         for ln in body.splitlines())
        words = body.split()
        if len(buf) + len(words) > CHUNK_TOKENS and buf:
            out.append(buf)
            buf = buf[-OVERLAP_TOKENS:]
        buf += words
    if buf:
        out.append(buf)
    cwes = [str(c) for c in meta.get("cwe", [])]
    owasp = [str(o) for o in meta.get("owasp", [])]
    return [Chunk(id=hashlib.sha256(f"{source}#{i}".encode()).hexdigest()[:24], title=meta.get("title", source),
                  content=" ".join(words), source=source, source_url=meta.get("url"), cwe_ids=cwes, owasp=owasp,
                  doc_type="cwe" if cwes and source.startswith("cwe") else "guidance")
            for i, words in enumerate(out)]


def load_corpus(knowledge_dir: Path) -> list[Chunk]:
    chunks: list[Chunk] = []
    for path in sorted(knowledge_dir.rglob("*")):
        if path.suffix not in {".md", ".txt", ".html", ".htm", ".xml"} or path.name.startswith("."):
            continue
        rel = path.relative_to(knowledge_dir).as_posix()
        for meta, text in extract(path):
            chunks += chunk(meta, text, rel)
    return chunks


# ------------------------------------------------------------------ retrievers
class Retriever:
    name = "base"

    async def retrieve(self, query: str, cwe_ids: list[str] | None = None, k: int = 4) -> list[Chunk]:
        raise NotImplementedError


class LocalBM25Retriever(Retriever):
    """LOCAL MOCK RETRIEVER (development): BM25 over knowledge/ with a CWE filter boost."""

    name = "local-bm25 (MOCK RETRIEVER)"

    def __init__(self, chunks: list[Chunk]):
        self.chunks = chunks
        self.docs = [Counter(_tokens(c.title + " " + c.content)) for c in chunks]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lengths) / max(1, len(self.lengths))
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    async def retrieve(self, query, cwe_ids=None, k=4):
        q = _tokens(query)
        scored = []
        for i, (c, d) in enumerate(zip(self.chunks, self.docs, strict=True)):
            s = sum(self.idf.get(t, 0) * d[t] * 2.2 / (d[t] + 1.2 * (0.25 + 0.75 * self.lengths[i] / self.avg))
                    for t in q if t in d)
            if cwe_ids and set(cwe_ids) & set(c.cwe_ids):
                s += 8.0
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: -x[0])
        return [Chunk(**{**c.__dict__, "score": round(s, 3)}) for s, c in scored[:k]]


class AzureSearchRetriever(Retriever):
    """Azure AI Search hybrid retrieval (keyword + vector, fused by the service with RRF)."""

    name = "azure-ai-search (hybrid)"

    def __init__(self, s: Settings):
        from azure.core.credentials import AzureKeyCredential
        from azure.search.documents.aio import SearchClient

        cred = AzureKeyCredential(s.azure_search_api_key) if s.azure_search_api_key else _aio_credential(s)
        self.client = SearchClient(search_endpoint(s), s.azure_search_knowledge_index, cred,
                                   api_version=s.azure_search_api_version)
        self.embedder = Embedder(s)

    async def retrieve(self, query, cwe_ids=None, k=4):
        from azure.search.documents.models import VectorizedQuery

        vector = (await self.embedder.embed([query]))[0]
        flt = None
        if cwe_ids:
            safe = [c for c in cwe_ids if re.match(r"^CWE-\d+$", c)]
            flt = " or ".join(f"cwe_ids/any(c: c eq '{c}')" for c in safe) or None
        results = await self.client.search(
            search_text=query, vector_queries=[VectorizedQuery(vector=vector, k_nearest_neighbors=k * 2, fields="content_vector")],
            filter=flt, top=k, select=["id", "title", "content", "source", "source_url", "cwe_ids", "owasp", "doc_type"])
        out = []
        async for r in results:
            out.append(Chunk(id=r["id"], title=r["title"], content=r["content"], source=r["source"],
                             source_url=r.get("source_url"), cwe_ids=r.get("cwe_ids") or [], owasp=r.get("owasp") or [],
                             doc_type=r.get("doc_type", "guidance"), score=r.get("@search.score", 0.0)))
        if not out and cwe_ids:  # filter too strict: retry unfiltered
            return await self.retrieve(query, None, k)
        return out


def _aio_credential(s: Settings):
    from azure.identity.aio import DefaultAzureCredential

    return DefaultAzureCredential(managed_identity_client_id=s.azure_client_id or None)


class Embedder:
    def __init__(self, s: Settings):
        from codeguardian.common.azure_check import openai_client

        if s.azure_openai_api_key:
            self.client = openai_client(s)
        else:  # managed identity (Azure)
            from azure.identity import DefaultAzureCredential, get_bearer_token_provider
            from openai import AsyncAzureOpenAI

            from codeguardian.common.azure_check import openai_endpoint

            self.client = AsyncAzureOpenAI(
                azure_endpoint=openai_endpoint(s), api_version=s.azure_openai_api_version,
                azure_ad_token_provider=get_bearer_token_provider(
                    DefaultAzureCredential(managed_identity_client_id=s.azure_client_id or None),
                    "https://cognitiveservices.azure.com/.default"))
        self.deployment = s.azure_openai_embedding_deployment
        self.dimensions = s.embedding_dimensions

    async def embed(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), 16):
            from codeguardian.common import metrics

            with metrics.track_llm("embed", self.deployment):
                r = await self.client.embeddings.create(model=self.deployment, input=texts[i:i + 16],
                                                        dimensions=self.dimensions)
            metrics.record_tokens(self.deployment, getattr(r, "usage", None))
            out += [d.embedding for d in r.data]
        return out


class KnowledgeServiceRetriever(Retriever):
    """Agents' retriever: calls the Knowledge service's MCP tool `search_security_knowledge`."""

    def __init__(self, s: Settings):
        from codeguardian.mcp_support import McpToolClient

        self.client = McpToolClient(s.knowledge_service_url.rstrip("/") + "/tools/mcp", "knowledge", s.service_name, 60)
        self.name = "knowledge-service (MCP)"

    async def retrieve(self, query, cwe_ids=None, k=4):
        res = await self.client.call("search_security_knowledge", {"query": query, "cwe_ids": cwe_ids, "k": k})
        self.name = f"knowledge-service (MCP) -> {res.get('retriever', '?')}"
        return [Chunk(**h) for h in res.get("results", [])]


@lru_cache
def local_retriever() -> Retriever:
    """The index owned by this process (the Knowledge service, or agents in KNOWLEDGE_MODE=inprocess)."""
    s = get_settings()
    if s.rag_mode == "azure":
        return AzureSearchRetriever(s)
    log.info("Using LOCAL MOCK RETRIEVER (BM25 over %s)", s.knowledge_dir)
    return LocalBM25Retriever(load_corpus(s.knowledge_dir))


@lru_cache
def get_retriever() -> Retriever:
    s = get_settings()
    if s.knowledge_mode == "service" and s.service_name in ("scanner", "validator"):
        return KnowledgeServiceRetriever(s)
    return local_retriever()


# ------------------------------------------------------------------ Azure ingestion
def search_endpoint(s: Settings) -> str:
    """Validate and normalise AZURE_SEARCH_ENDPOINT to https://<name>.search.windows.net."""
    from urllib.parse import urlparse

    raw = (s.azure_search_endpoint or "").strip()
    u = urlparse(raw)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host.endswith(".search.windows.net"):
        raise ValueError(
            f"AZURE_SEARCH_ENDPOINT must look like https://<search-service-name>.search.windows.net "
            f"(got host {host or raw!r}). Use the 'Url' on the Search service's Overview page in the Azure "
            "portal, not an Azure OpenAI / AI Foundry endpoint.")
    if u.path not in ("", "/"):
        raise ValueError(f"AZURE_SEARCH_ENDPOINT must not contain a path (found {u.path!r}); "
                         f"use https://{host}")
    return f"https://{host}"


async def ingest_to_azure(s: Settings) -> dict:
    """Create/update the knowledge index and upload embedded chunks."""
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents.aio import SearchClient
    from azure.search.documents.indexes.aio import SearchIndexClient
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    cred = AzureKeyCredential(s.azure_search_api_key) if s.azure_search_api_key else _aio_credential(s)
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="source_url", type=SearchFieldDataType.String),
        SimpleField(name="doc_type", type=SearchFieldDataType.String, filterable=True),
        SearchField(name="cwe_ids", type=SearchFieldDataType.Collection(SearchFieldDataType.String), filterable=True),
        SearchField(name="owasp", type=SearchFieldDataType.Collection(SearchFieldDataType.String), filterable=True),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=s.embedding_dimensions, vector_search_profile_name="default"),
    ]
    index = SearchIndex(name=s.azure_search_knowledge_index, fields=fields, vector_search=VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
        profiles=[VectorSearchProfile(name="default", algorithm_configuration_name="hnsw")]))
    from azure.core.exceptions import ClientAuthenticationError, HttpResponseError

    endpoint = search_endpoint(s)
    chunks = load_corpus(s.knowledge_dir)
    # embed first: a wrong OpenAI deployment fails before anything is written to Search
    from codeguardian.common.azure_check import explain_openai_error

    try:
        vectors = await Embedder(s).embed([c.title + "\n" + c.content for c in chunks])
    except Exception as exc:
        if getattr(exc, "status_code", None) is None:
            raise
        raise RuntimeError(explain_openai_error(exc, "AZURE_OPENAI_EMBEDDING_DEPLOYMENT",
                                                s.azure_openai_embedding_deployment)) from exc
    if vectors and len(vectors[0]) != s.embedding_dimensions:
        raise ValueError(f"The embedding deployment returned {len(vectors[0])} dimensions but "
                         f"EMBEDDING_DIMENSIONS={s.embedding_dimensions}. Set EMBEDDING_DIMENSIONS={len(vectors[0])}.")
    try:
        async with SearchIndexClient(endpoint, cred, api_version=s.azure_search_api_version) as ic:
            await ic.get_service_statistics()          # proves the endpoint and key before changing anything
            await ic.create_or_update_index(index)
    except ClientAuthenticationError as exc:
        raise RuntimeError(f"Azure AI Search at {endpoint} rejected the credentials. AZURE_SEARCH_API_KEY must be "
                           "an ADMIN key (Search service > Keys), not a query key.") from exc
    except HttpResponseError as exc:
        if exc.status_code == 404:
            raise RuntimeError(f"Azure AI Search at {endpoint} answered 404. Check that the service name in "
                               "AZURE_SEARCH_ENDPOINT matches an existing Search service (portal > Search service > "
                               "Overview > Url).") from exc
        raise
    docs = [{"id": c.id, "title": c.title, "content": c.content, "source": c.source, "source_url": c.source_url,
             "doc_type": c.doc_type, "cwe_ids": c.cwe_ids, "owasp": c.owasp, "content_vector": v}
            for c, v in zip(chunks, vectors, strict=True)]
    async with SearchClient(endpoint, s.azure_search_knowledge_index, cred,
                            api_version=s.azure_search_api_version) as sc:
        for i in range(0, len(docs), 500):
            await sc.upload_documents(docs[i:i + 500])
    return {"search_endpoint": endpoint, "index": s.azure_search_knowledge_index, "chunks": len(docs),
            "embedding_dimensions": s.embedding_dimensions}
