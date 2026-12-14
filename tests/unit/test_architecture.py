"""Architecture rules, enforced as tests."""
from __future__ import annotations

import ast
from pathlib import Path

from codeguardian.cli import SERVICES
from codeguardian.schemas.v1 import SUBSCRIPTIONS
from codeguardian.services.gateway.app import ROUTES, target_for
from codeguardian.storage.base import OWNERSHIP

SERVICES_DIR = Path(__file__).resolve().parents[2] / "src" / "codeguardian" / "services"
DOMAIN = {"auth", "repository", "scan", "findings", "memory", "reporting", "github_integration", "knowledge"}


def _imports(path: Path) -> set[str]:
    mods = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
        elif isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
    return mods


def test_services_do_not_import_each_other():
    """Services share only codeguardian.services.common (and shared libraries), never another service's code."""
    for pkg in SERVICES_DIR.iterdir():
        if not pkg.is_dir() or pkg.name in ("common", "__pycache__"):
            continue
        for f in pkg.rglob("*.py"):
            for m in _imports(f):
                if m.startswith("codeguardian.services."):
                    other = m.split(".")[2]
                    assert other in ("common", pkg.name), f"{f.relative_to(SERVICES_DIR)} imports {m}"


def test_domain_services_make_no_synchronous_calls_to_each_other():
    """Only the gateway, the orchestrator and documented edges use ServiceClient; this keeps the call graph acyclic."""
    allowed = {"github_integration": {"findings"}, "agents": {"reporting"}}
    for pkg in DOMAIN | {"agents"}:
        for f in (SERVICES_DIR / pkg).rglob("*.py"):
            text = f.read_text()
            for target in ("auth", "repository", "scan", "findings", "memory", "reporting", "github-integration",
                           "knowledge", "orchestrator"):
                if f'ServiceClient("{target}"' in text:
                    assert target in allowed.get(pkg, set()), f"{pkg} calls {target} synchronously"


def test_every_service_owns_distinct_data():
    owners = [o for o in OWNERSHIP if o != "codeguardian"]
    seen: dict[str, str] = {}
    for o in owners:
        for c in OWNERSHIP[o]:
            assert c not in seen, f"{c} owned by both {seen.get(c)} and {o}"
            seen[c] = o
    db_owners = {owner for _, _, owner in SERVICES.values()} - {"none"}
    assert db_owners <= set(OWNERSHIP)


def test_event_subscribers_are_real_services():
    assert set(SUBSCRIPTIONS) <= set(SERVICES)


def test_gateway_routes_every_prefix_to_an_existing_service():
    assert set(ROUTES.values()) <= set(SERVICES)
    assert target_for("/api/v1/scans/abc/findings") == "findings"
    assert target_for("/api/v1/scans/abc") == "scan"
    assert target_for("/api/v1/pull-requests/x/override") == "github-integration"
    assert target_for("/api/v1/unknown") is None


def test_azure_async_clients_have_their_http_transport():
    """azure-*.aio clients (Search, Cosmos, Blob, Service Bus) need aiohttp at runtime."""
    from azure.core.credentials import AzureKeyCredential
    from azure.core.pipeline.transport import AioHttpTransport  # noqa: F401
    from azure.search.documents.indexes.aio import SearchIndexClient

    client = SearchIndexClient("https://example.search.windows.net", AzureKeyCredential("x"))
    assert client is not None
