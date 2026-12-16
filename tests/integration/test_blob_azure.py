"""Azure Blob adapter against Azurite (skipped when Azurite is not running on 127.0.0.1:10000)."""
import asyncio
import socket

import pytest

from codeguardian.storage.azure import AzureBlobStore, FallbackBlobStore
from codeguardian.storage.local import LocalBlobStore

AZURITE = ("DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
           "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
           "BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;")


def _azurite_up() -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", 10000)) == 0


pytestmark = pytest.mark.skipif(not _azurite_up(), reason="Azurite not running")


def test_put_creates_the_container_and_round_trips(tmp_path):
    async def run():
        store = AzureBlobStore(connection_string=AZURITE, owner="reporting")
        uri = await store.put("reports", "repo1/scan1/r1.html", b"<h1>report</h1>", "text/html")
        assert uri.startswith("http://127.0.0.1:10000/devstoreaccount1/reports/")
        assert await store.get(uri) == b"<h1>report</h1>"
        assert await store.exists(uri)
        assert "devstoreaccount1" in await store.check()
    asyncio.run(run())


def test_reports_written_before_the_switch_stay_readable(tmp_path):
    async def run():
        local = LocalBlobStore(tmp_path, "reporting")
        old_uri = await local.put("reports", "old/report.json", b"{}", "application/json")
        hybrid = FallbackBlobStore(AzureBlobStore(connection_string=AZURITE, owner="reporting"), local)
        assert await hybrid.get(old_uri) == b"{}"            # old report from disk
        new_uri = await hybrid.put("reports", "new/report.json", b"[]", "application/json")
        assert new_uri.startswith("http") and await hybrid.get(new_uri) == b"[]"   # new report in Azure
    asyncio.run(run())


def test_ownership_is_enforced_in_azure_too():
    from codeguardian.storage.base import OwnershipError

    with pytest.raises(OwnershipError):
        asyncio.run(AzureBlobStore(connection_string=AZURITE, owner="reporting").put("checkpoints", "x", b"", "text/plain"))
