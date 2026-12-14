import pytest

from codeguardian.common.config import reset_settings_cache
from codeguardian.storage import reset_adapters


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own data dir and local adapters."""
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path / "data" / "workspaces"))
    monkeypatch.setenv("CG_ADAPTER_MODE", "local")
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("RAG_MODE", "local")
    monkeypatch.setenv("GITHUB_MODE", "mock")
    reset_settings_cache()
    reset_adapters()
    yield
    reset_settings_cache()
    reset_adapters()
