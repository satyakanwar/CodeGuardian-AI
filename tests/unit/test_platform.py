from pathlib import Path

from codeguardian.common.platform import file_url_to_path, minimal_env, path_to_file_url, rmtree


def test_file_url_roundtrip(tmp_path):
    url = path_to_file_url(tmp_path)
    assert url.startswith("file:///")
    assert file_url_to_path(url).resolve() == tmp_path.resolve()


def test_minimal_env_has_no_credentials(monkeypatch):
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "secret")
    env = minimal_env("/tmp/x", {"A": "1"})
    assert "AZURE_OPENAI_API_KEY" not in env and env["A"] == "1" and env["HOME"] == "/tmp/x"


def test_rmtree_removes_read_only_files(tmp_path):
    d = tmp_path / "ro"
    d.mkdir()
    f = d / "obj"
    f.write_text("x")
    f.chmod(0o444)
    rmtree(d)
    assert not d.exists()
    rmtree(Path(tmp_path / "missing"))  # no error
