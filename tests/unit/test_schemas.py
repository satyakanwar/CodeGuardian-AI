import pytest
from pydantic import ValidationError

from codeguardian.schemas.v1 import (
    Finding,
    ScanRequest,
    ScanType,
    Severity,
    ValidatedFinding,
    Verdict,
    compute_fingerprint,
)


def _finding(**kw):
    base = dict(scan_id="scan_1", category="injection", severity=Severity.MAJOR, file_path="app/db.py",
                start_line=10, end_line=10, title="SQL injection", rule_id="bandit:B608", source_tool="bandit",
                evidence='cur.execute(f"SELECT * FROM users WHERE id = {uid}")', cwe_id="89")
    base.update(kw)
    return Finding(**base)


def test_finding_normalises_cwe_and_fingerprint():
    f = _finding()
    assert f.cwe_id == "CWE-89"
    assert len(f.fingerprint) == 32
    assert f.source_tools == ["bandit"]


def test_fingerprint_ignores_whitespace_and_line_numbers():
    a = _finding(start_line=10, end_line=10)
    b = _finding(start_line=42, end_line=42, evidence='cur.execute(f"SELECT * FROM users WHERE id = {uid}")  ')
    assert a.fingerprint == b.fingerprint
    assert compute_fingerprint("r", "a.py", "x = 1") != compute_fingerprint("r", "b.py", "x = 1")


@pytest.mark.parametrize("path", ["/etc/passwd", "../secret.py", "a/../../b.py"])
def test_finding_rejects_paths_outside_repo(path):
    with pytest.raises(ValidationError):
        _finding(file_path=path)


def test_extra_fields_rejected():
    with pytest.raises(ValidationError):
        Finding.model_validate({**_finding().model_dump(), "hallucinated": True})


def test_scan_request_validation():
    with pytest.raises(ValidationError):
        ScanRequest(repository_url="https://github.com/a/b", branch="--upload-pack=evil")
    with pytest.raises(ValidationError):
        ScanRequest(repository_url="https://github.com/a/b", scan_type=ScanType.PR)
    with pytest.raises(ValidationError):
        ScanRequest(repository_url="https://github.com/a/b", commit_sha="abc")
    ScanRequest(repository_url="https://github.com/a/b", branch="feature/x")


def test_validated_finding_open_semantics():
    base = _finding().model_dump()
    fp = ValidatedFinding(**base, verdict=Verdict.FALSE_POSITIVE, evidence_verified=True)
    assert not fp.counts_as_open
    disputed = ValidatedFinding(**base, verdict=Verdict.FALSE_POSITIVE, evidence_verified=True, disputed=True)
    assert disputed.counts_as_open
