import pytest

from codeguardian.common.auth import (
    AuthError,
    Principal,
    issue_dev_user_token,
    issue_service_token,
    verify_service_token,
    verify_user_token,
)
from codeguardian.common.logging import mask_secrets


@pytest.mark.parametrize("raw,leak", [
    ("Authorization: Bearer abcdefghijklmnop123", "abcdefghijklmnop123"),
    ("password=SuperSecret123", "SuperSecret123"),
    ("key AKIAABCDEFGHIJKLMNOP used", "ABCDEFGHIJKLMNOP"),
    ("token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_mask_secrets(raw, leak):
    assert leak not in mask_secrets(raw)


def test_service_token_roundtrip_and_audience():
    tok = issue_service_token("orchestrator", "scanner")
    assert verify_service_token(tok, "scanner").name == "orchestrator"
    with pytest.raises(AuthError):
        verify_service_token(tok, "pr-gate")


def test_user_token_roles():
    tok = issue_dev_user_token("alice", ["developer"])
    p = verify_user_token(tok)
    assert p.has_role("viewer") and p.has_role("developer") and not p.has_role("security_admin")
    with pytest.raises(AuthError):
        verify_user_token(issue_service_token("x", "y"))


def test_principal_role_hierarchy():
    assert Principal("a", {"security_admin"}).has_role("developer")
