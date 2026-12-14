import pytest

from codeguardian.common.config import get_settings
from codeguardian.policy.engine import GateInputs, OverrideError, check_override, evaluate, load_policy
from codeguardian.schemas.v1 import Decision, Severity, ValidatedFinding, Verdict


def vf(sev, verdict=Verdict.TRUE_POSITIVE, disputed=False, status="NEW"):
    return ValidatedFinding(scan_id="s", category="c", severity=sev, file_path="a.py", start_line=1, end_line=1,
                            title="t", rule_id="r", source_tool="bandit", verdict=verdict, evidence_verified=True,
                            disputed=disputed, status=status)


@pytest.fixture
def policy():
    return load_policy(get_settings().pr_policy_file)


def ok(findings, **kw):
    return GateInputs(scan_completed=True, validation_completed=True, report_validation_status="VALID",
                      findings=findings, **kw)


@pytest.mark.parametrize("sev,expected,conclusion", [
    (Severity.CRITICAL, Decision.BLOCK, "failure"),
    (Severity.MAJOR, Decision.BLOCK, "failure"),
    (Severity.MINOR, Decision.APPROVE_WITH_WARNING, "neutral"),
    (Severity.INFORMATIONAL, Decision.APPROVE, "success"),
])
def test_severity_table(policy, sev, expected, conclusion):
    d = evaluate(policy, ok([vf(sev)]))
    assert d.decision == expected and d.conclusion == conclusion


def test_no_findings_passes(policy):
    assert evaluate(policy, ok([])).decision == Decision.APPROVE


@pytest.mark.parametrize("kw", [
    dict(scan_completed=False), dict(validation_completed=False), dict(report_validation_status="REJECTED"),
    dict(report_validation_status=None), dict(findings=None),
])
def test_fail_closed(policy, kw):
    base = dict(scan_completed=True, validation_completed=True, report_validation_status="VALID", findings=[])
    base.update(kw)
    d = evaluate(policy, GateInputs(**base))
    assert d.decision == Decision.BLOCK and d.conclusion == "failure"


def test_false_positive_excluded_but_disputed_blocks(policy):
    assert evaluate(policy, ok([vf(Severity.CRITICAL, Verdict.FALSE_POSITIVE)])).decision == Decision.APPROVE
    d = evaluate(policy, ok([vf(Severity.CRITICAL, Verdict.FALSE_POSITIVE, disputed=True)]))
    assert d.decision == Decision.PENDING_REVIEW and d.conclusion == "action_required"


def test_uncertain_blocks_and_suppressed_does_not(policy):
    assert evaluate(policy, ok([vf(Severity.MAJOR, Verdict.UNCERTAIN)])).decision == Decision.BLOCK
    assert evaluate(policy, ok([vf(Severity.MAJOR, status="SUPPRESSED")])).decision == Decision.APPROVE


def test_override_rules(policy):
    with pytest.raises(OverrideError):
        check_override(policy, "bob", {"developer"}, "x" * 30, "alice")
    with pytest.raises(OverrideError):
        check_override(policy, "admin", {"security_admin"}, "too short", "alice")
    with pytest.raises(OverrideError):
        check_override(policy, "alice", {"security_admin"}, "x" * 30, "alice")
    check_override(policy, "admin", {"security_admin"}, "Accepted risk; tracked in SEC-123 for Q1 fix", "alice")
