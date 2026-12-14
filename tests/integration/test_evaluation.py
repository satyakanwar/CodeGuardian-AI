import shutil

import pytest

from codeguardian.devtools.evaluate import run

pytestmark = pytest.mark.tools


@pytest.mark.skipif(shutil.which("semgrep") is None or shutil.which("gitleaks") is None, reason="analysis tools missing")
async def test_controlled_test_set_metrics():
    r = await run()
    vuln, secure = r["repos"]["vulnerable-repo"], r["repos"]["secure-repo"]
    assert vuln["after_validation"]["recall"] >= 0.95, vuln
    assert vuln["after_validation"]["precision"] >= 0.9, vuln
    assert secure["after_validation"]["false_positives"] == 0, secure
    assert secure["before_validation"]["false_positives"] >= secure["after_validation"]["false_positives"]
    assert r["pr_decision_accuracy"] == 1.0
