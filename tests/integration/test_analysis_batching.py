"""Long target lists are split into several tool runs (Windows' 32,767-character command-line limit)."""
import asyncio
import shutil

import pytest

from codeguardian.common.config import REPO_ROOT
from codeguardian.services.mcp_analysis import tools
from codeguardian.services.mcp_analysis.tools import Runner, _batches

pytestmark = pytest.mark.tools


def test_batches_respect_budget_and_keep_every_target():
    targets = [f"C:/very/long/path/number/{i:04d}/module.py" for i in range(2000)]
    cmd = ["semgrep", "scan", "--json"]
    batches = _batches(cmd, targets, budget=24_000)
    assert len(batches) > 1
    assert [t for b in batches for t in b] == targets
    assert all(sum(len(a) + 3 for a in cmd + b) <= 24_000 for b in batches)


def test_single_huge_target_still_runs():
    assert _batches(["x"], ["a" * 50_000], budget=100) == [["a" * 50_000]]


@pytest.mark.parametrize("tool", ["semgrep", "bandit", "ruff", "pylint"])
def test_batched_runs_find_the_same_issues(tool, monkeypatch, tmp_path):
    if shutil.which(tool) is None:
        pytest.skip(f"{tool} not installed")
    repo = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "samples" / "vulnerable-repo", repo)
    runner = Runner(REPO_ROOT / "rules", 300)
    whole = asyncio.run(runner.run(tool, repo))
    monkeypatch.setattr(tools, "CMDLINE_BUDGET", 400)  # forces one run per file or two
    assert len(_batches(["x"] * 10, tools._targets(repo, tools.SEMGREP_EXT))) > 1
    split = asyncio.run(runner.run(tool, repo))
    assert whole.status == split.status == "OK", (whole.errors, split.errors)
    key = lambda f: (f.rule_id, f.file_path, f.start_line)  # noqa: E731
    assert sorted(map(key, whole.findings)) == sorted(map(key, split.findings))
    if tool != "ruff":  # ruff (E9,F,B) has nothing to report on this sample
        assert whole.findings, "the vulnerable sample must produce findings"
