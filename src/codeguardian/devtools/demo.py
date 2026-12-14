"""DEV/DEMO helpers: build a local git repository from the sample apps and register a mock PR.

The demo repo has two commits:
  main    -> samples/secure-repo
  feature -> samples/vulnerable-repo (the pull request head)
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from codeguardian.common.config import REPO_ROOT
from codeguardian.common.platform import DEVNULL, path_to_file_url, rmtree

SAMPLES = REPO_ROOT / "samples"
_SAFE_ADDITION = (  # demo source text appended to app/db.py (a constant query, not built from input)
    "\n\ndef count_orders():\n    conn = get_connection()\n    cur = conn.cursor()\n"
    "    cur.execute(\"SELECT COUNT(*) FROM orders\")\n"  # noqa: S608
    "    return cur.fetchone()[0]\n"
)
_ENV = {"GIT_AUTHOR_NAME": "Demo Dev", "GIT_AUTHOR_EMAIL": "dev@example.com", "GIT_COMMITTER_NAME": "Demo Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com", "GIT_CONFIG_GLOBAL": DEVNULL, "GIT_CONFIG_NOSYSTEM": "1"}


def _git(args: list[str], cwd: Path) -> str:
    env = {**os.environ, **_ENV}
    return subprocess.run(["git", "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false", *args], cwd=cwd, env=env,
                          check=True, capture_output=True, text=True).stdout.strip()


def _replace_tree(src: Path, dst: Path) -> None:
    for item in dst.iterdir():
        if item.name != ".git":
            rmtree(item) if item.is_dir() else item.unlink()
    for item in src.iterdir():
        target = dst / item.name
        shutil.copytree(item, target) if item.is_dir() else shutil.copy2(item, target)


def build_demo_repo(root: Path, name: str = "demo-shop") -> dict:
    """Create (or recreate) the demo repo. Returns paths and SHAs."""
    repo = root / name
    if repo.exists():
        rmtree(repo)
    repo.mkdir(parents=True)
    _git(["init", "-q"], repo)
    _replace_tree(SAMPLES / "secure-repo", repo)
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "Initial secure version"], repo)
    base_sha = _git(["rev-parse", "HEAD"], repo)
    _git(["checkout", "-q", "-b", "feature/quick-fixes"], repo)
    _replace_tree(SAMPLES / "vulnerable-repo", repo)
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "Quick fixes for the demo (introduces vulnerabilities)"], repo)
    head_sha = _git(["rev-parse", "HEAD"], repo)
    changed = _git(["diff", "--name-status", "--no-renames", f"{base_sha}..{head_sha}"], repo)
    files = []
    for line in changed.splitlines():
        status, _, path = line.partition("\t")
        files.append({"path": path, "status": {"A": "added", "M": "modified", "D": "removed"}.get(status, "modified"),
                      "additions": 0, "deletions": 0, "patch": ""})
    # A harmless change on top of main (should pass the gate)
    _git(["checkout", "-q", "main"], repo)
    _git(["checkout", "-q", "-b", "feature/safe-change"], repo)
    db = repo / "app" / "db.py"
    db.write_text(db.read_text() + _SAFE_ADDITION)
    _git(["commit", "-q", "-am", "Add order counter"], repo)
    safe_sha = _git(["rev-parse", "HEAD"], repo)
    # A secret hidden behind an environment fallback: real, but the (mock) LLM wrongly disputes it -> human review
    _git(["checkout", "-q", "main"], repo)
    _git(["checkout", "-q", "-b", "feature/env-fallback"], repo)
    cfg = repo / "app" / "config.py"
    cfg.write_text(cfg.read_text() + '\nGITHUB_TOKEN = os.getenv("GITHUB_TOKEN") or "ghp_' + "R8f2Kq9LmZ3xT7vB1nW4pY6sD0hJ5cE2aU8g" + '"\n')
    _git(["commit", "-q", "-am", "Fallback token for local runs"], repo)
    disputed_sha = _git(["rev-parse", "HEAD"], repo)
    _git(["checkout", "-q", "main"], repo)

    def change(path: str) -> list[dict]:
        return [{"path": path, "status": "modified", "additions": 1, "deletions": 0, "patch": ""}]

    return {"path": repo, "url": path_to_file_url(repo), "base_sha": base_sha, "head_sha": head_sha, "changed_files": files,
            "full_name": f"demo/{name}", "safe_sha": safe_sha, "safe_changed_files": change("app/db.py"),
            "disputed_sha": disputed_sha, "disputed_changed_files": change("app/config.py")}
