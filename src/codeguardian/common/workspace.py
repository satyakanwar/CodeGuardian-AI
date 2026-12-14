"""Safe repository workspaces: clone without executing anything, read files with path confinement."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from codeguardian.common.config import Settings
from codeguardian.common.platform import DEVNULL, file_url_to_path, minimal_env, rmtree

WORKSPACE_ID = re.compile(r"^ws_[0-9a-f]{24}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")

LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".java": "Java", ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".c": "C", ".h": "C",
    ".cpp": "C++", ".rs": "Rust", ".kt": "Kotlin", ".swift": "Swift", ".sh": "Shell", ".yml": "YAML",
    ".yaml": "YAML", ".json": "JSON", ".tf": "Terraform", ".bicep": "Bicep", ".html": "HTML", ".css": "CSS",
    ".sql": "SQL", ".md": "Markdown", ".toml": "TOML", ".cfg": "Config", ".ini": "Config",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}


class WorkspaceError(Exception):
    pass


@dataclass
class FileEntry:
    path: str
    size: int
    language: str | None
    binary: bool


def _git_env() -> dict[str, str]:
    """Environment for git that disables hooks, credential prompts, and external config."""
    import tempfile

    extra = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": DEVNULL,
             "GIT_LFS_SKIP_SMUDGE": "1", "GIT_PROTOCOL_FROM_USER": "0", "GCM_INTERACTIVE": "never"}
    for k in ("HTTPS_PROXY", "NO_PROXY", "https_proxy", "no_proxy"):
        if os.environ.get(k):
            extra[k] = os.environ[k]
    return minimal_env(tempfile.gettempdir(), extra)


_SAFE_GIT_OPTS = ["-c", f"core.hooksPath={DEVNULL}", "-c", "core.symlinks=false", "-c", "core.fsmonitor=false",
                  "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                  "-c", "submodule.recurse=false", "-c", "advice.detachedHead=false"]


def _git(args: list[str], cwd: Path | None, timeout: int, token: str | None = None, allow_file: bool = False) -> str:
    env = _git_env()
    cmd = ["git", *_SAFE_GIT_OPTS]
    if allow_file:  # dev-only local sample repositories (ALLOW_LOCAL_REPOS)
        cmd += ["-c", "protocol.file.allow=always"]
    if token:
        # Credentials are passed through an HTTP header for this invocation only, never stored in .git/config.
        import base64

        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cmd += ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
    proc = subprocess.run(cmd + args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise WorkspaceError(f"git {args[0]} failed: {proc.stderr.strip()[-300:]}")
    return proc.stdout


class WorkspaceManager:
    def __init__(self, settings: Settings):
        self.s = settings
        self.root = settings.workspace_root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ lifecycle
    def _validate_url(self, url: str) -> str:
        if re.match(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", url):
            return url + ".git"
        if url.startswith("file://") and self.s.allow_local_repos:
            p = file_url_to_path(url).resolve()
            allowed = [Path(r).resolve() for r in self.s.local_repo_roots.split(os.pathsep) if r]
            if not any(p == a or p.is_relative_to(a) for a in allowed):
                raise WorkspaceError("local repository path is outside LOCAL_REPO_ROOTS")
            return str(p)
        raise WorkspaceError("only https://github.com repositories may be cloned")

    def clone(self, url: str, ref: str | None, commit_sha: str | None, fetch_shas: list[str] | None = None,
              token: str | None = None) -> dict:
        self.cleanup_expired()
        source = self._validate_url(url)
        if ref and (not _REF.match(ref) or ".." in ref or ref.startswith("-")):
            raise WorkspaceError("invalid ref")
        for sha in [commit_sha, *(fetch_shas or [])]:
            if sha and not _SHA.match(sha):
                raise WorkspaceError("invalid commit sha")
        ws_id = "ws_" + hashlib.sha256(f"{source}|{ref}|{commit_sha}|{time.time_ns()}".encode()).hexdigest()[:24]
        path = self.root / ws_id
        repo = path / "repo"
        repo.mkdir(parents=True)
        t = self.s.tool_timeout_seconds
        try:
            _git(["init", "-q"], repo, t)
            _git(["remote", "add", "origin", source], repo, t)
            depth = [] if fetch_shas else ["--depth", "1"]
            target = commit_sha or ref or "HEAD"
            local = not source.startswith("https://")
            _git(["fetch", "-q", "--no-tags", "--no-recurse-submodules", *depth, "origin", target], repo, t, token, local)
            head = _git(["rev-parse", "FETCH_HEAD"], repo, t).strip()
            for sha in fetch_shas or []:
                _git(["fetch", "-q", "--no-tags", "--no-recurse-submodules", "origin", sha], repo, t, token, local)
            _git(["checkout", "-q", "--force", head], repo, t)
            if commit_sha and head != commit_sha:
                raise WorkspaceError("fetched commit does not match the requested commit_sha")
            self._enforce_limits(repo)
        except Exception:
            rmtree(path)
            raise
        meta = {"workspace_id": ws_id, "url": url, "ref": ref, "commit_sha": head, "created_at": time.time()}
        (path / "meta.json").write_text(json.dumps(meta))
        return meta

    def import_directory(self, src: Path) -> dict:
        """DEV/TEST helper: copy a local directory into a workspace (no git)."""
        ws_id = "ws_" + hashlib.sha256(f"{src}|{time.time_ns()}".encode()).hexdigest()[:24]
        repo = self.root / ws_id / "repo"
        shutil.copytree(src, repo, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        meta = {"workspace_id": ws_id, "url": f"dir://{src.name}", "ref": None, "commit_sha": None, "created_at": time.time()}
        (self.root / ws_id / "meta.json").write_text(json.dumps(meta))
        return meta

    def _enforce_limits(self, repo: Path) -> None:
        total, count = 0, 0
        for dirpath, dirnames, filenames in os.walk(repo):
            dirnames[:] = [d for d in dirnames if d != ".git"]
            for f in filenames:
                p = Path(dirpath) / f
                if p.is_symlink():
                    continue
                count += 1
                total += p.stat().st_size
                if count > self.s.max_files:
                    raise WorkspaceError(f"repository exceeds MAX_FILES={self.s.max_files}")
                if total > self.s.max_repo_size_mb * 1024 * 1024:
                    raise WorkspaceError(f"repository exceeds MAX_REPO_SIZE_MB={self.s.max_repo_size_mb}")

    def cleanup_expired(self) -> int:
        removed = 0
        cutoff = time.time() - self.s.workspace_ttl_minutes * 60
        for d in self.root.glob("ws_*"):
            try:
                created = json.loads((d / "meta.json").read_text())["created_at"]
            except Exception:  # noqa: BLE001
                created = d.stat().st_mtime
            if created < cutoff:
                rmtree(d)
                removed += 1
        return removed

    def delete(self, ws_id: str) -> None:
        rmtree(self.repo_path(ws_id).parent)

    # ------------------------------------------------------------------ access
    def repo_path(self, ws_id: str) -> Path:
        if not WORKSPACE_ID.match(ws_id or ""):
            raise WorkspaceError("invalid workspace id")
        p = (self.root / ws_id / "repo")
        if not p.is_dir():
            raise WorkspaceError("workspace not found or expired")
        return p

    def resolve(self, ws_id: str, rel: str) -> Path:
        repo = self.repo_path(ws_id).resolve()
        if not rel or rel.startswith("/") or "\x00" in rel:
            raise WorkspaceError("path must be relative to the repository root")
        rel = rel.replace("\\", "/")
        candidate = repo / rel
        # refuse symlinks anywhere along the path, then confirm confinement after resolution
        cur = repo
        for part in Path(rel).parts:
            cur = cur / part
            if cur.is_symlink():
                raise WorkspaceError("symlinks are not followed")
        resolved = candidate.resolve()
        if resolved != repo and repo not in resolved.parents:
            raise WorkspaceError("path escapes the workspace")
        if ".git" in Path(rel).parts:
            raise WorkspaceError("access to .git is not allowed")
        return resolved

    def list_files(self, ws_id: str, limit: int | None = None) -> list[FileEntry]:
        repo = self.repo_path(ws_id)
        out: list[FileEntry] = []
        for dirpath, dirnames, filenames in os.walk(repo):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
            for f in sorted(filenames):
                p = Path(dirpath) / f
                if p.is_symlink():
                    continue
                rel = p.relative_to(repo).as_posix()
                size = p.stat().st_size
                out.append(FileEntry(rel, size, LANG_BY_EXT.get(p.suffix.lower()), _is_binary(p)))
                if limit and len(out) >= limit:
                    return out
        return out

    def read_file(self, ws_id: str, rel: str, start_line: int = 1, end_line: int | None = None) -> dict:
        p = self.resolve(ws_id, rel)
        if not p.is_file():
            raise WorkspaceError("file not found")
        if p.stat().st_size > self.s.max_file_size_kb * 1024:
            raise WorkspaceError(f"file exceeds MAX_FILE_SIZE_KB={self.s.max_file_size_kb}")
        if _is_binary(p):
            raise WorkspaceError("binary file")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, start_line)
        end = len(lines) if end_line is None else min(len(lines), end_line)
        return {"path": rel, "total_lines": len(lines), "start_line": start, "end_line": end,
                "lines": [{"n": i, "text": lines[i - 1]} for i in range(start, end + 1)] if end >= start else []}

    def identify_languages(self, ws_id: str) -> dict:
        files = self.list_files(ws_id)
        counts = Counter(f.language for f in files if f.language and not f.binary)
        manifests = [f.path for f in files if Path(f.path).name in
                     {"requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "package.json", "go.mod", "pom.xml"}]
        return {"languages": dict(counts.most_common()), "file_count": len(files), "dependency_manifests": manifests}

    def diff(self, ws_id: str, base_sha: str, head_sha: str) -> dict:
        for sha in (base_sha, head_sha):
            if not _SHA.match(sha):
                raise WorkspaceError("invalid sha")
        repo = self.repo_path(ws_id)
        names = _git(["diff", "--name-status", "--no-renames", f"{base_sha}...{head_sha}"], repo, 120)
        files = []
        for line in names.splitlines():
            status, _, path = line.partition("\t")
            files.append({"status": status, "path": path})
        return {"base_sha": base_sha, "head_sha": head_sha, "files": files}


def _is_binary(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            return b"\x00" in fh.read(4096)
    except OSError:
        return True
