"""Static-analysis runners. None of them executes repository code.

Hardening applied to every tool:
  * argument arrays only (no shell), scrubbed environment, per-tool timeout, cwd in a private temp dir;
  * repository-supplied configuration is ignored (explicit platform config files, --isolated, explicit targets);
  * in-code suppression comments are ignored (--ignore-nosec, --disable-nosem, --ignore-noqa,
    --ignore-gitleaks-allow) so a pull request cannot silence the gate;
  * pip-audit runs with --disable-pip --no-deps on a pinned copy of the requirements: nothing is built
    or installed (building an sdist would execute its setup.py).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from codeguardian.common.platform import minimal_env, rmtree
from codeguardian.schemas.v1 import ToolFinding, ToolResult

PY_EXT = {".py"}
SEMGREP_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php"}
MAX_TARGETS = 5000
# Windows limits a command line to 32,767 characters; long target lists are split into several runs.
CMDLINE_BUDGET = 24_000 if os.name == "nt" else 1_000_000


def _env(home: str) -> dict[str, str]:
    env = minimal_env(home, {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off",
                             "PYTHONDONTWRITEBYTECODE": "1", "PIP_NO_INPUT": "1", "NO_COLOR": "1"})
    for k in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        if os.environ.get(k):
            env[k] = os.environ[k]  # pip-audit needs to reach the vulnerability service
    return env


def _run_sync(cmd: list[str], timeout: int, cwd: str) -> tuple[int, str, str]:
    exe = shutil.which(cmd[0], path=os.environ.get("PATH")) or cmd[0]  # resolves .exe/.cmd on Windows
    try:
        p = subprocess.run([exe, *cmd[1:]], cwd=cwd, env=_env(cwd), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(str(e)) from e
    return p.returncode or 0, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


async def _run(cmd: list[str], timeout: int, cwd: str) -> tuple[int, str, str]:
    # A worker thread works with every asyncio event loop (Windows selector loops cannot spawn subprocesses).
    return await asyncio.to_thread(_run_sync, cmd, timeout, cwd)


def _targets(repo: Path, exts: set[str]) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv", "venv", "__pycache__"}
                       and not (Path(dirpath) / d).is_symlink()]
        for f in filenames:
            p = Path(dirpath) / f
            if p.suffix in exts and not p.is_symlink():
                out.append(str(p))
    return sorted(out)[:MAX_TARGETS]


def _batches(cmd: list[str], targets: list[str], budget: int | None = None) -> list[list[str]]:
    """Split targets so that no single command line exceeds the platform limit."""
    budget = budget or CMDLINE_BUDGET
    base = sum(len(a) + 3 for a in cmd)
    batches: list[list[str]] = [[]]
    size = base
    for t in targets:
        cost = len(t) + 3
        if batches[-1] and size + cost > budget:
            batches.append([])
            size = base
        batches[-1].append(t)
        size += cost
    return [b for b in batches if b]


async def _run_batched(cmd: list[str], targets: list[str], timeout: int, cwd: str) -> list[tuple[int, str, str]]:
    return [await _run([*cmd, *batch], timeout, cwd) for batch in _batches(cmd, targets)]


def _rel(repo: Path, path: str) -> str:
    p = Path(path)
    if not p.is_absolute():
        p = (repo / p)
    try:
        return p.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return Path(path).name


def snippet(repo: Path, rel: str, start: int, end: int, context: int = 0) -> str:
    try:
        p = (repo / rel).resolve()
        if repo.resolve() not in p.parents or p.is_symlink():
            return ""
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    s, e = max(1, start - context), min(len(lines), max(end, start) + context)
    return "\n".join(lines[s - 1:e])[:4000]


async def _version(cmd: list[str], tmp: str) -> str:
    try:
        _, out, err = await _run(cmd, 30, tmp)
        return (out or err).strip().splitlines()[0][:80]
    except Exception:  # noqa: BLE001
        return "unknown"


class Runner:
    def __init__(self, rules_dir: Path, timeout: int):
        self.rules = rules_dir.resolve()
        self.timeout = timeout

    async def run(self, tool: str, repo: Path) -> ToolResult:
        fn = getattr(self, f"_{tool.replace('-', '_')}")
        exe = {"pip-audit": "pip-audit"}.get(tool, tool)
        if shutil.which(exe) is None:
            return ToolResult(tool=tool, status="FAILED", errors=[f"{exe} is not installed in the analysis container"])
        started = time.monotonic()
        repo = repo.resolve()
        tmp = tempfile.mkdtemp(prefix=f"cg-{tool}-")
        try:
            result = await fn(repo, tmp)
        except TimeoutError:
            result = ToolResult(tool=tool, status="FAILED", errors=[f"{tool} timed out after {self.timeout}s"])
        except Exception as e:  # noqa: BLE001
            result = ToolResult(tool=tool, status="FAILED", errors=[f"{tool} crashed: {type(e).__name__}: {str(e)[:300]}"])
        finally:
            rmtree(Path(tmp))
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    # ------------------------------------------------------------------ semgrep
    async def _semgrep(self, repo: Path, tmp: str) -> ToolResult:
        targets = _targets(repo, SEMGREP_EXT)
        version = await _version(["semgrep", "--version"], tmp)
        if not targets:
            return ToolResult(tool="semgrep", version=version, status="OK")
        cmd = ["semgrep", "scan", "--config", str(self.rules / "semgrep"), "--json", "--metrics=off",
               "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--timeout", "60", "--quiet"]
        data: dict = {"results": [], "errors": []}
        for code, out, err in await _run_batched(cmd, targets, self.timeout, tmp):
            if code not in (0, 1) or not out.strip().startswith("{"):
                return ToolResult(tool="semgrep", version=version, status="FAILED", errors=[err[-500:] or f"exit {code}"])
            part = json.loads(out)
            data["results"] += part.get("results", [])
            data["errors"] += part.get("errors", [])
        findings = []
        for r in data.get("results", []):
            meta = r.get("extra", {}).get("metadata", {}) or {}
            rel = _rel(repo, r["path"])
            start, end = r["start"]["line"], r["end"]["line"]
            cwe = meta.get("cwe")
            cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
            findings.append(ToolFinding(
                rule_id=r["check_id"].split(".")[-1], file_path=rel, start_line=start, end_line=end,
                message=r.get("extra", {}).get("message", ""), tool_severity=r.get("extra", {}).get("severity", "WARNING"),
                tool_confidence=meta.get("confidence"), cwe_id=str(cwe) if cwe else None,
                category_hint=meta.get("category_cg"), snippet=snippet(repo, rel, start, end),
                metadata={k: meta[k] for k in ("codeguardian_severity", "title", "fix", "owasp") if k in meta}))
        errors = [e.get("message", "")[:200] for e in data.get("errors", []) if e.get("level") == "error"]
        return ToolResult(tool="semgrep", version=version, status="OK", findings=findings, errors=errors)

    # ------------------------------------------------------------------ bandit
    async def _bandit(self, repo: Path, tmp: str) -> ToolResult:
        targets = _targets(repo, PY_EXT)
        version = await _version(["bandit", "--version"], tmp)
        if not targets:
            return ToolResult(tool="bandit", version=version, status="OK")
        cmd = ["bandit", "-f", "json", "-q", "--ignore-nosec", "-c", str(self.rules / "bandit.yaml")]
        data: dict = {"results": [], "errors": []}
        for code, out, err in await _run_batched(cmd, targets, self.timeout, tmp):
            if code not in (0, 1) or not out.strip().startswith("{"):
                return ToolResult(tool="bandit", version=version, status="FAILED", errors=[err[-500:] or f"exit {code}"])
            part = json.loads(out)
            data["results"] += part.get("results", [])
            data["errors"] += part.get("errors", [])
        findings = []
        for r in data.get("results", []):
            rel = _rel(repo, r["filename"])
            rng = r.get("line_range") or [r["line_number"]]
            cwe = (r.get("issue_cwe") or {}).get("id")
            findings.append(ToolFinding(
                rule_id=r["test_id"], file_path=rel, start_line=r["line_number"], end_line=max(rng),
                message=f"{r['issue_text']} ({r['test_name']})", tool_severity=r["issue_severity"],
                tool_confidence=r["issue_confidence"], cwe_id=f"CWE-{cwe}" if cwe else None,
                snippet=snippet(repo, rel, r["line_number"], max(rng)),
                metadata={"title": r["test_name"].replace("_", " ")}))
        errors = [f"{e.get('filename')}: {e.get('reason')}"[:200] for e in data.get("errors", [])]
        return ToolResult(tool="bandit", version=version, status="OK", findings=findings, errors=errors)

    # ------------------------------------------------------------------ gitleaks
    async def _gitleaks(self, repo: Path, tmp: str) -> ToolResult:
        version = await _version(["gitleaks", "version"], tmp)
        report = Path(tmp) / "gitleaks.json"
        cmd = ["gitleaks", "dir", str(repo), "--config", str(self.rules / "gitleaks.toml"), "--report-format", "json",
               "--report-path", str(report), "--no-banner", "--redact", "--ignore-gitleaks-allow",
               "--gitleaks-ignore-path", tmp, "--exit-code", "0", "--log-level", "error"]
        code, _, err = await _run(cmd, self.timeout, tmp)
        if code != 0 or not report.exists():
            return ToolResult(tool="gitleaks", version=version, status="FAILED", errors=[err[-500:] or f"exit {code}"])
        findings = []
        for r in json.loads(report.read_text() or "[]"):
            rel = _rel(repo, r["File"])
            if rel.startswith(".git/"):
                continue
            start, end = r.get("StartLine", 1), r.get("EndLine", r.get("StartLine", 1))
            findings.append(ToolFinding(
                rule_id=r.get("RuleID", "secret"), file_path=rel, start_line=start, end_line=end,
                message=f"Potential secret detected: {r.get('Description', r.get('RuleID'))}",
                tool_severity="HIGH", cwe_id="CWE-798", category_hint="secrets",
                snippet=_redact_line(snippet(repo, rel, start, end), r.get("Secret", "")),
                metadata={"title": f"Hardcoded secret ({r.get('RuleID')})", "entropy": r.get("Entropy")}))
        return ToolResult(tool="gitleaks", version=version, status="OK", findings=findings)

    # ------------------------------------------------------------------ pip-audit
    async def _pip_audit(self, repo: Path, tmp: str) -> ToolResult:
        version = await _version(["pip-audit", "--version"], tmp)
        manifests = [p for p in sorted(repo.rglob("requirements*.txt"))
                     if ".git" not in p.parts and not p.is_symlink()][:20]
        if not manifests:
            return ToolResult(tool="pip-audit", version=version, status="OK")
        findings, errors = [], []
        for manifest in manifests:
            rel = manifest.relative_to(repo).as_posix()
            pinned, lines_of = [], {}
            for n, raw in enumerate(manifest.read_text(errors="replace").splitlines(), 1):
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "git+", "http")):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+!\-]+)\s*(;.*)?$", line)
                if m:
                    pinned.append(f"{m.group(1)}=={m.group(3)}")
                    lines_of[m.group(1).lower().replace("_", "-")] = (n, raw)
                else:
                    findings.append(ToolFinding(
                        rule_id="unpinned-dependency", file_path=rel, start_line=n, end_line=n,
                        message=f"Dependency '{line}' is not pinned to an exact version; it cannot be audited reliably.",
                        tool_severity="LOW", category_hint="vulnerable-dependency", snippet=raw,
                        metadata={"title": "Unpinned dependency", "codeguardian_severity": "INFORMATIONAL"}))
            if not pinned:
                continue
            req = Path(tmp) / "pinned-requirements.txt"
            req.write_text("\n".join(pinned) + "\n")
            cmd = ["pip-audit", "-r", str(req), "--disable-pip", "--no-deps", "-f", "json", "--progress-spinner", "off"]
            code, out, err = await _run(cmd, self.timeout, tmp)
            if not out.strip().startswith("{"):
                errors.append(f"{rel}: {err.strip()[-300:] or f'exit {code}'}")
                continue
            seen: set[tuple[str, str]] = set()
            for dep in json.loads(out).get("dependencies", []):
                for v in dep.get("vulns", []):
                    if (dep["name"].lower(), v["id"]) in seen:
                        continue
                    seen.add((dep["name"].lower(), v["id"]))
                    n, raw = lines_of.get(dep["name"].lower().replace("_", "-"), (1, dep["name"]))
                    fix = ", ".join(v.get("fix_versions", [])) or "no fixed version published"
                    aliases = ", ".join(v.get("aliases", []))
                    findings.append(ToolFinding(
                        rule_id=v["id"], file_path=rel, start_line=n, end_line=n,
                        message=f"{dep['name']} {dep['version']} is affected by {v['id']}"
                                f"{f' ({aliases})' if aliases else ''}: {(v.get('description') or '')[:600]}",
                        tool_severity="HIGH", category_hint="vulnerable-dependency", snippet=raw,
                        metadata={"title": f"Vulnerable dependency {dep['name']} {dep['version']} ({v['id']})",
                                  "fix": f"Upgrade {dep['name']} to a fixed version: {fix}"}))
        status = "FAILED" if errors and not findings and len(errors) == len(manifests) else "OK"
        return ToolResult(tool="pip-audit", version=version, status=status, findings=findings, errors=errors)

    # ------------------------------------------------------------------ ruff
    async def _ruff(self, repo: Path, tmp: str) -> ToolResult:
        targets = _targets(repo, PY_EXT)
        version = await _version(["ruff", "--version"], tmp)
        if not targets:
            return ToolResult(tool="ruff", version=version, status="OK")
        cmd = ["ruff", "check", "--isolated", "--ignore-noqa", "--select", "E9,F,B", "--output-format", "json",
               "--exit-zero", "--no-cache"]
        rows: list = []
        for code, out, err in await _run_batched(cmd, targets, self.timeout, tmp):
            if code != 0 or not out.strip().startswith("["):
                return ToolResult(tool="ruff", version=version, status="FAILED", errors=[err[-500:] or f"exit {code}"])
            rows += json.loads(out)
        findings = []
        for r in rows:
            rel = _rel(repo, r["filename"])
            start, end = r["location"]["row"], r.get("end_location", r["location"])["row"]
            findings.append(ToolFinding(rule_id=r["code"] or "ruff", file_path=rel, start_line=start, end_line=end,
                                        message=r["message"], tool_severity="info", snippet=snippet(repo, rel, start, end),
                                        metadata={"title": f"{r['code']}: {r['message'][:100]}"}))
        return ToolResult(tool="ruff", version=version, status="OK", findings=findings)

    # ------------------------------------------------------------------ pylint
    async def _pylint(self, repo: Path, tmp: str) -> ToolResult:
        targets = _targets(repo, PY_EXT)
        version = await _version(["pylint", "--version"], tmp)
        if not targets:
            return ToolResult(tool="pylint", version=version, status="OK")
        cmd = ["pylint", "--rcfile", str(self.rules / "pylintrc"), "--output-format", "json", "--exit-zero",
               "--persistent=n"]
        rows: list = []
        for code, out, err in await _run_batched(cmd, targets, self.timeout, tmp):
            if code != 0 or not out.strip().startswith("["):
                return ToolResult(tool="pylint", version=version, status="FAILED", errors=[err[-500:] or f"exit {code}"])
            rows += json.loads(out)
        findings = []
        for r in rows:
            rel = _rel(repo, r["path"])
            start = r.get("line") or 1
            end = r.get("endLine") or start
            findings.append(ToolFinding(rule_id=r["symbol"], file_path=rel, start_line=start, end_line=end,
                                        message=r["message"], tool_severity=r["type"], snippet=snippet(repo, rel, start, end),
                                        metadata={"title": f"{r['symbol']} ({r['message-id']})"}))
        return ToolResult(tool="pylint", version=version, status="OK", findings=findings)


def _redact_line(text: str, secret: str) -> str:
    if secret and secret != "REDACTED" and secret in text:  # noqa: S105 - sentinel, not a secret
        text = text.replace(secret, secret[:4] + "****REDACTED****")
    return re.sub(r"(['\"])([A-Za-z0-9/+_\-]{12,})(['\"])", lambda m: m.group(1) + m.group(2)[:4] + "****" + m.group(3), text)


TOOLS = ("semgrep", "bandit", "gitleaks", "pip-audit", "ruff", "pylint")
