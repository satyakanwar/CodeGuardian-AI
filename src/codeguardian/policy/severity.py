"""Deterministic normalisation of analyser output (ToolFinding) into platform Findings."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from codeguardian.schemas.v1 import Finding, Severity, ToolFinding

_CONFIDENCE = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.5}
_SEMGREP_CONF = {"HIGH": 0.85, "MEDIUM": 0.7, "LOW": 0.5}
_TOOL_BASE_CONF = {"gitleaks": 0.8, "pip-audit": 0.95, "ruff": 0.9, "pylint": 0.7}


@lru_cache
def load_severity_map(path: str) -> dict:
    return yaml.safe_load(Path(path).read_text())


def classify(tool: str, tf: ToolFinding, smap: dict) -> tuple[Severity, str, str | None]:
    override = smap.get("rule_overrides", {}).get(tf.rule_id)
    tool_cfg = smap["tools"].get(tool, {})
    cwe = tf.cwe_id
    if override:
        return Severity(override["severity"]), override.get("category", "insecure-code"), override.get("cwe") or cwe
    meta_sev = tf.metadata.get("codeguardian_severity")
    if tool == "semgrep" and meta_sev:
        return Severity(meta_sev), tf.category_hint or tool_cfg.get("default_category", "insecure-code"), cwe
    if "default" in tool_cfg:
        d = tool_cfg["default"]
        return Severity(d["severity"]), tf.category_hint or d.get("category", "other"), cwe or d.get("cwe")
    by = tool_cfg.get("by_tool_severity", {})
    sev = by.get(tf.tool_severity) or by.get(tf.tool_severity.upper()) or by.get(tf.tool_severity.lower()) or "INFORMATIONAL"
    return Severity(sev), tf.category_hint or tool_cfg.get("default_category", "other"), cwe


def confidence_for(tool: str, tf: ToolFinding) -> float:
    if tool == "bandit" and tf.tool_confidence:
        return _CONFIDENCE.get(tf.tool_confidence.upper(), 0.6)
    if tool == "semgrep" and tf.tool_confidence:
        return _SEMGREP_CONF.get(tf.tool_confidence.upper(), 0.7)
    return _TOOL_BASE_CONF.get(tool, 0.6)


_QUOTED = re.compile(r"""(['"])([^'"\s]{6,})(['"])""")


def redact_secrets(text: str) -> str:
    """Keep only a 4-character prefix of quoted literals; secrets must never be stored or displayed."""
    return _QUOTED.sub(lambda m: m.group(1) + m.group(2)[:4] + "****" + m.group(3), text)


def normalise(tool: str, tf: ToolFinding, scan_id: str, smap: dict) -> Finding:
    severity, category, cwe = classify(tool, tf, smap)
    evidence = tf.snippet[:4000]
    message = tf.message[:2000]
    if category == "secrets" or (cwe or "") in {"CWE-798", "CWE-259"}:
        evidence, message = redact_secrets(evidence), redact_secrets(message)
    title = tf.metadata.get("title") or tf.message.split("\n")[0][:160]
    return Finding(
        scan_id=scan_id,
        category=category,
        severity=severity,
        file_path=tf.file_path,
        start_line=tf.start_line,
        end_line=tf.end_line,
        title=title,
        description=message,
        evidence=evidence,
        cwe_id=cwe,
        rule_id=f"{tool}:{tf.rule_id}",
        suggested_fix=str(tf.metadata.get("fix", ""))[:2000],
        confidence=confidence_for(tool, tf),
        source_tool=tool,
    )


def merge_duplicates(findings: list[Finding]) -> list[Finding]:
    """Merge findings that different tools report for the same weakness on the same lines.

    Key: (file, overlapping line, CWE or category). The highest severity wins; tool names are
    accumulated so the report shows corroboration, and corroboration raises confidence.
    """
    merged: list[Finding] = []
    for f in sorted(findings, key=lambda x: (-x.severity.rank, -x.confidence)):
        key_cwe = f.cwe_id or f.category
        match = next(
            (m for m in merged
             if m.file_path == f.file_path and (m.cwe_id or m.category) == key_cwe
             and m.start_line <= f.end_line and f.start_line <= m.end_line
             and f.source_tool not in m.source_tools),
            None,
        )
        if match is None:
            merged.append(f)
            continue
        idx = merged.index(match)
        tools = sorted(set(match.source_tools) | {f.source_tool})
        merged[idx] = match.model_copy(update={
            "source_tools": tools,
            "confidence": min(0.99, max(match.confidence, f.confidence) + 0.05),
            "description": match.description + f"\n\nAlso reported by {f.source_tool} ({f.rule_id}): {f.title}",
        })
    return merged
