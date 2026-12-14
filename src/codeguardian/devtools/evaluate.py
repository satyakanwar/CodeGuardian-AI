"""Evaluation against the controlled test set: precision, recall, false-positive reduction, PR decision accuracy.

Runs the real scanner pipeline in-process (analysis tools, normalisation, deterministic evidence checks and the
configured LLM adapter) without the HTTP layer, then applies the deterministic PR policy.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from codeguardian.common.config import REPO_ROOT, get_settings
from codeguardian.llm.adapters import get_llm
from codeguardian.policy.engine import GateInputs, evaluate, load_policy
from codeguardian.policy.severity import load_severity_map, merge_duplicates, normalise
from codeguardian.rag.pipeline import get_retriever
from codeguardian.schemas.v1 import Decision, Finding, ValidatedFinding, Verdict
from codeguardian.services.agents.validator import evidence_matches
from codeguardian.services.mcp_analysis.tools import TOOLS, Runner

SAMPLES = REPO_ROOT / "samples"


async def _pipeline(repo: Path) -> tuple[list[Finding], list[ValidatedFinding]]:
    s = get_settings()
    results = await asyncio.gather(*(Runner(s.rules_dir, s.tool_timeout_seconds).run(t, repo) for t in TOOLS))
    failed = [r.tool for r in results if r.status == "FAILED"]
    if failed:
        raise RuntimeError(f"tools failed: {failed}: {[r.errors for r in results if r.status == 'FAILED']}")
    smap = load_severity_map(str(s.severity_map_file))
    candidates = merge_duplicates([normalise(r.tool, tf, "eval", smap) for r in results for tf in r.findings])
    validated = []
    for f in candidates:
        lines = (repo / f.file_path).read_text(errors="replace").splitlines()
        window = "\n".join(lines[max(0, f.start_line - 4):f.end_line + 3])
        if not evidence_matches(f.evidence, window):
            validated.append(ValidatedFinding(**f.model_dump(), verdict=Verdict.FALSE_POSITIVE, evidence_verified=False))
            continue
        context = "\n".join(f"{i + 1:>5}: {t}" for i, t in enumerate(lines) if abs(i + 1 - f.start_line) <= 30)
        refs = await get_retriever().retrieve(f.title, [f.cwe_id] if f.cwe_id else None, k=3)
        t = await get_llm().triage(f, context, refs, [])
        validated.append(ValidatedFinding(**f.model_dump(), verdict=t.verdict, evidence_verified=True,
                                          disputed=t.verdict == Verdict.FALSE_POSITIVE and f.severity.rank >= 3))
    return candidates, validated


def _matches(f: dict | Finding, exp: dict) -> bool:
    fp = f.file_path if isinstance(f, Finding) else f["file_path"]
    line = f.start_line if isinstance(f, Finding) else f["start_line"]
    cwe = f.cwe_id if isinstance(f, Finding) else f["cwe_id"]
    return fp == exp["file"] and abs(line - exp["line"]) <= 2 and cwe in exp["cwes"]


def score(findings: list, expected: list[dict]) -> dict:
    relevant = [f for f in findings if f.severity.rank >= 2]
    tp_findings = [f for f in relevant if any(_matches(f, e) for e in expected)]
    found = [e["id"] for e in expected if any(_matches(f, e) for f in relevant)]
    precision = len(tp_findings) / len(relevant) if relevant else 1.0
    recall = len(found) / len(expected) if expected else 1.0
    return {"reported": len(relevant), "true_positives": len(tp_findings), "false_positives": len(relevant) - len(tp_findings),
            "expected": len(expected), "detected": len(found), "missed": sorted(set(e["id"] for e in expected) - set(found)),
            "precision": round(precision, 3), "recall": round(recall, 3)}


async def run() -> dict:
    truth = json.loads((SAMPLES / "expected-findings.json").read_text())
    policy = load_policy(get_settings().pr_policy_file)
    out = {"llm": get_llm().name, "retriever": get_retriever().name, "repos": {}}
    correct = 0
    for name in ("vulnerable-repo", "secure-repo"):
        candidates, validated = await _pipeline(SAMPLES / name)
        open_v = [v for v in validated if v.counts_as_open]
        decision = evaluate(policy, GateInputs(True, True, "VALID", validated)).decision
        passed = decision in (Decision.APPROVE, Decision.APPROVE_WITH_WARNING)
        expected_pass = truth["pr_decisions"][name] == "PASS"
        correct += passed == expected_pass
        out["repos"][name] = {
            "before_validation": score(candidates, truth[name]),
            "after_validation": score(open_v, truth[name]),
            "dismissed_by_validation": sum(not v.counts_as_open for v in validated if v.severity.rank >= 2),
            "pr_decision": decision.value, "pr_decision_expected": truth["pr_decisions"][name],
        }
    out["pr_decision_accuracy"] = correct / 2
    return out


def main(out_path: str = "evaluation-results.json") -> None:
    result = asyncio.run(run())
    Path(out_path).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
