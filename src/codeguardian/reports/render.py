"""Report rendering. JSON is canonical; HTML and PDF are rendered from the same data structure."""
from __future__ import annotations

import io
import json
from collections import Counter

from jinja2 import Environment, select_autoescape

from codeguardian.schemas.v1 import SCHEMA_VERSION, Severity, ValidatedFinding, utcnow

SEV_ORDER = [s.value for s in Severity]
REQUIRED_SECTIONS = ("schema_version", "report_id", "scan", "summary", "findings", "dismissed", "tools", "generated_at")


def build_report_data(report_id: str, scan: dict, repository: dict, findings: list[ValidatedFinding], tools: list[dict],
                      executive_summary: str) -> dict:
    open_f = [f for f in findings if f.counts_as_open]
    dismissed = [f for f in findings if not f.counts_as_open]
    counts = Counter(f.severity.value for f in open_f)
    open_f.sort(key=lambda f: (-f.severity.rank, f.category, f.file_path, f.start_line))
    return {
        "schema_version": SCHEMA_VERSION,
        "report_id": report_id,
        "scan": {"id": scan["id"], "repository": repository.get("owner", "") + "/" + repository.get("name", ""),
                 "repository_url": scan["repository_url"], "branch": scan["branch"], "commit_sha": scan.get("commit_sha"),
                 "scan_type": scan["scan_type"], "pr_number": scan.get("pr_number"), "started_at": scan.get("started_at")},
        "summary": {
            "counts": {s: counts.get(s, 0) for s in SEV_ORDER},
            "open_findings": len(open_f),
            "dismissed_findings": len(dismissed),
            "disputed_findings": sum(f.disputed for f in open_f),
            "categories": dict(Counter(f.category for f in open_f).most_common()),
            "executive_summary": executive_summary,
        },
        "findings": [{
            "finding_id": f.finding_id, "severity": f.severity.value, "category": f.category, "title": f.title,
            "file_path": f.file_path, "start_line": f.start_line, "end_line": f.end_line, "cwe_id": f.cwe_id,
            "rule_id": f.rule_id, "source_tools": f.source_tools, "verdict": f.verdict.value, "disputed": f.disputed,
            "confidence": round(f.confidence, 2), "status": f.status.value, "evidence": f.evidence,
            "description": f.description, "explanation": f.explanation, "impact": f.impact,
            "remediation": f.remediation or f.suggested_fix, "validation_reasoning": f.validation_reasoning,
            "references": [r.model_dump() for r in f.references],
        } for f in open_f],
        "dismissed": [{"finding_id": f.finding_id, "title": f.title, "file_path": f.file_path, "start_line": f.start_line,
                       "severity": f.severity.value, "reason": f.validation_reasoning[:500]} for f in dismissed],
        "tools": tools,
        "generated_at": utcnow().isoformat(),
    }


def render_json(data: dict) -> bytes:
    return json.dumps(data, indent=2, sort_keys=False, default=str).encode()


_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CodeGuardian report {{ d.scan.repository }}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2937;margin:0;background:#f6f7fb}
header{background:#14284b;color:#fff;padding:24px 40px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;opacity:.8}
main{max-width:1100px;margin:0 auto;padding:24px 40px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}
.card{background:#fff;border-radius:8px;padding:14px;border:1px solid #e5e7eb}.card b{font-size:26px;display:block}
.CRITICAL{color:#b91c1c}.MAJOR{color:#c2410c}.MINOR{color:#a16207}.INFORMATIONAL{color:#0369a1}
.f{background:#fff;border:1px solid #e5e7eb;border-left:5px solid #9ca3af;border-radius:6px;padding:14px 18px;margin:12px 0}
.f.CRITICAL{border-left-color:#b91c1c}.f.MAJOR{border-left-color:#c2410c}.f.MINOR{border-left-color:#ca8a04}.f.INFORMATIONAL{border-left-color:#0284c7}
.f h3{margin:0 0 6px;font-size:16px;color:#111827}.meta{font-size:12px;color:#6b7280}
pre{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:6px;overflow:auto;font-size:12px}
table{border-collapse:collapse;width:100%;background:#fff}td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;font-size:13px}
.tag{display:inline-block;font-size:11px;padding:1px 6px;border-radius:9px;background:#eef2ff;margin-right:4px}
</style></head><body>
<header><h1>CodeGuardian AI security report</h1>
<p>{{ d.scan.repository }} · {{ d.scan.scan_type }} scan{% if d.scan.pr_number %} · PR #{{ d.scan.pr_number }}{% endif %}
 · branch {{ d.scan.branch }} · commit {{ (d.scan.commit_sha or '')[:12] }} · report {{ d.report_id }}</p></header>
<main>
<h2>Executive summary</h2><p>{{ d.summary.executive_summary }}</p>
<div class="cards">{% for s in sev %}<div class="card"><span class="{{ s }}">{{ s }}</span><b>{{ d.summary.counts[s] }}</b></div>{% endfor %}</div>
<p>{{ d.summary.open_findings }} open finding(s); {{ d.summary.dismissed_findings }} dismissed during validation;
{{ d.summary.disputed_findings }} disputed (awaiting human review).</p>
<h2>Findings</h2>
{% for f in d.findings %}<div class="f {{ f.severity }}" id="{{ f.finding_id }}">
<h3><span class="{{ f.severity }}">[{{ f.severity }}]</span> {{ f.title }}</h3>
<div class="meta">{{ f.file_path }}:{{ f.start_line }}{% if f.end_line != f.start_line %}-{{ f.end_line }}{% endif %} ·
{{ f.cwe_id or 'no CWE' }} · {{ f.category }} · rule {{ f.rule_id }} · tools {{ f.source_tools|join(', ') }} ·
verdict {{ f.verdict }}{% if f.disputed %} (disputed){% endif %} · confidence {{ f.confidence }} · {{ f.status }} · id {{ f.finding_id }}</div>
<pre>{{ f.evidence }}</pre>
<p><b>Why it matters:</b> {{ f.explanation }}</p>{% if f.impact %}<p><b>Impact:</b> {{ f.impact }}</p>{% endif %}
<p><b>Validation:</b> {{ f.validation_reasoning }}</p>
{% if f.remediation %}<p><b>Recommended fix:</b></p><pre>{{ f.remediation }}</pre>{% endif %}
{% if f.references %}<p class="meta">References: {% for r in f.references %}<span class="tag">{% if r.url %}<a href="{{ r.url }}">{{ r.title }}</a>{% else %}{{ r.title }}{% endif %}</span>{% endfor %}</p>{% endif %}
</div>{% else %}<p>No open findings.</p>{% endfor %}
<h2>Dismissed during validation</h2>
<table><tr><th>Finding</th><th>Location</th><th>Severity</th><th>Reason</th></tr>
{% for x in d.dismissed %}<tr><td>{{ x.title }}</td><td>{{ x.file_path }}:{{ x.start_line }}</td><td>{{ x.severity }}</td><td>{{ x.reason }}</td></tr>{% endfor %}</table>
<h2>Analysers</h2><table><tr><th>Tool</th><th>Version</th><th>Status</th><th>Raw findings</th></tr>
{% for t in d.tools %}<tr><td>{{ t.tool }}</td><td>{{ t.version }}</td><td>{{ t.status }}</td><td>{{ t.findings }}</td></tr>{% endfor %}</table>
<p class="meta">Generated {{ d.generated_at }} · Suggested fixes are recommendations; CodeGuardian never commits changes automatically.</p>
</main></body></html>"""

_env = Environment(autoescape=select_autoescape(default=True))  # all repository text is escaped


def render_html(data: dict) -> bytes:
    return _env.from_string(_HTML).render(d=data, sev=SEV_ORDER).encode()


def render_pdf(data: dict) -> bytes:
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=styles["BodyText"], fontSize=9, leading=12)
    code = ParagraphStyle("c", fontName="Courier", fontSize=7.5, leading=9, backColor=colors.HexColor("#f3f4f6"))
    sev_color = {"CRITICAL": "#b91c1c", "MAJOR": "#c2410c", "MINOR": "#a16207", "INFORMATIONAL": "#0369a1"}
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"CodeGuardian report {data['report_id']}")
    s = data["scan"]
    story = [Paragraph("CodeGuardian AI security report", styles["Title"]),
             Paragraph(escape(f"{s['repository']} | {s['scan_type']} scan | branch {s['branch']} | commit "
                              f"{(s.get('commit_sha') or '')[:12]} | report {data['report_id']}"), body),
             Spacer(1, 8), Paragraph("Executive summary", styles["Heading2"]),
             Paragraph(escape(data["summary"]["executive_summary"]), body), Spacer(1, 6)]
    counts = data["summary"]["counts"]
    t = Table([SEV_ORDER, [str(counts[k]) for k in SEV_ORDER]])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#14284b")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story += [t, Spacer(1, 8), Paragraph("Findings", styles["Heading2"])]
    for f in data["findings"]:
        story.append(Paragraph(f'<font color="{sev_color[f["severity"]]}"><b>[{f["severity"]}]</b></font> '
                               f'<b>{escape(f["title"])}</b>', body))
        story.append(Paragraph(escape(f'{f["file_path"]}:{f["start_line"]} | {f["cwe_id"] or "no CWE"} | {f["category"]} | '
                                      f'{", ".join(f["source_tools"])} | verdict {f["verdict"]}'
                                      f'{" (disputed)" if f["disputed"] else ""} | id {f["finding_id"]}'), body))
        story.append(Preformatted(f["evidence"][:1500], code, maxLineLength=110))
        story.append(Paragraph("<b>Why:</b> " + escape(f["explanation"][:1500]), body))
        if f["remediation"]:
            story.append(Paragraph("<b>Fix:</b> " + escape(f["remediation"][:1200]), body))
        story.append(Spacer(1, 6))
    if not data["findings"]:
        story.append(Paragraph("No open findings.", body))
    story += [Paragraph("Dismissed during validation", styles["Heading2"])]
    for x in data["dismissed"][:200]:
        story.append(Paragraph(escape(f'{x["title"]} - {x["file_path"]}:{x["start_line"]} - {x["reason"][:200]}'), body))
    doc.build(story)
    return buf.getvalue()
