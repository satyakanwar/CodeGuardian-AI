"""Validate the monitoring stack against a running Prometheus (and optionally Grafana).

    python scripts/validate_monitoring.py                                   # Prometheus on 127.0.0.1:9090
    GRAFANA_USER=admin GRAFANA_PASSWORD=... python scripts/validate_monitoring.py --grafana http://127.0.0.1:3000

Checks, in order:
  1. Prometheus is ready and every scrape target is UP (lists the ones that are not).
  2. Every query of every provisioned dashboard runs: template variables are resolved from Prometheus the way
     Grafana does (label_values), then each expression is evaluated. A PromQL error is a failure; a query
     with no data is reported (it usually means that feature has not been used yet, e.g. no LLM calls in mock mode).
  3. With --grafana: Grafana is healthy, the provisioned Prometheus datasource works and all dashboards exist.
Uses only the standard library, so it runs on the VM without installing anything.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARDS = ROOT / "monitoring" / "grafana" / "dashboards"
EXPECTED_JOBS = {"prometheus", "node-exporter", "cadvisor", "codeguardian-gateway", "codeguardian-services",
                 "codeguardian-orchestrator", "codeguardian-agents", "codeguardian-mcp"}
BUILTINS = {"__rate_interval": "1m", "__interval": "1m", "__range": "1h", "__range_s": "3600", "__interval_ms": "60000",
            "aggregation_interval": "5m", "long_term_interval": "1h", "quantile": "0.9"}
VAR = re.compile(r"\$\{(\w+)(?::[^}]*)?\}|\$(\w+)")


def get(url: str, headers: dict | None = None) -> dict:
    if not url.startswith(("http://", "https://")):
        raise SystemExit(f"not an http(s) URL: {url}")
    req = urllib.request.Request(url, headers=headers or {})  # noqa: S310 - scheme checked above
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 - operator-supplied local URL
        return json.loads(r.read() or b"{}")


class Prom:
    def __init__(self, base: str):
        self.base = base.rstrip("/")

    def query(self, expr: str) -> tuple[str, int]:
        url = f"{self.base}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
        try:
            data = get(url)
        except urllib.error.HTTPError as e:
            body = json.loads(e.read() or b"{}")
            return "error: " + body.get("error", str(e))[:200], 0
        res = data["data"]["result"]
        n = len(res) if isinstance(res, list) else 1
        return "ok", n

    def label_values(self, label: str, match: str | None) -> list[str]:
        params = {"match[]": match} if match else {}
        url = f"{self.base}/api/v1/label/{urllib.parse.quote(label)}/values"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return sorted(get(url)["data"])


def prom_regex_escape(value: str) -> str:
    """How Grafana escapes multi-value variables inside a PromQL regex string (double backslash)."""
    return re.sub(r"[$^*{}\[\]'+?.()|\\]", lambda m: "\\\\" + m.group(0), value)


def substitute(expr: str, values: dict[str, str]) -> str:
    return VAR.sub(lambda m: values.get(m.group(1) or m.group(2), m.group(0)), expr)


def resolve_variables(d: dict, prom: Prom) -> dict[str, str]:
    values = dict(BUILTINS)
    for v in d.get("templating", {}).get("list", []):
        name, kind = v["name"], v.get("type")
        if kind == "datasource":
            values[name] = "prometheus"
        elif kind == "constant":
            values[name] = str(v.get("query", ""))
        elif kind == "interval":
            values[name] = values.get(name) or str(v.get("query", "5m")).split(",")[0]
        elif kind == "custom":
            values[name] = str(v.get("query", "")).split(",")[0]
        elif kind == "query":
            q = v.get("query")
            q = q.get("query", "") if isinstance(q, dict) else str(q or v.get("definition", ""))
            q = substitute(q, values)
            m = re.fullmatch(r"\s*label_values\((?:(.*),\s*)?(\w+)\)\s*", q)
            if not m:
                values.setdefault(name, ".*")
                continue
            try:
                found = prom.label_values(m.group(2), m.group(1))
            except Exception:  # noqa: BLE001
                found = []
            if v.get("multi") or v.get("includeAll"):
                values[name] = "|".join(prom_regex_escape(x) for x in found) or ".*"
            else:
                values[name] = found[0] if found else ""
    return values


def walk(panels):
    for p in panels:
        yield p
        yield from walk(p.get("panels", []))


def check_dashboards(prom: Prom, verbose: bool) -> tuple[int, int, int]:
    errors = empties = total = 0
    for path in sorted(DASHBOARDS.rglob("*.json")):
        d = json.loads(path.read_text())
        values = resolve_variables(d, prom)
        results = []
        for p in walk(d.get("panels", [])):
            for t in p.get("targets", []):
                expr = t.get("expr")
                if not expr or t.get("hide"):
                    continue
                total += 1
                status, n = prom.query(substitute(expr, values))
                if status != "ok":
                    errors += 1
                    results.append(f"  ERROR  {p.get('title')!r}: {status}")
                elif n == 0:
                    empties += 1
                    if verbose:
                        results.append(f"  empty  {p.get('title')!r}")
        print(f"{d['title']} ({path.relative_to(DASHBOARDS)})")
        print("\n".join(results) if results else "  all queries ran")
    return total, errors, empties


def check_targets(prom: Prom, allowed: set[str]) -> int:
    data = get(f"{prom.base}/api/v1/targets?state=active")["data"]["activeTargets"]
    jobs = {t["labels"]["job"] for t in data}
    down = [(t["labels"]["job"], t["scrapeUrl"], t.get("lastError", "")) for t in data if t["health"] != "up"]
    print(f"Prometheus targets: {len(data) - len(down)}/{len(data)} up")
    for job, url, err in down:
        print(f"  DOWN  {job:28} {url}  {err[:120]}{'  (allowed)' if job in allowed else ''}")
    missing = EXPECTED_JOBS - jobs - allowed
    if missing:
        print(f"  missing jobs: {', '.join(sorted(missing))}")
    return sum(job not in allowed for job, _, _ in down) + len(missing)


def check_grafana(base: str) -> int:
    user, pw = os.environ.get("GRAFANA_USER", "admin"), os.environ.get("GRAFANA_PASSWORD", "")
    auth = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
    problems = 0
    health = get(f"{base}/api/health")
    print(f"Grafana {health.get('version')}: database {health.get('database')}")
    try:
        ds = get(f"{base}/api/datasources/uid/prometheus/health", auth)
        print(f"  datasource Prometheus: {ds.get('status')} - {ds.get('message')}")
        problems += ds.get("status") != "OK"
    except urllib.error.HTTPError as e:
        print(f"  datasource check failed: HTTP {e.code} (wrong GRAFANA_USER/GRAFANA_PASSWORD?)")
        return problems + 1
    found = {x["uid"] for x in get(f"{base}/api/search?type=dash-db&limit=500", auth)}
    wanted = {json.loads(p.read_text())["uid"] for p in DASHBOARDS.rglob("*.json")}
    print(f"  dashboards provisioned: {len(wanted & found)}/{len(wanted)}")
    for uid in sorted(wanted - found):
        print(f"  MISSING dashboard {uid}")
        problems += 1
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prometheus", default="http://127.0.0.1:9090")
    ap.add_argument("--grafana", help="e.g. http://127.0.0.1:3000 (credentials from GRAFANA_USER / GRAFANA_PASSWORD)")
    ap.add_argument("--allow-down", default="", help="comma-separated jobs allowed to be down (e.g. cadvisor)")
    ap.add_argument("-v", "--verbose", action="store_true", help="also list queries that returned no data")
    a = ap.parse_args()
    prom = Prom(a.prometheus)
    get(f"{prom.base}/api/v1/status/buildinfo")
    allowed = {j for j in a.allow_down.split(",") if j}
    down = check_targets(prom, allowed)
    total, errors, empties = check_dashboards(prom, a.verbose)
    print(f"\nDashboard queries: {total} run, {errors} errors, {empties} returned no data yet")
    grafana_problems = check_grafana(a.grafana.rstrip("/")) if a.grafana else 0
    ok = errors == 0 and grafana_problems == 0 and down == 0
    print("RESULT:", "OK" if ok else "PROBLEMS FOUND")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
