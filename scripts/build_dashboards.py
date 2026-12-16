"""Build the provisioned Grafana dashboards from the community originals in monitoring/grafana/upstream/.

    python scripts/build_dashboards.py          # rewrite monitoring/grafana/dashboards/**
    python scripts/build_dashboards.py --check  # fail if the committed dashboards are out of date

Every adaptation of a community dashboard is a small, named function below, so a reviewer can see exactly what
was changed and why (datasource binding, panels that need components we do not run, metric-name mapping).
Sources, revisions, licences and checksums are listed in monitoring/grafana/SOURCES.md.

Two dashboards are not file copies:
  * docker-containers.json reproduces grafana.com dashboard 21743 (revision 3) panel by panel. grafana.com
    could not be downloaded from the build environment, so the panel queries were transcribed from the
    published revision and the restart panel was corrected (see `cadvisor_dashboard`).
  * codeguardian-agents.json is CodeGuardian's own dashboard: no community dashboard exists for its AI-agent,
    LLM and scan-workflow metrics.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ROOT / "monitoring" / "grafana" / "upstream"
OUT = ROOT / "monitoring" / "grafana" / "dashboards"
DS = {"type": "prometheus", "uid": "prometheus"}  # provisioned datasource (provisioning/datasources)

UPSTREAM_SHA256 = {  # pinned: the build refuses to run on a modified or different upstream file
    "grafana-1860-node-exporter-full.json": "c2e79a5ead15537e0ebe276a2878c95d6286ca1ab8db2cd7f69d4ba8c079de7e",
    "grafana-3681-prometheus2-fusakla.json": "ec4cd854989e3defcfcb0e83981ad01c998936905db21fa5505050008afa05bf",
    "grafana-16110-fastapi-observability.json": "7493b5c1bd805c5c6656f71c254eea978f77d262049eb23e84f449cef224edf1",
}


# ------------------------------------------------------------------ helpers
def load_upstream(name: str) -> dict:
    raw = (UPSTREAM / name).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != UPSTREAM_SHA256[name]:
        raise SystemExit(f"{name}: sha256 {digest} does not match the pinned upstream file")
    return json.loads(raw)


def walk(panels):
    for p in panels:
        yield p
        yield from walk(p.get("panels", []))


def remove_rows(d: dict, titles: set[str]) -> None:
    """Removes rows (and the panels that belong to them, collapsed or not)."""
    out, skipping = [], False
    for p in d["panels"]:
        if p["type"] == "row":
            skipping = p.get("title") in titles
            if skipping:
                continue
        if not skipping:
            out.append(p)
    d["panels"] = out


def finish(d: dict, uid: str, title: str, tags: list[str], source: str) -> dict:
    d.pop("__inputs", None)
    d.pop("__elements", None)
    d.pop("__requires", None)
    d["id"] = None
    d["uid"] = uid
    d["title"] = title
    d["tags"] = sorted(set(tags))
    d["editable"] = True
    d["description"] = source
    return d


def target(expr: str, legend: str = "__auto", ref: str = "A", instant: bool = False) -> dict:
    t = {"datasource": DS, "expr": expr, "legendFormat": legend, "refId": ref, "range": not instant}
    if instant:
        t["instant"] = True
    return t


def panel(pid: int, kind: str, title: str, grid: tuple[int, int, int, int], targets: list[dict], unit: str = "short",
          description: str = "", **extra) -> dict:
    x, y, w, h = grid
    p = {"id": pid, "type": kind, "title": title, "datasource": DS, "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "targets": targets, "fieldConfig": {"defaults": {"unit": unit}, "overrides": []}, "options": {}}
    if description:
        p["description"] = description
    if kind == "timeseries":
        p["fieldConfig"]["defaults"]["custom"] = {"drawStyle": "line", "lineWidth": 1, "fillOpacity": 10,
                                                  "showPoints": "never", "spanNulls": True}
        p["options"] = {"legend": {"displayMode": "table", "placement": "right", "calcs": ["mean", "max"],
                                   "showLegend": True}, "tooltip": {"mode": "multi", "sort": "desc"}}
    elif kind == "stat":
        p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "value", "graphMode": "area", "textMode": "auto"}
    for k, v in extra.items():
        if k == "defaults":
            p["fieldConfig"]["defaults"].update(v)
        elif k == "options":
            p["options"].update(v)
        else:
            p[k] = v
    return p


def row(pid: int, title: str, y: int) -> dict:
    return {"id": pid, "type": "row", "title": title, "collapsed": False, "panels": [],
            "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}}


def query_var(name: str, label: str, query: str, *, multi: bool = True, include_all: bool = True,
              all_value: str = ".*", hide: int = 0) -> dict:
    return {"name": name, "label": label, "type": "query", "datasource": DS, "definition": query,
            "query": {"query": query, "refId": f"{name}-var"}, "refresh": 2, "sort": 1, "multi": multi,
            "includeAll": include_all, "allValue": all_value if include_all else None, "hide": hide,
            "current": {"selected": True, "text": ["All"], "value": ["$__all"]} if include_all else {}}


def dashboard(uid: str, title: str, panels: list[dict], variables: list[dict], tags: list[str], description: str,
              refresh: str = "30s", time_from: str = "now-3h") -> dict:
    return {"id": None, "uid": uid, "title": title, "description": description, "tags": sorted(tags),
            "timezone": "browser", "editable": True, "graphTooltip": 1, "schemaVersion": 39, "version": 1,
            "refresh": refresh, "time": {"from": time_from, "to": "now"}, "panels": panels,
            "templating": {"list": variables}, "annotations": {"list": [{
                "builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True,
                "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"}]},
            "links": []}


# ------------------------------------------------------------------ 1860: Node Exporter Full (VM)
def node_exporter_full() -> dict:
    d = load_upstream("grafana-1860-node-exporter-full.json")
    # Systemd: the systemd collector is off by default and cannot reach the host's systemd from a container.
    remove_rows(d, {"Systemd"})
    for v in d["templating"]["list"]:
        if v["name"] == "ds_prometheus":
            v["current"] = {"selected": False, "text": "Prometheus", "value": "prometheus"}
        if v["name"] == "job":
            v["current"] = {"selected": False, "text": "node-exporter", "value": "node-exporter"}
    return finish(d, "cg-node-exporter-full", "VM - Node Exporter Full", d.get("tags", []) + ["codeguardian", "vm"],
                  "Azure VM CPU, memory, disk and network (Node Exporter). Community dashboard grafana.com 1860 "
                  "rev 45 (rfmoz/grafana-dashboards, Apache-2.0); Systemd row removed.")


# ------------------------------------------------------------------ 3681: Prometheus 2.0 (FUSAKLA)
def prometheus_overview() -> dict:
    d = load_upstream("grafana-3681-prometheus2-fusakla.json")
    # Rows for components this deployment does not run: no alerting rules / Alertmanager, no remote storage.
    remove_rows(d, {"Rule evaluation", "Alerting", "Remote storage"})
    # The two header text panels load a logo from an external CDN; dropped (no external calls from Grafana).
    d["panels"] = [p for p in d["panels"] if p["type"] != "text"]
    for p in walk(d["panels"]):
        if p.get("title", "").startswith("Service discovery"):
            # consul / kubernetes discovery is not used: keep only the generic refresh count
            p["targets"] = [t for t in p.get("targets", []) if "consul" not in t.get("expr", "")
                            and "kubernetes" not in t.get("expr", "")]
        if p.get("title", "").startswith("$quantile quantile of refresh duration per SD mechanism"):
            p["targets"] = [t for t in p.get("targets", []) if t.get("expr", "").startswith("prometheus_sd_refresh")]
    text = json.dumps(d)
    # Provisioning cannot fill __inputs: bind them to the provisioned datasource and the job label.
    text = text.replace("${VAR_DATASOURCE}", "Prometheus").replace("${VAR_CUSTOM_LABEL_NAME}", "job")
    d = json.loads(text)
    # move remaining panels up to close the gap left by the removed header
    top = min(p["gridPos"]["y"] for p in d["panels"])
    for p in d["panels"]:
        p["gridPos"]["y"] -= top
    return finish(d, "cg-prometheus-overview", "Prometheus - Overview", ["prometheus", "codeguardian"],
                  "Prometheus server health (self-monitoring). Community dashboard grafana.com 3681 "
                  "(FUSAKLA/Prometheus2-grafana-dashboard, MIT); unused rows removed, datasource bound.")


# ------------------------------------------------------------------ 21743: Docker containers (cAdvisor)
def cadvisor_dashboard() -> dict:
    """grafana.com 21743 rev 3 ('cAdvisor exporter - Docker containers Overview', extends 19908), transcribed.

    Changes from the published revision:
      * 'Container Restarts' counted samples (count_over_time of container_last_seen), not restarts. It now uses
        changes(container_start_time_seconds), which increases each time a container is (re)started.
      * Containers are selected by the Compose service label instead of the Docker container name, so the
        list stays readable (codeguardian-ai-gateway-1 -> gateway).
    """
    sel = 'instance=~"$docker_host",name=~".+",container_label_com_docker_compose_service=~"$service"'
    by = "container_label_com_docker_compose_service"
    leg = "{{" + by + "}}"
    panels = [
        row(100, "Host Overview", 0),
        panel(1, "timeseries", "Core usage", (0, 1, 12, 8),
              [target(f'sum(rate(container_cpu_usage_seconds_total{{{sel}}}[$__rate_interval])) by (instance)')],
              "short", "CPU cores used by all containers."),
        panel(2, "timeseries", "Total Memory Usage by Host", (12, 1, 12, 8),
              [target(f"sum(container_memory_usage_bytes{{{sel}}}) by (instance)")], "decbytes"),
        panel(3, "stat", "Running containers", (0, 9, 6, 5),
              [target(f"count(container_last_seen{{{sel}}})", instant=True)], "none"),
        panel(4, "stat", "Restarts (selected range)", (6, 9, 6, 5),
              [target(f"sum(changes(container_start_time_seconds{{{sel}}}[$__range])) or vector(0)", instant=True)],
              "none", "Container starts within the dashboard time range.",
              defaults={"thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None},
                                                                     {"color": "red", "value": 1}]}}),
        panel(5, "bargauge", "Restarts by container (selected range)", (12, 9, 12, 5),
              [target(f"sum by ({by}) (changes(container_start_time_seconds{{{sel}}}[$__range])) > 0",
                      leg, instant=True)], "none",
              options={"orientation": "horizontal", "displayMode": "basic"}),
        row(101, "CPU", 14),
        panel(6, "timeseries", "CPU Usage (% of one core)", (0, 15, 24, 8),
              [target(f"sum(rate(container_cpu_usage_seconds_total{{{sel}}}[$__rate_interval])) by ({by}) * 100",
                      leg)], "percent"),
        row(102, "Memory", 23),
        panel(7, "timeseries", "Memory Usage", (0, 24, 12, 9),
              [target(f"sum(container_memory_usage_bytes{{{sel}}}) by ({by})", leg)], "decbytes"),
        panel(8, "timeseries", "Memory Cached", (12, 24, 12, 9),
              [target(f"sum(container_memory_cache{{{sel}}}) by ({by})", leg)], "decbytes"),
        row(103, "I/O", 33),
        panel(9, "timeseries", "Reads", (0, 34, 12, 9),
              [target(f"sum(rate(container_fs_reads_bytes_total{{{sel}}}[$__rate_interval])) by ({by})", leg)],
              "binBps"),
        panel(10, "timeseries", "Writes", (12, 34, 12, 9),
              [target(f"sum(rate(container_fs_writes_bytes_total{{{sel}}}[$__rate_interval])) by ({by})", leg)],
              "binBps"),
        row(104, "Network", 43),
        panel(11, "timeseries", "Received Network Traffic", (0, 44, 12, 9),
              [target(f"sum(rate(container_network_receive_bytes_total{{{sel}}}[$__rate_interval])) by ({by})",
                      leg)], "binBps"),
        panel(12, "timeseries", "Sent Network Traffic", (12, 44, 12, 9),
              [target(f"sum(rate(container_network_transmit_bytes_total{{{sel}}}[$__rate_interval])) by ({by})",
                      leg)], "binBps"),
    ]
    variables = [
        query_var("docker_host", "Docker Host", 'label_values({__name__=~"container.*"}, instance)'),
        query_var("service", "Compose service",
                  'label_values(container_last_seen{instance=~"$docker_host"}, container_label_com_docker_compose_service)'),
    ]
    return dashboard("cg-docker-containers", "Docker - Containers (cAdvisor)", panels, variables,
                     ["docker", "cadvisor", "codeguardian"],
                     "Container CPU, memory, I/O, network and restarts. Based on grafana.com 21743 rev 3 "
                     "(extends 19908); restart panel corrected, containers grouped by Compose service.",
                     time_from="now-1h")


# ------------------------------------------------------------------ 16110: FastAPI Observability -> API services
def api_dashboard() -> dict:
    """grafana.com 16110 (blueswen/fastapi-observability, MIT): same layout and panels, mapped to CodeGuardian's
    metric names. The two Loki panels are removed (no log stack), and cumulative-counter ratios are replaced by
    rates so the panels show current behaviour instead of all-time totals."""
    src = load_upstream("grafana-16110-fastapi-observability.json")
    m = 'service=~"$service", route!="/metrics"'
    exprs = {  # upstream panel id -> (title, expr, legend, unit)
        4: ("Total Requests (selected range)", f"sum(increase(codeguardian_http_requests_total{{{m}}}[$__range]))",
            "", "none"),
        16: ("Requests by route (selected range)",
             f"sum by (service, method, route) (increase(codeguardian_http_requests_total{{{m}}}[$__range])) > 0",
             "{{service}} {{method}} {{route}}", "none"),
        6: ("Requests Average Duration",
            f"sum by (service, route) (rate(codeguardian_http_request_duration_seconds_sum{{{m}}}[$__rate_interval]))"
            f" / sum by (service, route) (rate(codeguardian_http_request_duration_seconds_count{{{m}}}"
            f"[$__rate_interval])) > 0", "{{service}} {{route}}", "s"),
        22: ("5xx responses (selected range)",
             f'sum(increase(codeguardian_http_requests_total{{{m}, status=~"5.."}}[$__range])) or vector(0)',
             "", "none"),
        18: ("Percent of 2xx/3xx Requests",
             f'sum by (service) (rate(codeguardian_http_requests_total{{{m}, status=~"[23].."}}[$__rate_interval]))'
             f" / sum by (service) (rate(codeguardian_http_requests_total{{{m}}}[$__rate_interval]))",
             "{{service}}", "percentunit"),
        20: ("Percent of 5xx Requests",
             f'sum by (service) (rate(codeguardian_http_requests_total{{{m}, status=~"5.."}}[$__rate_interval]))'
             f" / sum by (service) (rate(codeguardian_http_requests_total{{{m}}}[$__rate_interval]))",
             "{{service}}", "percentunit"),
        8: ("P99 Requests Duration",
            f"histogram_quantile(0.99, sum by (service, route, le) "
            f"(rate(codeguardian_http_request_duration_seconds_bucket{{{m}}}[$__rate_interval])))",
            "{{service}} {{route}}", "s"),
        10: ("Requests In Process", 'sum by (service) (codeguardian_http_requests_in_flight{service=~"$service"})',
             "{{service}}", "none"),
        12: ("Requests Per Sec",
             f"sum by (service, route) (rate(codeguardian_http_requests_total{{{m}}}[$__rate_interval])) > 0",
             "{{service}} {{route}}", "reqps"),
    }
    panels = []
    for p in src["panels"]:
        if p.get("datasource", {}).get("type") == "loki":
            continue
        title, expr, legend, unit = exprs[p["id"]]
        q = copy.deepcopy(p)
        q["title"], q["datasource"] = title, DS
        q["targets"] = [target(expr, legend or "__auto", instant=q["type"] in ("stat", "bargauge"))]
        q.setdefault("fieldConfig", {}).setdefault("defaults", {})["unit"] = unit
        panels.append(q)
    # network / traffic row (API traffic in and out of every service)
    y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
    panels += [
        row(200, "API traffic", y),
        panel(201, "timeseries", "Request bytes received", (0, y + 1, 12, 8),
              [target('sum by (service) (rate(codeguardian_http_request_bytes_total{service=~"$service"}'
                      '[$__rate_interval]))', "{{service}}")], "Bps"),
        panel(202, "timeseries", "Response bytes sent", (12, y + 1, 12, 8),
              [target('sum by (service) (rate(codeguardian_http_response_bytes_total{service=~"$service"}'
                      '[$__rate_interval]))', "{{service}}")], "Bps"),
        panel(203, "timeseries", "Service-to-service calls by target and outcome", (0, y + 9, 12, 8),
              [target('sum by (service, target, outcome) (rate(codeguardian_service_client_requests_total'
                      '{service=~"$service"}[$__rate_interval])) > 0', "{{service}} -> {{target}} {{outcome}}")],
              "reqps"),
        panel(204, "timeseries", "Service-to-service p95 latency", (12, y + 9, 12, 8),
              [target('histogram_quantile(0.95, sum by (service, target, le) (rate('
                      'codeguardian_service_client_request_duration_seconds_bucket{service=~"$service"}'
                      '[$__rate_interval])))', "{{service}} -> {{target}}")], "s"),
    ]
    variables = [query_var("service", "Service", "label_values(codeguardian_service_info, service)")]
    return dashboard("cg-api-services", "CodeGuardian - API Services", panels, variables,
                     ["fastapi", "codeguardian", "api"],
                     "Request rate, errors and latency for every CodeGuardian service. Layout from grafana.com 16110 "
                     "(blueswen/fastapi-observability, MIT) mapped to codeguardian_http_* metrics; Loki panels removed.")


# ------------------------------------------------------------------ custom: AI agents, LLM and workflow
def agents_dashboard() -> dict:
    a = 'agent=~"$agent"'
    panels = [
        row(1, "Platform health", 0),
        panel(2, "stat", "Services up", (0, 1, 4, 5),
              [target('sum(up{job=~"codeguardian-.*"})', instant=True)], "none",
              "Targets answering /metrics.", defaults={"thresholds": {"mode": "absolute", "steps": [
                  {"color": "red", "value": None}, {"color": "green", "value": 18}]}}),
        panel(3, "stat", "Services down", (4, 1, 4, 5),
              [target('count(up{job=~"codeguardian-.*"} == 0) or vector(0)', instant=True)], "none",
              defaults={"thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None},
                                                                     {"color": "red", "value": 1}]}}),
        panel(4, "stat", "API success rate (5m)", (8, 1, 5, 5),
              [target('sum(rate(codeguardian_http_requests_total{route!="/metrics", status!~"5.."}[5m])) / '
                      'sum(rate(codeguardian_http_requests_total{route!="/metrics"}[5m]))', instant=True)],
              "percentunit", "Share of requests that did not fail with a 5xx.", defaults={"decimals": 2}),
        panel(5, "stat", "API p95 latency (5m)", (13, 1, 5, 5),
              [target('histogram_quantile(0.95, sum by (le) (rate(codeguardian_http_request_duration_seconds_bucket'
                      '{route!~"/metrics|/health|/ready"}[5m])))', instant=True)], "s"),
        panel(6, "stat", "Active scans", (18, 1, 3, 5), [target("sum(codeguardian_orchestrator_active_scans)",
                                                                instant=True)], "none"),
        panel(7, "stat", "Active agent tasks", (21, 1, 3, 5),
              [target("sum(codeguardian_agent_active_executions)", instant=True)], "none"),
        panel(8, "table", "Service availability", (0, 6, 24, 6),
              [target('up{job=~"codeguardian-.*"}', "", instant=True)], "none",
              transformations=[{"id": "labelsToFields", "options": {}},
                               {"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True},
                                                              "renameByName": {"Value": "up"}}}]),
        row(10, "AI agents", 12),
        panel(11, "timeseries", "Agent executions / min by outcome", (0, 13, 12, 8),
              [target(f"sum by (agent, outcome) (rate(codeguardian_agent_executions_total{{{a}}}[$__rate_interval]))"
                      " * 60", "{{agent}} {{outcome}}")], "none"),
        panel(12, "stat", "Executions (selected range)", (12, 13, 4, 4),
              [target(f"sum(increase(codeguardian_agent_executions_total{{{a}}}[$__range]))", instant=True)], "none",
              defaults={"decimals": 0}),
        panel(13, "stat", "Successful", (16, 13, 4, 4),
              [target(f'sum(increase(codeguardian_agent_executions_total{{{a}, outcome="success"}}[$__range]))',
                      instant=True)], "none", defaults={"decimals": 0, "color": {"mode": "fixed",
                                                                               "fixedColor": "green"}}),
        panel(14, "stat", "Failed", (20, 13, 4, 4),
              [target(f'sum(increase(codeguardian_agent_executions_total{{{a}, outcome="failure"}}[$__range]))'
                      " or vector(0)", instant=True)], "none",
              defaults={"decimals": 0, "thresholds": {"mode": "absolute", "steps": [
                  {"color": "green", "value": None}, {"color": "red", "value": 1}]}}),
        panel(15, "bargauge", "Success rate by agent (selected range)", (12, 17, 12, 4),
              [target(f'sum by (agent) (increase(codeguardian_agent_executions_total{{{a}, outcome="success"}}'
                      f"[$__range])) / sum by (agent) (increase(codeguardian_agent_executions_total{{{a}}}"
                      "[$__range]))", "{{agent}}", instant=True)], "percentunit",
              options={"orientation": "horizontal", "displayMode": "gradient"}, defaults={"min": 0, "max": 1}),
        panel(16, "timeseries", "Average execution time by agent", (0, 21, 8, 8),
              [target(f"sum by (agent) (rate(codeguardian_agent_execution_duration_seconds_sum{{{a}}}"
                      f"[$__rate_interval])) / sum by (agent) (rate(codeguardian_agent_execution_duration_seconds_count"
                      f"{{{a}}}[$__rate_interval]))", "{{agent}}")], "s"),
        panel(17, "timeseries", "p95 execution time by agent", (8, 21, 8, 8),
              [target(f"histogram_quantile(0.95, sum by (agent, le) (rate("
                      f"codeguardian_agent_execution_duration_seconds_bucket{{{a}}}[$__rate_interval])))",
                      "{{agent}}")], "s"),
        panel(18, "timeseries", "Active executions", (16, 21, 8, 8),
              [target(f"sum by (agent) (codeguardian_agent_active_executions{{{a}}})", "{{agent}}")], "none"),
        panel(19, "timeseries", "Agent failures by error code", (0, 29, 8, 8),
              [target(f"sum by (agent, error_code) (increase(codeguardian_agent_failures_total{{{a}}}"
                      "[$__rate_interval])) > 0", "{{agent}} {{error_code}}")], "none",
              defaults={"custom": {"drawStyle": "bars", "fillOpacity": 60, "lineWidth": 1}}),
        panel(20, "timeseries", "Orchestrator retries", (8, 29, 8, 8),
              [target(f"sum by (agent) (increase(codeguardian_orchestrator_agent_retries_total{{{a}}}"
                      "[$__rate_interval])) > 0", "{{agent}}")], "none",
              defaults={"custom": {"drawStyle": "bars", "fillOpacity": 60, "lineWidth": 1}}),
        panel(21, "timeseries", "A2A call outcomes (orchestrator view)", (16, 29, 8, 8),
              [target(f"sum by (agent, outcome) (rate(codeguardian_orchestrator_agent_calls_total{{{a}}}"
                      "[$__rate_interval])) * 60 > 0", "{{agent}} {{outcome}}")], "none",
              "Calls per minute; timeout and transport_error point at network or capacity problems."),
        row(30, "LLM (Azure OpenAI)", 37),
        panel(31, "timeseries", "LLM requests / min by outcome", (0, 38, 8, 8),
              [target("sum by (operation, outcome) (rate(codeguardian_llm_requests_total[$__rate_interval])) * 60 > 0",
                      "{{operation}} {{outcome}}")], "none",
              "Empty while LLM_MODE=mock: the deterministic mock makes no model calls."),
        panel(32, "timeseries", "LLM latency (avg and p95)", (8, 38, 8, 8),
              [target("histogram_quantile(0.95, sum by (operation, le) (rate("
                      "codeguardian_llm_request_duration_seconds_bucket[$__rate_interval])))", "p95 {{operation}}"),
               target("sum by (operation) (rate(codeguardian_llm_request_duration_seconds_sum[$__rate_interval])) / "
                      "sum by (operation) (rate(codeguardian_llm_request_duration_seconds_count[$__rate_interval]))",
                      "avg {{operation}}", "B")], "s"),
        panel(33, "timeseries", "Tokens / min", (16, 38, 8, 8),
              [target("sum by (model, type) (rate(codeguardian_llm_tokens_total[$__rate_interval])) * 60",
                      "{{model}} {{type}}")], "none"),
        panel(34, "stat", "Model failures (selected range)", (0, 46, 6, 4),
              [target('sum(increase(codeguardian_llm_requests_total{outcome!="success"}[$__range])) or vector(0)',
                      instant=True)], "none", defaults={"decimals": 0, "thresholds": {"mode": "absolute", "steps": [
                          {"color": "green", "value": None}, {"color": "orange", "value": 1}]}}),
        panel(35, "stat", "Tokens (selected range)", (6, 46, 6, 4),
              [target("sum(increase(codeguardian_llm_tokens_total[$__range])) or vector(0)", instant=True)], "none",
              defaults={"decimals": 0}),
        panel(36, "bargauge", "Findings validated by verdict (selected range)", (12, 46, 12, 4),
              [target("sum by (verdict) (increase(codeguardian_findings_validated_total[$__range])) > 0",
                      "{{verdict}}", instant=True)], "none",
              options={"orientation": "horizontal", "displayMode": "basic"}, defaults={"decimals": 0}),
        row(40, "Scan workflow and PR gate", 50),
        panel(41, "bargauge", "Scans finished by status (selected range)", (0, 51, 8, 8),
              [target("sum by (scan_type, status) (increase(codeguardian_scans_finished_total[$__range])) > 0",
                      "{{scan_type}} {{status}}", instant=True)], "none",
              options={"orientation": "horizontal", "displayMode": "basic"}, defaults={"decimals": 0}),
        panel(42, "bargauge", "PR decisions (selected range)", (8, 51, 8, 8),
              [target("sum by (decision) (increase(codeguardian_pr_decisions_total[$__range])) > 0",
                      "{{decision}}", instant=True)], "none",
              options={"orientation": "horizontal", "displayMode": "basic"}, defaults={"decimals": 0}),
        panel(43, "timeseries", "Scan duration p95 by type", (16, 51, 8, 8),
              [target("histogram_quantile(0.95, sum by (scan_type, le) (rate(codeguardian_scan_duration_seconds_bucket"
                      "[$__rate_interval])))", "{{scan_type}}")], "s"),
        row(50, "MCP tools", 59),
        panel(51, "timeseries", "MCP tool calls / min by outcome", (0, 60, 12, 8),
              [target("sum by (server, tool, outcome) (rate(codeguardian_mcp_tool_calls_total[$__rate_interval])) * 60"
                      " > 0", "{{server}}.{{tool}} {{outcome}}")], "none"),
        panel(52, "timeseries", "MCP tool p95 duration", (12, 60, 12, 8),
              [target("histogram_quantile(0.95, sum by (server, tool, le) (rate("
                      "codeguardian_mcp_tool_call_duration_seconds_bucket[$__rate_interval])))",
                      "{{server}}.{{tool}}")], "s"),
    ]
    variables = [query_var("agent", "Agent", "label_values(codeguardian_agent_executions_total, agent)")]
    return dashboard("cg-agents", "CodeGuardian - AI Agents and Workflow", panels, variables,
                     ["codeguardian", "agents", "llm"],
                     "CodeGuardian's own dashboard: agent executions, failures, durations, retries, LLM usage, "
                     "scan outcomes and PR decisions. No community dashboard exists for these metrics.")


BUILD = {
    "infrastructure/node-exporter-full.json": node_exporter_full,
    "infrastructure/docker-containers.json": cadvisor_dashboard,
    "infrastructure/prometheus-overview.json": prometheus_overview,
    "codeguardian/codeguardian-api.json": api_dashboard,
    "codeguardian/codeguardian-agents.json": agents_dashboard,
}


def render(d: dict) -> str:
    return json.dumps(d, indent=2, sort_keys=False) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify the committed dashboards are up to date")
    args = ap.parse_args()
    stale = []
    for rel, build in BUILD.items():
        path = OUT / rel
        text = render(build())
        uids = [p["id"] for p in walk(json.loads(text)["panels"])]
        if len(uids) != len(set(uids)):
            raise SystemExit(f"{rel}: duplicate panel ids")
        if args.check:
            if not path.exists() or path.read_text() != text:
                stale.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            print(f"wrote {path.relative_to(ROOT)}")
    if stale:
        print("out of date (run python scripts/build_dashboards.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
