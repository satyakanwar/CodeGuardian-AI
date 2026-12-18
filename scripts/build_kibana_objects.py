"""Build the Kibana saved objects (data views, saved searches, Lens charts, dashboards) and Kibana rules.

    python scripts/build_kibana_objects.py          # writes monitoring/elk/kibana/
    python scripts/build_kibana_objects.py --check  # fails if the committed files are out of date

The elk-setup job (monitoring/elk/setup/setup.sh kibana) imports these into Kibana on start-up.
Objects carry fixed ids, so importing again overwrites them instead of creating duplicates.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "monitoring" / "elk" / "kibana"
CORE = "8.8.0"            # objects are written in the 8.8+ format; newer Kibana versions migrate them on import
ERRORS = "log.level : (error or critical)"
LOGS, ALERTS = "codeguardian-logs", "codeguardian-alerts"


# ------------------------------------------------------------------ building blocks
def data_view(id_: str, title: str, name: str) -> dict:
    return {"type": "index-pattern", "id": id_, "coreMigrationVersion": CORE, "typeMigrationVersion": "8.0.0",
            "attributes": {"title": title, "name": name, "timeFieldName": "@timestamp", "allowNoIndex": True,
                           "fieldAttrs": "{}", "fieldFormatMap": "{}", "runtimeFieldMap": "{}",
                           "sourceFilters": "[]"},
            "references": []}


def saved_search(id_: str, title: str, view: str, columns: list[str], query: str = "") -> dict:
    source = {"query": {"query": query, "language": "kuery"}, "filter": [],
              "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {"type": "search", "id": id_, "coreMigrationVersion": CORE, "typeMigrationVersion": "8.0.0",
            "attributes": {"title": title, "description": "", "columns": columns,
                           "sort": [["@timestamp", "desc"]], "grid": {}, "hideChart": False,
                           "isTextBasedQuery": False,
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern",
                            "id": view}]}


def col_count(query: str | None = None, label: str = "Count") -> dict:
    c = {"label": label, "customLabel": True, "dataType": "number", "operationType": "count",
         "isBucketed": False, "scale": "ratio", "sourceField": "___records___", "params": {"emptyAsNull": False}}
    if query:
        c["filter"] = {"query": query, "language": "kuery"}
    return c


def col_unique(field: str, label: str) -> dict:
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "unique_count",
            "isBucketed": False, "scale": "ratio", "sourceField": field, "params": {"emptyAsNull": False}}


def col_date() -> dict:
    return {"label": "@timestamp", "dataType": "date", "operationType": "date_histogram",
            "sourceField": "@timestamp", "isBucketed": True, "scale": "interval",
            "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False}}


def col_terms(field: str, order_by: str, size: int = 10, label: str | None = None) -> dict:
    return {"label": label or f"Top {size} values of {field}", "customLabel": bool(label), "dataType": "string",
            "operationType": "terms", "sourceField": field, "isBucketed": True, "scale": "ordinal",
            "params": {"size": size, "orderBy": {"type": "column", "columnId": order_by}, "orderDirection": "desc",
                       "otherBucket": True, "missingBucket": False, "parentFormat": {"id": "terms"}}}


def lens(id_: str, title: str, view: str, vis_type: str, columns: dict, visualization: dict,
         query: str = "") -> dict:
    layer = "layer1"
    return {"type": "lens", "id": id_, "coreMigrationVersion": CORE, "typeMigrationVersion": "8.9.0",
            "attributes": {
                "title": title, "description": "", "visualizationType": vis_type,
                "state": {"datasourceStates": {"formBased": {"layers": {layer: {
                              "columns": columns, "incompleteColumns": {},
                              # Lens requires bucket columns (terms, date histogram) before metric columns
                              "columnOrder": [k for k, c in columns.items() if c["isBucketed"]]
                              + [k for k, c in columns.items() if not c["isBucketed"]],
                              "sampling": 1}}}},
                          "visualization": {**visualization, **({"layerId": layer} if "layerId" in visualization
                                                                  else {})},
                          "query": {"query": query, "language": "kuery"}, "filters": [],
                          "internalReferences": [], "adHocDataViews": {}}},
            "references": [{"type": "index-pattern", "id": view, "name": f"indexpattern-datasource-layer-{layer}"}]}


def metric(id_: str, title: str, view: str, column: dict) -> dict:
    return lens(id_, title, view, "lnsMetric", {"m": column},
                {"layerId": "layer1", "layerType": "data", "metricAccessor": "m"})


def bars_over_time(id_: str, title: str, view: str, split_field: str, query: str = "",
                   series: str = "bar_stacked") -> dict:
    # breakdown (terms) first, then the date histogram, then the count, as Lens itself saves it
    cols = {"s": col_terms(split_field, "y", 15), "x": col_date(), "y": col_count()}
    vis = {"legend": {"isVisible": True, "position": "right"}, "valueLabels": "hide", "fittingFunction": "None",
           "preferredSeriesType": series,
           "layers": [{"layerId": "layer1", "accessors": ["y"], "position": "top", "seriesType": series,
                       "showGridlines": False, "layerType": "data", "xAccessor": "x", "splitAccessor": "s"}]}
    return lens(id_, title, view, "lnsXY", cols, vis, query)


def donut(id_: str, title: str, view: str, field: str, query: str = "") -> dict:
    cols = {"g": col_terms(field, "c", 10), "c": col_count()}
    vis = {"shape": "donut", "layers": [{"layerId": "layer1", "primaryGroups": ["g"], "metrics": ["c"],
                                         "numberDisplay": "percent", "categoryDisplay": "default",
                                         "legendDisplay": "default", "nestedLegend": False, "layerType": "data"}]}
    return lens(id_, title, view, "lnsPie", cols, vis, query)


def table(id_: str, title: str, view: str, fields: list[str], query: str = "") -> dict:
    cols = {f"t{i}": col_terms(f, "c", 20, label=f) for i, f in enumerate(fields)}
    cols["c"] = col_count()
    vis = {"layerId": "layer1", "layerType": "data", "columns": [{"columnId": k} for k in cols]}
    return lens(id_, title, view, "lnsDatatable", cols, vis, query)


def dashboard(id_: str, title: str, description: str, panels: list[tuple[dict, tuple[int, int, int, int]]],
              time_from: str = "now-24h") -> dict:
    panels_json, refs = [], []
    for n, (obj, (x, y, w, h)) in enumerate(panels, 1):
        pid = f"p{n}"
        panels_json.append({"type": obj["type"], "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
                            "panelIndex": pid, "embeddableConfig": {"enhancements": {}},
                            "panelRefName": f"panel_{pid}"})
        refs.append({"name": f"{pid}:panel_{pid}", "type": obj["type"], "id": obj["id"]})
    search_source = {"query": {"query": "", "language": "kuery"}, "filter": []}
    return {"type": "dashboard", "id": id_, "coreMigrationVersion": CORE, "typeMigrationVersion": "8.9.0",
            "attributes": {"title": title, "description": description, "panelsJSON": json.dumps(panels_json),
                           "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "syncCursor": True,
                                                      "syncTooltips": False, "hidePanelTitles": False}),
                           "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
                           "refreshInterval": {"pause": False, "value": 30000},
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)}},
            "references": refs}


# ------------------------------------------------------------------ CodeGuardian objects
def objects() -> list[dict]:
    logs_view = data_view(LOGS, "codeguardian-logs-*", "CodeGuardian logs")
    alerts_view = data_view(ALERTS, "codeguardian-alerts-*", "CodeGuardian alerts")
    log_cols = ["service.name", "log.level", "message", "scan_id", "correlation_id"]

    all_logs = saved_search("cg-search-all-logs", "CodeGuardian - all logs", LOGS, log_cols)
    errors = saved_search("cg-search-errors", "CodeGuardian - errors and warnings", LOGS,
                          log_cols + ["error.stack_trace"], "log.level : (warning or error or critical)")
    alert_history = saved_search("cg-search-alerts", "CodeGuardian - alert history", ALERTS,
                                 ["alert.status", "alert.name", "service.name", "alert.severity", "message"])

    m_lines = metric("cg-m-log-lines", "Log lines", LOGS, col_count(label="Log lines"))
    m_errors = metric("cg-m-errors", "Errors", LOGS, col_count(ERRORS, "Errors"))
    m_warnings = metric("cg-m-warnings", "Warnings", LOGS, col_count("log.level : warning", "Warnings"))
    m_services = metric("cg-m-services", "Services logging", LOGS, col_unique("service.name", "Services logging"))
    m_scans = metric("cg-m-scans", "Scans seen in logs", LOGS, col_unique("scan_id", "Scans in logs"))
    logs_by_service = bars_over_time("cg-v-logs-by-service", "Log volume by service", LOGS, "service.name")
    errors_by_service = bars_over_time("cg-v-errors-by-service", "Errors by service", LOGS, "service.name", ERRORS)
    levels = donut("cg-v-levels", "Log levels", LOGS, "log.level")
    top_errors = table("cg-v-top-errors", "Top error messages", LOGS, ["service.name", "message.keyword"], ERRORS)

    m_firing = metric("cg-m-alerts-firing", "Alert notifications (firing)", ALERTS,
                      col_count("alert.status : firing", "Firing"))
    m_resolved = metric("cg-m-alerts-resolved", "Alert notifications (resolved)", ALERTS,
                        col_count("alert.status : resolved", "Resolved"))
    alerts_over_time = bars_over_time("cg-v-alerts-over-time", "Alerts over time", ALERTS, "alert.name",
                                      "alert.status : firing")
    alerts_by_service = table("cg-v-alerts-by-service", "Alerts by service", ALERTS,
                              ["alert.name", "service.name", "alert.status"])

    logs_dash = dashboard(
        "cg-logs-overview", "CodeGuardian - Logs overview",
        "Logs of every CodeGuardian container (Filebeat -> Logstash -> Elasticsearch). To follow one scan "
        "across all services, search: scan_id : \"<scan id>\". To follow one request: correlation_id : \"<id>\".",
        [(m_lines, (0, 0, 8, 6)), (m_errors, (8, 0, 8, 6)), (m_warnings, (16, 0, 8, 6)),
         (m_services, (24, 0, 12, 6)), (m_scans, (36, 0, 12, 6)),
         (logs_by_service, (0, 6, 32, 12)), (levels, (32, 6, 16, 12)),
         (errors_by_service, (0, 18, 24, 12)), (top_errors, (24, 18, 24, 12)),
         (errors, (0, 30, 48, 15)), (all_logs, (0, 45, 48, 15))])
    alerts_dash = dashboard(
        "cg-alerts", "CodeGuardian - Alerts",
        "Alert notifications from Grafana (service down, container down, disk, errors, agent failures). "
        "Each alert appears once when it fires and once when it is resolved.",
        [(m_firing, (0, 0, 12, 6)), (m_resolved, (12, 0, 12, 6)),
         (alerts_over_time, (24, 0, 24, 12)), (alerts_by_service, (0, 6, 24, 12)),
         (alert_history, (0, 18, 48, 15))], time_from="now-7d")
    return [logs_view, alerts_view, all_logs, errors, alert_history, m_lines, m_errors, m_warnings, m_services,
            m_scans, logs_by_service, errors_by_service, levels, top_errors, m_firing, m_resolved,
            alerts_over_time, alerts_by_service, logs_dash, alerts_dash]


def es_query_rule(name: str, index: str, query: dict, minutes: int) -> dict:
    return {"name": name, "rule_type_id": ".es-query", "consumer": "stackAlerts", "schedule": {"interval": "1m"},
            "tags": ["codeguardian"], "actions": [],
            "params": {"searchType": "esQuery", "index": [index], "timeField": "@timestamp",
                       "esQuery": json.dumps({"query": query}), "size": 20, "threshold": [0],
                       "thresholdComparator": ">", "timeWindowSize": minutes, "timeWindowUnit": "m",
                       "excludeHitsFromPreviousRun": False, "aggType": "count", "groupBy": "all"}}


def rules() -> dict[str, dict]:
    return {
        "cg-errors-in-logs": es_query_rule(
            "CodeGuardian: errors in logs (last 5 min)", "codeguardian-logs-*",
            {"terms": {"log.level": ["error", "critical"]}}, 5),
        "cg-service-down": es_query_rule(
            "CodeGuardian: service or container down", "codeguardian-alerts-*",
            {"bool": {"filter": [{"term": {"alert.status": "firing"}},
                                 {"terms": {"alert.name": ["CodeGuardian service down",
                                                           "CodeGuardian container down"]}}]}}, 5),
    }


def render() -> dict[str, str]:
    files = {"codeguardian.ndjson": "".join(json.dumps(o, separators=(",", ":")) + "\n" for o in objects())}
    for rid, body in rules().items():
        files[f"rules/{rid}.json"] = json.dumps(body, indent=2) + "\n"
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    stale = []
    for rel, text in render().items():
        path = OUT / rel
        if args.check:
            if not path.exists() or path.read_text() != text:
                stale.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            print(f"wrote {path.relative_to(ROOT)}")
    if stale:
        print("out of date (run python scripts/build_kibana_objects.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
