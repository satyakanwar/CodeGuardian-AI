"""Deployment and monitoring configuration stays consistent with the service registry and the security rules."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import yaml

from codeguardian.cli import SERVICES
from codeguardian.common import metrics

ROOT = Path(__file__).resolve().parents[2]


def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generated_files_are_up_to_date():
    gen = _script("generate_deploy")
    assert (ROOT / "docker-compose.yml").read_text() == gen.compose(), "run python scripts/generate_deploy.py"
    assert (ROOT / "monitoring/prometheus/prometheus.yml").read_text() == gen.prometheus_config()
    dash = _script("build_dashboards")
    for rel, build in dash.BUILD.items():
        assert (dash.OUT / rel).read_text() == dash.render(build()), f"run python scripts/build_dashboards.py ({rel})"


def test_every_service_is_scraped_on_its_port():
    cfg = yaml.safe_load((ROOT / "monitoring/prometheus/prometheus.yml").read_text())
    assert cfg["global"]["scrape_interval"] == "15s"
    targets = {t for job in cfg["scrape_configs"] for sc in job.get("static_configs", []) for t in sc["targets"]}
    for name, (_, port, _) in SERVICES.items():
        assert f"{name}:{port}" in targets, name
    jobs = {j["job_name"] for j in cfg["scrape_configs"]}
    assert {"prometheus", "node-exporter", "cadvisor"} <= jobs


def test_monitoring_is_not_exposed_publicly():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    svcs = compose["services"]
    for name, svc in svcs.items():
        for port in svc.get("ports", []):
            assert name == "frontend" or port.startswith("127.0.0.1:"), f"{name} publishes {port} on all interfaces"
    for name in ("prometheus", "cadvisor"):
        assert "public" not in svcs[name].get("networks", []), name
    assert "ports" not in svcs["cadvisor"]
    node = svcs["node-exporter"]
    listen = next(a for a in node["command"] if a.startswith("--web.listen-address="))
    assert not listen.endswith("=:9100") and "0.0.0.0" not in listen  # bound to the private bridge address only
    assert "GRAFANA_ADMIN_PASSWORD:?" in svcs["grafana"]["environment"]["GF_SECURITY_ADMIN_PASSWORD"]
    assert svcs["grafana"]["environment"]["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
    for name in ("prometheus", "grafana", "node-exporter", "cadvisor"):
        assert svcs[name]["restart"] == "unless-stopped"
        assert re.search(r":v?\d+\.\d+\.\d+$", svcs[name]["image"].split(":-", 1)[1].rstrip("}")), "pin versions"
    assert {"prometheus-data", "grafana-data"} <= set(compose["volumes"])
    prod = (ROOT / "docker-compose.prod.yml").read_text()
    assert "grafana:\n    ports: !reset []" in prod


def test_dashboards_use_the_provisioned_datasource_and_unique_uids():
    uids = set()
    for path in (ROOT / "monitoring/grafana/dashboards").rglob("*.json"):
        d = json.loads(path.read_text())
        assert d["uid"] not in uids
        uids.add(d["uid"])
        text = path.read_text()
        assert "${DS_" not in text and "${VAR_" not in text, f"unresolved import input in {path.name}"
    assert len(uids) == 5
    ds = yaml.safe_load((ROOT / "monitoring/grafana/provisioning/datasources/prometheus.yml").read_text())
    assert ds["datasources"][0]["uid"] == "prometheus" and ds["datasources"][0]["url"] == "http://prometheus:9090"


def test_metric_labels_are_low_cardinality():
    forbidden = {"scan_id", "repository_id", "repo", "repository", "user", "customer_id", "path", "file", "file_path",
                 "error", "message", "url", "task_id", "commit_sha", "pr_number"}
    for value in vars(metrics).values():
        names = getattr(value, "_labelnames", None)
        if names is not None:
            assert not forbidden & set(names), (value._name, names)
