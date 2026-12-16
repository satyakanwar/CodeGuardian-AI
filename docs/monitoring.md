# Monitoring: Prometheus + Grafana

CodeGuardian is monitored with self-hosted, open-source tools that run as containers next to the application.
Azure Monitor and Application Insights are **not** used on the VM (`APPLICATIONINSIGHTS_CONNECTION_STRING` stays empty).

```
                     ┌──────────────── Docker network "internal" ───────────────┐
 18 services ──/metrics──> Prometheus ◄── cAdvisor (containers)   [network "monitoring"]
                     │        │  ▲
                     │        │  └── Node Exporter (VM: CPU, memory, disk, network; host network,
                     │        │                     listens only on the monitoring bridge 172.31.250.1:9100)
                     │        ▼
 Internet ─443─> Caddy ─/grafana/─> Grafana (login) ──> Prometheus datasource (provisioned)
```

| Component | Image (pinned) | Reachable from | Data |
|---|---|---|---|
| Prometheus | `prom/prometheus:v3.13.0` (LTS) | Grafana; `127.0.0.1:9090` on the VM (SSH tunnel) | volume `prometheus-data`, 15 days / 5 GB |
| Grafana | `grafana/grafana:13.2.5` | `https://<domain>/grafana/` (login), `127.0.0.1:3000` locally | volume `grafana-data` |
| Node Exporter | `prom/node-exporter:v1.12.1` | Prometheus only (bridge address) | — |
| cAdvisor | `ghcr.io/google/cadvisor:0.55.1` | Prometheus only (no published port) | — |

Every image can be overridden from `.env` (`PROMETHEUS_IMAGE`, `GRAFANA_IMAGE`, `NODE_EXPORTER_IMAGE`,
`CADVISOR_IMAGE`) if a tag has to change. The services start automatically after a reboot
(`restart: unless-stopped`); Prometheus data, Grafana settings and dashboards are in named volumes and survive
restarts and `docker compose down` (not `down -v`).

## Application metrics

Every service (gateway, 8 domain services, orchestrator, 5 agents, 3 MCP servers) answers `GET /metrics`.
The endpoint is added in one place (`codeguardian serve` wraps every app with
`codeguardian.common.metrics.MetricsMiddleware`) and returns 404 to requests that came through a reverse proxy, so
it is only reachable on the private Docker network. Set `METRICS_ENABLED=false` to turn it off.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `codeguardian_service_info` | gauge | service, version, event_bus, llm_mode | 1 per running service |
| `codeguardian_http_requests_total` | counter | service, method, route, status | requests; `route` is the template (`/api/v1/scans/{scan_id}`), `unmatched` for unknown paths |
| `codeguardian_http_request_duration_seconds` | histogram | service, method, route | latency (avg, p95, p99) |
| `codeguardian_http_requests_in_flight` | gauge | service | concurrent requests |
| `codeguardian_http_request_bytes_total`, `…_response_bytes_total` | counter | service | API traffic in / out |
| `codeguardian_service_client_requests_total` | counter | service, target, outcome | service-to-service REST calls (`2xx`, `4xx`, `connection_error`, …) |
| `codeguardian_service_client_request_duration_seconds` | histogram | service, target | inter-service latency |
| `codeguardian_mcp_tool_calls_total` | counter | service, server, tool, outcome | MCP tool calls (`success`, `tool_error`, `transport_error`) |
| `codeguardian_mcp_tool_call_duration_seconds`, `…_retries_total` | histogram, counter | service, server, tool | |
| `codeguardian_agent_executions_total` | counter | agent, operation, outcome | agent task executions (`success` / `failure`) |
| `codeguardian_agent_failures_total` | counter | agent, operation, error_code | failures by code (`tool_failed`, `clone_failed`, `invalid_input`, `internal_error`, …) |
| `codeguardian_agent_execution_duration_seconds` | histogram | agent, operation | execution time (avg, p95) |
| `codeguardian_agent_active_executions` | gauge | agent | tasks running now |
| `codeguardian_orchestrator_agent_calls_total` | counter | agent, operation, outcome | every A2A attempt (`success`, `agent_error`, `timeout`, `transport_error`, `protocol_error`) |
| `codeguardian_orchestrator_agent_retries_total` | counter | agent, operation | retries |
| `codeguardian_orchestrator_agent_call_duration_seconds` | histogram | agent, operation | A2A round trip |
| `codeguardian_orchestrator_active_scans` | gauge | — | scan workflows running |
| `codeguardian_scans_finished_total` | counter | scan_type, status | `COMPLETED`, `FAILED`, `CANCELLED`, `AWAITING_APPROVAL`, … |
| `codeguardian_scan_duration_seconds` | histogram | scan_type, status | start → end |
| `codeguardian_pr_decisions_total` | counter | decision | `APPROVE`, `APPROVE_WITH_WARNING`, `BLOCK`, `PENDING_REVIEW` |
| `codeguardian_findings_validated_total` | counter | verdict | `TRUE_POSITIVE`, `FALSE_POSITIVE`, `UNCERTAIN`, `validation_unavailable` |
| `codeguardian_llm_requests_total` | counter | operation, model, outcome | Azure OpenAI calls (`explain`, `triage`, `summary`, `embed`); `success`, `invalid_output`, `error_ratelimit`, `error_timeout`, … |
| `codeguardian_llm_request_duration_seconds` | histogram | operation, model | LLM latency |
| `codeguardian_llm_tokens_total` | counter | model, type | `prompt` / `completion` tokens as reported by Azure OpenAI |
| `process_*`, `python_*` | — | (service from the scrape target) | CPU, memory, file descriptors, GC per service process |

Rules that keep the data honest and cheap:

- **Real data only.** Counters start at zero and change only when the event happens. In `LLM_MODE=mock` the
  deterministic mock makes no model calls, so the LLM panels stay empty — by design.
- **Bounded labels.** No repository, scan, user or customer IDs, no file paths and no error messages in labels
  (enforced by `tests/unit/test_metrics.py` and `tests/unit/test_monitoring_config.py`).
- Each Prometheus job (`codeguardian-gateway`, `-services`, `-orchestrator`, `-agents`, `-mcp`) adds a `service`
  label to series that do not have one (`honor_labels: true` keeps the application's own `service` label).

## Dashboards

Provisioned automatically into two folders (sources and every change: `monitoring/grafana/SOURCES.md`):

| Folder | Dashboard | Based on | Shows |
|---|---|---|---|
| CodeGuardian | **AI Agents and Workflow** (home) | custom | services up/down, API success rate and p95, agent executions/success/failures/avg/p95/active, retries, A2A outcomes, LLM requests/latency/tokens/failures, scan outcomes, PR decisions, findings by verdict, MCP tools |
| CodeGuardian | API Services | grafana.com 16110 (FastAPI Observability), adapted | requests, errors, latency p99, in-flight, bytes in/out, service-to-service calls |
| Infrastructure | VM - Node Exporter Full | grafana.com 1860 | VM CPU, memory, disk, filesystem, network |
| Infrastructure | Docker - Containers (cAdvisor) | grafana.com 21743, corrected | container CPU, memory, I/O, network, restarts |
| Infrastructure | Prometheus - Overview | grafana.com 3681 | Prometheus health, ingestion, storage |

Dashboards are files (`monitoring/grafana/dashboards`), rebuilt with `python scripts/build_dashboards.py`.
UI edits are not saved back (`allowUiUpdates: false`); to change a dashboard, change the build script.

## Open Grafana and Prometheus

- Production: `https://<CG_DOMAIN>/grafana/` — user `GRAFANA_ADMIN_USER`, password `GRAFANA_ADMIN_PASSWORD`.
  Optionally allow only your own addresses with `GRAFANA_ALLOWED_CIDRS` (Caddy answers 403 to everyone else).
- Prometheus (and Grafana in local mode) through an SSH tunnel:
  `ssh -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 azureuser@<vm>` → http://localhost:9090, http://localhost:3000
- `GRAFANA_ADMIN_PASSWORD` is applied when Grafana starts for the first time. To change it later:
  `docker compose exec grafana grafana cli admin reset-admin-password '<new>'`.

## Verify

```bash
# 1. every container running and healthy
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
# 2. Prometheus targets: 21 targets UP (18 services, Prometheus, Node Exporter, cAdvisor)
curl -s localhost:9090/api/v1/targets | python3 -c "import json,sys;t=json.load(sys.stdin)['data']['activeTargets'];print(sum(x['health']=='up' for x in t),'/',len(t),'up')"
# 3. all dashboard queries run, Grafana datasource OK, all 5 dashboards provisioned
GRAFANA_USER=admin GRAFANA_PASSWORD='<password>' python3 scripts/validate_monitoring.py --grafana http://127.0.0.1:3000
```

Locally (`docker-compose.yml` without the prod overlay) Grafana is on http://localhost:3000. In production the
`--grafana` check needs the tunnel above or `https://<domain>/grafana`.

Then check behaviour, not just plumbing:

| Check | How | Expected |
|---|---|---|
| Agent metrics update | run a scan in the UI | "Agent executions" and "Scans finished" increase within ~30 s |
| Failures are recorded | `docker compose stop mcp-analysis`, open a PR scan, `docker compose start mcp-analysis` | `Failed` agent executions, `transport_error` MCP calls, a `FAILED` scan and a `BLOCK` decision |
| Dashboards survive restarts | `docker compose restart grafana prometheus` | dashboards and history still there |
| Reboot recovery | `sudo reboot`, wait 2 minutes, step 1 again | all containers back, metrics continue |

`tests/e2e/test_end_to_end.py::test_metrics_reflect_the_real_scans` checks the same things automatically against
the 18 real service processes (success, failure, fail-closed BLOCK, no IDs in labels).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `node-exporter` target DOWN | the host firewall blocks the monitoring bridge: `sudo ufw allow in on cg-monitoring to any port 9100 proto tcp` (Ubuntu's ufw is off by default on Azure images) |
| `node-exporter` restarting, "cannot assign requested address" | the `172.31.250.0/24` subnet is taken on this host: change it in `scripts/generate_deploy.py` (MONITORING_SUBNET/GATEWAY), regenerate, `docker compose up -d` |
| cAdvisor panels empty | `docker compose logs cadvisor`; cAdvisor needs the host mounts listed in `docker-compose.yml` (Linux hosts; Docker Desktop is not supported) |
| `docker compose` says "set GRAFANA_ADMIN_PASSWORD" | add it to `.env` (it is required on purpose) |
| LLM panels empty | `LLM_MODE=mock`, or no scan has called the model yet |
