# Architecture and implementation notes

The design baseline is `CodeGuardian_AI_Architecture.pdf` (v1.0) in this folder. Since then, the application has been refactored from
a monolithic API plus a shared database into **microservices with a database per service**. This page describes the
current architecture. The service-by-service catalog is in [microservices.md](microservices.md).

## Runtime

```
Frontend ─┐
GitHub ───┴─> API Gateway (8000) ─REST─> auth · repository · scan · findings · reporting · github-integration · knowledge · memory · orchestrator(runs)
                                                     │                                   │
                        ┌──────────── events (RabbitMQ / Azure Service Bus / local) ────┘
                        ▼
                 orchestrator (LangGraph) ─A2A─> scanner · validator · reporter · report-validator · pr-gate
                        │ REST (workflow writes)          │ MCP
                        ▼                                 ▼
          scan · findings · memory · reporting ·   mcp-repository · mcp-analysis · mcp-github · knowledge(/tools/mcp)
          repository · github-integration
```

### Example: what a pull request goes through
1. GitHub sends a webhook to the gateway, which passes it to **github-integration**. That service checks the signature, ignores duplicate deliveries, and publishes `pull_request.opened` with a fixed `scan_id` derived from the delivery ID.
2. **scan** consumes the event: it supersedes older scans of the same PR, creates the new scan, and publishes `scan.requested`. **repository** consumes the same event and registers the repository if it's new.
3. **orchestrator** consumes `scan.requested` and runs the LangGraph workflow. Through A2A, it calls the scanner, validator, reporter, report validator and PR gate. It writes results through the owning services' APIs: stage status to scan, findings to findings, lifecycle history to memory, report validation to reporting, the PR review to github-integration. At the end it publishes `scan.completed`, and repository updates the last scan and security score.
4. The PR gate publishes the GitHub check run through the GitHub MCP server. The decision is still the deterministic policy.

### Workflow (unchanged)
```
START -> intake -> scan -> validate -> [prepare_review -> human_review(interrupt)] -> generate_report
      -> validate_report -(REJECTED, once)-> generate_report -> (PR) pr_gate -> finalize -> END
any failure -> fail_closed (FAILED + BLOCK for PRs) -> END
```
If a service the workflow depends on is unreachable, the stage fails and the scan fails closed.

## Database per service

| Environment | How each service gets its own database |
|---|---|
| Local / dev | `DATA_DIR/db/<service>.db` (SQLite, labelled development adapter) |
| Docker Compose | one named volume per data-owning service |
| Azure | one Cosmos DB database `codeguardian-<service>` per service; the service's managed identity holds the data role on that database only |

Enforcement:
- **In code:** `storage.base.OWNERSHIP` is checked on every read and write, for blob containers too. Touching another service's container raises `OwnershipError`.
- **In tests:** `test_bus_and_ownership.py` and `test_architecture.py`.
- **In Azure:** RBAC scope.

The `codeguardian` owner is the legacy shared database, used only by low-level unit tests.

## Deployment and monitoring (single Azure VM)

```
                    Azure VM (Ubuntu 24.04) - Docker Compose, restart: unless-stopped
 Internet ─443─> Caddy ─┬─ /          frontend (nginx) ─/api,/webhooks─> gateway ─> 17 services, RabbitMQ   [internal]
                        └─ /grafana/  Grafana ─> Prometheus ──scrape /metrics every 15 s──> all 18 services  [internal]
                                                    ├──> cAdvisor (container CPU/memory/I/O/network/restarts) [monitoring]
                                                    └──> Node Exporter (VM CPU/memory/disk/network; host network,
                                                                         bound to the private monitoring bridge)
 GitHub Actions: test ─> build ─> push to GHCR (tag = commit SHA) ─> SSH ─> scripts/deploy-vm.sh <sha>
```

- Every service exposes `GET /metrics` (prometheus-client, one middleware for all FastAPI/A2A/MCP apps) with
  request, inter-service, agent, LLM, MCP and scan-workflow metrics (catalogue: [monitoring.md](monitoring.md)).
- Prometheus, cAdvisor and Node Exporter are never published; Grafana is reached through Caddy with a login.
- Dashboards: four community dashboards (grafana.com 1860, 21743, 3681, 16110 — adapted, see
  `monitoring/grafana/SOURCES.md`) plus one custom AI-agent dashboard; provisioned from files.
- Azure Monitor / Application Insights are not used on the VM. The Container Apps path in `infra/bicep` is unchanged.
- Logs: Filebeat ships every container's logs to Logstash, which parses the JSON log lines (service, level,
  `scan_id`, `correlation_id`) into Elasticsearch; Kibana at `/kibana/` has the *Logs overview* and *Alerts*
  dashboards ([logging-and-alerts.md](logging-and-alerts.md)).
- Alerts: Grafana alert rules (service down, container down, restarts, disk, memory, API errors, agent failures)
  notify by e-mail and write every notification to Elasticsearch, shown on the Kibana *Alerts* dashboard.
- Guide: [vm-deployment.md](vm-deployment.md).

## Decisions and differences from the PDF

| Topic | Implementation | Why |
|---|---|---|
| Service split | 8 domain services + gateway + orchestrator + 5 agents + 3 MCP servers | Each has one clear responsibility and its own data. The agents and MCP servers were already separate. |
| Auth service | Dev sign-in, `/me`, Entra group to role mappings. Tokens are checked locally by the shared library, never by calling the Auth service. | Keeps auth off the request path, so it can't become a single point of failure. |
| Findings vs Memory | Findings holds the records of each scan plus developer feedback. Memory holds what persists across scans: lifecycle history, suppressions, feedback hints and the audit trail. | No dependency between them in either direction. Memory learns about feedback from events. |
| Checkpoints | `BlobCheckpointSaver`: LangGraph's in-memory saver written through to the orchestrator's own blob container. Saves are serialised per scan, and local writes are atomic. | Cosmos DB's 2 MB item limit. The serialisation fixes a real race found during this refactor. |
| Event bus | Local (SQLite) adapter for no-Docker development; RabbitMQ (topic exchange, quorum queues, dead-lettering) in Compose; Azure Service Bus (topic + filtered subscriptions + duplicate detection) in Azure | All three are behind one interface, and the RabbitMQ adapter is tested against a real broker. |
| Service-to-service auth in Azure | Short-lived HS256 tokens per target service, signed with a Key Vault secret, over internal-only ingress. Managed-identity tokens are supported in code. | Per-service Entra app registrations cannot be created from plain Bicep. |
| Images | One base image plus a thin Dockerfile per service (`deploy/docker/<service>.Dockerfile`, generated from the service registry); the analysis MCP server has its own toolchain image | Each service is versioned and deployed independently while sharing dependency layers. |
| Foundry Agent Service | A planned integration point only (see foundry.md) | Can't be built or tested without a Foundry project. |

## Security score

`max(0, 100 - (25*CRITICAL + 10*MAJOR + 2*MINOR))`. It covers the open, validated findings of the latest completed FULL scan of the
default branch and is maintained by the Repository service from `scan.completed` events. A repository that has never been scanned has no score.

## Gate policy (unchanged)

Defined in `policies/pr-policy.yaml` and evaluated by a pure function in the PR Gate agent. The rules apply in this order:
1. A missing or failed stage, or a report that is not `VALID`: **BLOCK**.
2. A disputed CRITICAL or MAJOR finding: **PENDING_REVIEW** (`action_required`).
3. Any CRITICAL or MAJOR finding: **BLOCK**.
4. Only MINOR findings: **APPROVE_WITH_WARNING**.
5. Otherwise: **APPROVE**.
