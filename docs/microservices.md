# Microservice catalog

Every backend component is a separately deployable FastAPI service. They share **libraries** but never **code paths**. Shared:
- schemas: `codeguardian.schemas.v1`
- auth, logging and config: `codeguardian.common`
- HTTP conventions, typed clients and the app factory: `codeguardian.services.common`
- storage and event-bus adapters

`tests/unit/test_architecture.py` enforces that no service imports another service's code.

| Service | Port | Owns (database per service) | Public API (via gateway) | Internal API (allowed callers) | Publishes | Consumes |
|---|---|---|---|---|---|---|
| **gateway** | 8000 | nothing | all `/api/v1/*`, `/webhooks/github` | none | none | none |
| **auth** | 8010 | `role_mappings` | `/auth/dev-token`, `/me`, `/auth/role-mappings` | none | `audit.recorded` | none |
| **repository** | 8011 | `repositories` | `/repositories` | ensure, get, stats (gateway, orchestrator) | `audit.recorded` | `scan.completed`, `pull_request.opened` |
| **scan** | 8012 | `scans` | `/scans` list/detail, `/scans/{id}/approval`, `/scans/{id}/cancel` | create (gateway), get (gateway, orchestrator, github-integration), patch and stages (orchestrator), latest and stats (gateway) | `scan.requested`, `scan.resume_requested`, `scan.cancelled`, `audit.recorded` | `pull_request.opened`, `pr.decision_overridden` |
| **findings** | 8013 | `findings`, `feedback` | `/scans/{id}/findings`, `/findings/{id}`, feedback | bulk store (orchestrator), query and stats (gateway), by-ids (gateway, github-integration) | `feedback.submitted`, `audit.recorded` | none |
| **reporting** | 8014 | `reports` + blob `reports`, `artifacts` | `/reports`, downloads (integrity-checked) | file upload and metadata (reporter), file read (report-validator), validation status (orchestrator), by scan (gateway) | none | none |
| **github-integration** | 8015 | `webhook_deliveries`, `pr_reviews` | `/pull-requests`, override; `/webhooks/github` | record review (orchestrator), by scan and stats (gateway) | `pull_request.opened`, `pr.decision_overridden`, `audit.recorded` | none |
| **knowledge** | 8016 | the knowledge index (AI Search / local BM25) | `/knowledge/documents`, `/search`, `/ingest` | retrieve (scanner, validator, gateway); **MCP** `search_security_knowledge` (scanner, validator) | none | none |
| **memory** | 8017 | `finding_history`, `audit_events`, `feedback_hints` | `/memory/history`, `/audit` | history apply and feedback hints (orchestrator), suppressions and stats (gateway) | none | `feedback.submitted`, `audit.recorded` |
| **orchestrator** | 8100 | `agent_runs` + blob `checkpoints` | `/agents/runs` | none | `scan.completed`, `audit.recorded` | `scan.requested`, `scan.resume_requested`, `scan.cancelled` |
| scanner / validator / reporter / report-validator / pr-gate | 8101-8105 | nothing | none | A2A (orchestrator; pr-gate also github-integration) | none | none |
| mcp-repository / mcp-analysis | 8201-8202 | nothing (shared scan-workspace volume: rw / ro) | none | MCP (scanner, validator, report-validator) | none | none |
| mcp-github | 8203 | `github_mock` (local mock only) | none | MCP (orchestrator read, pr-gate write, mcp-repository token) | none | none |

## Communication rules

- **Synchronous REST goes in one direction only.** Only the **gateway** (to build combined views) and the **orchestrator** (the workflow needs results) call domain services. Two narrow, documented exceptions:
  - GitHub Integration reads findings for an override.
  - The reporter and report-validator agents store and read report files through the Reporting service.

  Domain services never call the gateway or the orchestrator, so the call graph has no cycles.
- **Asynchronous events** cover everything else. Each event is saved to the publishing service's outbox first and then sent, so none are lost. Consumers ignore any event they have already processed, so delivery is at least once with no duplicate effects. The topology is `SUBSCRIPTIONS` in `schemas/v1.py`; the RabbitMQ bindings and the Service Bus subscriptions mirror it.
- **A2A** connects the orchestrator to the agents. **MCP** connects agents to their tools: repository, analysis, GitHub and knowledge.
- **Authentication between services:** every internal call carries a short-lived JWT naming its target service (`X-Service-Token`), and each service has a list of callers it accepts. The gateway also forwards the user's bearer token, and services re-check roles on user endpoints.

## Adding a service

1. Create `src/codeguardian/services/<name>/app.py` using `create_service_app(...)`.
2. Add it to `SERVICES` in `cli.py`, and to `OWNERSHIP` if it owns data.
3. Run `python scripts/generate_deploy.py` to regenerate the Dockerfiles and Compose file.
4. Add it to `apps` (and `dataOwners`) in `infra/bicep/main.bicep`.
