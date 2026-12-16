# API reference

Generated from each service's live OpenAPI schema. **Clients call only the API Gateway** (`:8000`). It authenticates the user and
routes `/api/v1/*` to the owning service; the paths and response shapes are the same as the former monolithic API. Service-internal endpoints
(`/internal/*`) need a service token from an allowed caller and are never routed by the gateway.

Errors use one envelope everywhere: `{"error": {"code", "message", "details", "correlation_id"}}`. List endpoints use
`?limit=1..200&cursor=...` and return `{items, next_cursor}`. Roles: `viewer` < `developer` < `security_admin`.

## gateway (:8000)

| Method | Path | Summary |
|---|---|---|
| POST | `/api/v1/scans` | Queue a scan (runs asynchronously) |
| GET | `/api/v1/scans/{scan_id}` | Scan Detail |
| GET | `/api/v1/repositories/{repo_id}` | Repository Detail |
| GET | `/api/v1/findings` | Open findings across latest scans |
| GET | `/api/v1/findings/{finding_id}` | Finding Detail |
| POST | `/api/v1/findings/{finding_id}/suppress` | Explicitly suppress (security_admin, expires) |
| GET | `/api/v1/pull-requests` | List Prs |
| GET | `/api/v1/pull-requests/{pr_id}` | Pr Detail |
| GET | `/api/v1/dashboard/summary` | Dashboard |
| GET | `/api/v1/settings` | Settings View |
| GET | `/api/v1/agents/status` | Health of every microservice, agent and MCP server |
| POST | `/webhooks/github` | GitHub webhook pass-through |
| * | `/api/v1/{auth,me,repositories,scans,findings,feedback,reports,pull-requests,knowledge,agents,memory,audit}/...` | routed to the owning service |

## auth (:8010)

| Method | Path | Summary |
|---|---|---|
| POST | `/api/v1/auth/dev-token` | DEV ONLY: issue a local user token |
| GET | `/api/v1/me` | Me |
| GET | `/api/v1/auth/role-mappings` | Entra group -> CodeGuardian role mappings |
| PUT | `/api/v1/auth/role-mappings` | Map an Entra group to a role (security_admin, audited) |

## repository (:8011)

| Method | Path | Summary |
|---|---|---|
| POST | `/api/v1/repositories` | Create Repository |
| GET | `/api/v1/repositories` | List Repositories |
| GET | `/api/v1/repositories/{repo_id}` | Get Repository |
| POST | `/internal/repositories/ensure` | Ensure |
| GET | `/internal/repositories/{repo_id}` | Internal Get |
| GET | `/internal/stats` | Stats |

## scan (:8012)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/scans` | List Scans |
| GET | `/api/v1/scans/{scan_id}` | Get Scan |
| POST | `/api/v1/scans/{scan_id}/approval` | Resolve disputed findings (HITL) |
| POST | `/api/v1/scans/{scan_id}/cancel` | Cancel a queued, running or paused scan (security_admin, reason required) |
| POST | `/internal/scans` | Internal Create |
| GET | `/internal/scans` | Internal Latest |
| GET | `/internal/scans/{scan_id}` | Internal Get |
| PATCH | `/internal/scans/{scan_id}` | Internal Patch |
| PUT | `/internal/scans/{scan_id}/stages/{stage}` | Internal Stage |
| GET | `/internal/stats` | Stats |

## findings (:8013)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/scans/{scan_id}/findings` | Scan Findings |
| GET | `/api/v1/findings/{finding_id}` | Get Finding |
| POST | `/api/v1/findings/{finding_id}/feedback` | Developer feedback (a hint for future validation; never auto-suppresses) |
| GET | `/api/v1/feedback` | List Feedback |
| POST | `/internal/findings/bulk` | Bulk |
| POST | `/internal/findings/query` | Query |
| POST | `/internal/findings/by-ids` | By Ids |
| POST | `/internal/stats` | Stats |

## memory (:8017)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/memory/history` | Lifecycle history of a finding fingerprint |
| GET | `/api/v1/audit` | Audit trail (filter by target) |
| POST | `/internal/history/apply` | Classify findings as NEW/EXISTING/SUPPRESSED; FULL scans also update history and mark FIXED |
| GET | `/internal/feedback-hints` | Feedback Hints |
| POST | `/internal/suppressions` | Suppress |
| GET | `/internal/stats` | Stats |

## reporting (:8014)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/reports` | List Reports |
| GET | `/api/v1/reports/{report_id}` | Get Report |
| PUT | `/internal/files/{repository_id}/{scan_id}/{report_id}.{fmt}` | Put File |
| POST | `/internal/reports` | Create Report |
| GET | `/internal/reports` | By Scan |
| GET | `/internal/reports/{report_id}/files/{fmt}` | Get File |
| PATCH | `/internal/reports/{report_id}/validation` | Set Validation |

## github-integration (:8015)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/pull-requests` | List Prs |
| GET | `/api/v1/pull-requests/{pr_id}` | Get Pr |
| POST | `/api/v1/pull-requests/{pr_id}/override` | Authorised human override (mandatory reason, audited) |
| POST | `/internal/pr-reviews` | Record Review |
| GET | `/internal/pr-reviews` | Reviews For Scan |
| GET | `/internal/stats` | Stats |
| POST | `/webhooks/github` | GitHub App webhook (pull_request events) |

## knowledge (:8016)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/knowledge/documents` | Documents |
| GET | `/api/v1/knowledge/search` | Search |
| POST | `/api/v1/knowledge/ingest` | Index knowledge/ into Azure AI Search (security_admin, RAG_MODE=azure) |
| POST | `/internal/retrieve` | Retrieve |

## orchestrator (:8100)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/agents/runs` | Agent task executions (monitoring) |

## Agents (A2A) and MCP servers

The five agents expose A2A 1.0 JSON-RPC at `/a2a`, with an agent card at `/.well-known/agent-card.json`. The MCP servers expose Streamable HTTP
at `/mcp`; the Knowledge service exposes its MCP tool `search_security_knowledge` at `/tools/mcp`. See docs/microservices.md for callers.
