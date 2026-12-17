# Environment variables

Every setting is read from the environment (or `.env` locally). Names are case-insensitive. In Azure, secrets come from Key Vault references and managed identity replaces keys. `.env.example` is a commented template. `SERVICE_NAME` and `DB_OWNER` are set per container (Dockerfiles, Compose, Bicep, `codeguardian serve`).

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | local | `azure` refuses dev auth, local repos and default secrets |
| `CG_ADAPTER_MODE` | local | `local` = SQLite file per service (dev), `azure` = Cosmos DB database per service + Blob |
| `SERVICE_NAME` | codeguardian |  |
| `DB_OWNER` | codeguardian | the database this process may use; set per service |
| `LOG_LEVEL` | INFO |  |
| `DATA_DIR` | (repo-relative) |  |
| `AUTH_MODE` | dev |  |
| `ENTRA_TENANT_ID` |  |  |
| `ENTRA_API_AUDIENCE` |  |  |
| `DEV_JWT_SECRET` | (secret) |  |
| `INTERNAL_AUTH_MODE` | shared_secret |  |
| `INTERNAL_SERVICE_SECRET` | (secret) |  |
| `INTERNAL_TOKEN_AUDIENCE_PREFIX` | api://codeguardian |  |
| `AZURE_CLIENT_ID` |  |  |
| `LLM_MODE` | mock | `mock` = deterministic offline LLM |
| `AZURE_OPENAI_ENDPOINT` |  |  |
| `AZURE_OPENAI_API_KEY` | (secret) |  |
| `AZURE_OPENAI_API_VERSION` | 2024-10-21 |  |
| `AZURE_OPENAI_CHAT_DEPLOYMENT` |  |  |
| `AZURE_OPENAI_EMBEDDING_DEPLOYMENT` |  |  |
| `EMBEDDING_DIMENSIONS` | 1536 |  |
| `RAG_MODE` | local | Knowledge service index: `local` BM25 or `azure` AI Search |
| `AZURE_SEARCH_ENDPOINT` |  |  |
| `AZURE_SEARCH_API_KEY` | (secret) |  |
| `AZURE_SEARCH_KNOWLEDGE_INDEX` | cg-knowledge |  |
| `AZURE_SEARCH_API_VERSION` | 2024-07-01 | Search REST API version (GA) |
| `AZURE_SEARCH_HISTORY_INDEX` | cg-history |  |
| `KNOWLEDGE_DIR` | (repo-relative) |  |
| `COSMOS_ENDPOINT` |  |  |
| `COSMOS_KEY` | (secret) |  |
| `COSMOS_DATABASE` | codeguardian |  |
| `AZURE_STORAGE_ACCOUNT_URL` |  |  |
| `AZURE_STORAGE_CONNECTION_STRING` | (secret) | Key-based access, e.g. for local use |
| `BLOB_MODE` |  | Empty = follow `CG_ADAPTER_MODE`; `azure` = Blob Storage with local databases |
| `REPORTS_CONTAINER` | reports |  |
| `ARTIFACTS_CONTAINER` | artifacts |  |
| `SERVICEBUS_NAMESPACE` |  |  |
| `SERVICEBUS_CONNECTION_STRING` | (secret) |  |
| `SERVICEBUS_SCAN_QUEUE` | scan-jobs |  |
| `GITHUB_MODE` | mock | `mock` = local mock GitHub; `app` = real GitHub App (demo repos stay on the mock) |
| `PUBLIC_APP_URL` |  | Absolute app URL for check "Details" links |
| `GITHUB_APP_ID` |  |  |
| `GITHUB_APP_PRIVATE_KEY_PATH` |  |  |
| `GITHUB_APP_PRIVATE_KEY` | (secret) |  |
| `GITHUB_WEBHOOK_SECRET` | (secret) |  |
| `GITHUB_API_URL` | https://api.github.com |  |
| `GITHUB_CHECK_NAME` | CodeGuardian / security-gate |  |
| `EVENT_BUS_MODE` | local | `local` (SQLite, dev), `rabbitmq`, `servicebus` |
| `RABBITMQ_URL` | amqp://guest:guest@127.0.0.1:5672/ |  |
| `SERVICEBUS_EVENTS_TOPIC` | cg-events |  |
| `GATEWAY_URL` | http://127.0.0.1:8000 |  |
| `AUTH_SERVICE_URL` | http://127.0.0.1:8010 |  |
| `REPOSITORY_SERVICE_URL` | http://127.0.0.1:8011 |  |
| `SCAN_SERVICE_URL` | http://127.0.0.1:8012 |  |
| `FINDINGS_SERVICE_URL` | http://127.0.0.1:8013 |  |
| `REPORTING_SERVICE_URL` | http://127.0.0.1:8014 |  |
| `GITHUB_INTEGRATION_URL` | http://127.0.0.1:8015 |  |
| `KNOWLEDGE_SERVICE_URL` | http://127.0.0.1:8016 |  |
| `MEMORY_SERVICE_URL` | http://127.0.0.1:8017 |  |
| `KNOWLEDGE_MODE` | service | agents: `service` (Knowledge MCP) or `inprocess` |
| `ORCHESTRATOR_URL` | http://127.0.0.1:8100 |  |
| `A2A_SCANNER_URL` | http://127.0.0.1:8101 |  |
| `A2A_VALIDATOR_URL` | http://127.0.0.1:8102 |  |
| `A2A_REPORTER_URL` | http://127.0.0.1:8103 |  |
| `A2A_REPORT_VALIDATOR_URL` | http://127.0.0.1:8104 |  |
| `A2A_PR_GATE_URL` | http://127.0.0.1:8105 |  |
| `MCP_REPOSITORY_URL` | http://127.0.0.1:8201/mcp |  |
| `MCP_ANALYSIS_URL` | http://127.0.0.1:8202/mcp |  |
| `MCP_GITHUB_URL` | http://127.0.0.1:8203/mcp |  |
| `MAX_REPO_SIZE_MB` | 500 |  |
| `MAX_FILES` | 20000 |  |
| `MAX_FILE_SIZE_KB` | 1024 |  |
| `SCAN_TIMEOUT_SECONDS` | 1800 |  |
| `PR_SCAN_TIMEOUT_SECONDS` | 600 |  |
| `AGENT_TASK_TIMEOUT_SECONDS` | 600 |  |
| `TOOL_TIMEOUT_SECONDS` | 300 |  |
| `MAX_RETRIES` | 2 |  |
| `RETRY_BACKOFF_SECONDS` | 1.0 |  |
| `LLM_MAX_CONCURRENCY` | 8 |  |
| `WORKSPACE_ROOT` | (repo-relative) |  |
| `WORKSPACE_TTL_MINUTES` | 120 |  |
| `ALLOW_LOCAL_REPOS` | False | dev only: allow file:// clone URLs under LOCAL_REPO_ROOTS |
| `LOCAL_REPO_ROOTS` | (repo-relative) |  |
| `PR_POLICY_FILE` | (repo-relative) |  |
| `SEVERITY_MAP_FILE` | (repo-relative) |  |
| `RULES_DIR` | (repo-relative) |  |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` |  | Azure Container Apps only; empty on the VM |
| `METRICS_ENABLED` | true | `GET /metrics` on every service (docs/monitoring.md) |
| `REPORT_VALIDATOR_ENGINE` | local | `foundry` = planned integration |
| `FOUNDRY_PROJECT_ENDPOINT` |  |  |
| `FOUNDRY_AGENT_ID` |  |  |
| `CORS_ORIGINS` | http://localhost:5173,... | gateway allowed origins |
| `PORT` / `HOST` | per service | listen address for `codeguardian serve` |
| `RABBITMQ_PASSWORD` | | Docker Compose broker account |
| `VITE_API_BASE_URL`, `VITE_AUTH_MODE`, `VITE_ENTRA_CLIENT_ID`, `VITE_ENTRA_TENANT_ID`, `VITE_ENTRA_API_SCOPE` | | frontend build-time values (public) |

## VM deployment and monitoring (Docker Compose only)

| Variable | Default | Notes |
|---|---|---|
| `CG_DOMAIN`, `CG_ACME_EMAIL` | | production overlay: HTTPS host name and Let's Encrypt e-mail (required there) |
| `CG_IMAGE_PREFIX`, `CG_IMAGE_TAG` | `codeguardian`, `local` | image names; CI/CD uses `ghcr.io/<owner>/codeguardian` and the commit SHA |
| `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` | `admin`, (required) | Grafana login; the password is applied on Grafana's first start |
| `GRAFANA_ROOT_URL` | `http://localhost:3000/` | local only; production uses `https://<CG_DOMAIN>/grafana/` |
| `GRAFANA_ALLOWED_CIDRS` | all | source ranges allowed to open `/grafana` through Caddy |
| `PROMETHEUS_RETENTION_TIME`, `PROMETHEUS_RETENTION_SIZE` | `15d`, `5GB` | Prometheus data retention |
| `PROMETHEUS_IMAGE`, `GRAFANA_IMAGE`, `NODE_EXPORTER_IMAGE`, `CADVISOR_IMAGE` | pinned in docker-compose.yml | override an image tag without editing files |
| `ELASTIC_VERSION` | 9.6.0 | one version for Elasticsearch, Logstash, Kibana, Filebeat |
| `ELASTIC_PASSWORD`, `KIBANA_SYSTEM_PASSWORD`, `LOGSTASH_WRITER_PASSWORD`, `KIBANA_ENCRYPTION_KEY` | (required) | ELK secrets; Kibana login is user `elastic` |
| `LOG_RETENTION_DAYS` | 7 | days of log lines kept in Elasticsearch |
| `KIBANA_ALLOWED_CIDRS` | all | source ranges allowed to open `/kibana` through Caddy |
| `ES_HEAP`, `ES_MEM_LIMIT`, `LOGSTASH_HEAP`, `LOGSTASH_MEM_LIMIT`, `KIBANA_MEM_LIMIT` | 1g, 2g, 512m, 1g, 1g | ELK memory |
| `ALERT_EMAIL_TO` | | where alert e-mails go |
| `GRAFANA_SMTP_ENABLED`, `GRAFANA_SMTP_HOST`, `GRAFANA_SMTP_USER`, `GRAFANA_SMTP_PASSWORD`, `GRAFANA_SMTP_FROM` | false, smtp.gmail.com:587 | SMTP account Grafana sends alert e-mails with |
