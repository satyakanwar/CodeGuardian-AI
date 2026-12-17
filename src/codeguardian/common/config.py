"""Central settings. Every value comes from environment variables (see .env.example / docs/env-vars.md)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- core -------------------------------------------------------------
    app_env: Literal["local", "azure"] = "local"
    adapter_mode: Literal["local", "azure"] = Field("local", alias="CG_ADAPTER_MODE")
    service_name: str = "codeguardian"
    db_owner: str = "codeguardian"  # which service database this process may use (set per service)
    log_level: str = "INFO"
    data_dir: Path = REPO_ROOT / ".data"

    # --- auth ---------------------------------------------------------------
    auth_mode: Literal["dev", "entra"] = "dev"
    entra_tenant_id: str = ""
    entra_api_audience: str = ""
    dev_jwt_secret: str = "dev-only-change-me-dev-only-change-me"  # noqa: S105 - dev default, rejected when APP_ENV=azure
    internal_auth_mode: Literal["shared_secret", "managed_identity"] = "shared_secret"
    internal_service_secret: str = "dev-internal-secret-change-me-0123456789"  # noqa: S105 - dev default, rejected when APP_ENV=azure
    internal_token_audience_prefix: str = "api://codeguardian"  # noqa: S105 - not a secret
    azure_client_id: str = ""

    # --- LLM / RAG -------------------------------------------------------
    llm_mode: Literal["mock", "azure"] = "mock"
    azure_openai_endpoint: str = ""
    azure_openai_api_key: str = ""
    azure_openai_api_version: str = "2024-10-21"
    azure_openai_chat_deployment: str = ""
    azure_openai_chat_model: str = ""          # model behind the deployment (e.g. gpt-5) when the names differ
    llm_reasoning_effort: str = "low"          # minimal|low|medium|high, only sent to reasoning models (gpt-5, o-series)
    azure_openai_embedding_deployment: str = ""
    embedding_dimensions: int = 1536
    rag_mode: Literal["local", "azure"] = "local"
    azure_search_endpoint: str = ""
    azure_search_api_version: str = "2024-07-01"  # GA REST version; the SDK default may be newer than your service
    azure_search_api_key: str = ""
    azure_search_knowledge_index: str = "cg-knowledge"
    azure_search_history_index: str = "cg-history"
    knowledge_dir: Path = REPO_ROOT / "knowledge"

    # --- storage -------------------------------------------------------------
    cosmos_endpoint: str = ""
    cosmos_key: str = ""
    cosmos_database: str = "codeguardian"
    azure_storage_account_url: str = ""
    azure_storage_connection_string: str = ""
    # Blob storage can be switched on its own: "" follows CG_ADAPTER_MODE; "azure" keeps databases local but puts
    # reports and checkpoints in Azure Blob Storage.
    blob_mode: Literal["", "local", "azure"] = ""
    # Public address of the web app, used for "Details" links on GitHub checks (e.g. https://cg.example.com)
    public_app_url: str = ""
    reports_container: str = "reports"
    artifacts_container: str = "artifacts"
    servicebus_namespace: str = ""
    servicebus_connection_string: str = ""
    servicebus_scan_queue: str = "scan-jobs"

    # --- GitHub -------------------------------------------------------------
    github_mode: Literal["mock", "app"] = "mock"
    github_app_id: str = ""
    github_app_private_key_path: str = ""
    github_app_private_key: str = ""
    github_webhook_secret: str = "dev-webhook-secret"  # noqa: S105 - dev default, rejected when APP_ENV=azure
    github_api_url: str = "https://api.github.com"
    github_check_name: str = "CodeGuardian / security-gate"

    # --- event bus ----------------------------------------------------------------
    event_bus_mode: Literal["local", "rabbitmq", "servicebus"] = "local"
    rabbitmq_url: str = "amqp://guest:guest@127.0.0.1:5672/"
    servicebus_events_topic: str = "cg-events"

    # --- microservice endpoints ---------------------------------------------------
    gateway_url: str = "http://127.0.0.1:8000"
    auth_service_url: str = "http://127.0.0.1:8010"
    repository_service_url: str = "http://127.0.0.1:8011"
    scan_service_url: str = "http://127.0.0.1:8012"
    findings_service_url: str = "http://127.0.0.1:8013"
    reporting_service_url: str = "http://127.0.0.1:8014"
    github_integration_url: str = "http://127.0.0.1:8015"
    knowledge_service_url: str = "http://127.0.0.1:8016"
    memory_service_url: str = "http://127.0.0.1:8017"
    knowledge_mode: Literal["service", "inprocess"] = "service"  # agents: RAG via the Knowledge service (MCP)

    # --- agent / MCP endpoints ---------------------------------------------------
    orchestrator_url: str = "http://127.0.0.1:8100"
    a2a_scanner_url: str = "http://127.0.0.1:8101"
    a2a_validator_url: str = "http://127.0.0.1:8102"
    a2a_reporter_url: str = "http://127.0.0.1:8103"
    a2a_report_validator_url: str = "http://127.0.0.1:8104"
    a2a_pr_gate_url: str = "http://127.0.0.1:8105"
    mcp_repository_url: str = "http://127.0.0.1:8201/mcp"
    mcp_analysis_url: str = "http://127.0.0.1:8202/mcp"
    mcp_github_url: str = "http://127.0.0.1:8203/mcp"
    mcp_allowed_hosts: str = ""  # extra Host headers MCP servers accept (comma separated)

    # --- limits ---------------------------------------------------------------
    max_repo_size_mb: int = 500
    max_files: int = 20000
    max_file_size_kb: int = 1024
    scan_timeout_seconds: int = 1800
    pr_scan_timeout_seconds: int = 600
    agent_task_timeout_seconds: int = 600
    tool_timeout_seconds: int = 300
    max_retries: int = 2
    retry_backoff_seconds: float = 1.0
    llm_max_concurrency: int = 8
    workspace_root: Path = REPO_ROOT / ".data" / "workspaces"
    workspace_ttl_minutes: int = 120
    allow_local_repos: bool = False  # dev only: permits file:// clone URLs (sample repos)
    local_repo_roots: str = str(REPO_ROOT / ".data" / "demo-repos")

    # --- policy / telemetry / foundry ---------------------------------------
    pr_policy_file: Path = REPO_ROOT / "policies" / "pr-policy.yaml"
    severity_map_file: Path = REPO_ROOT / "policies" / "severity-map.yaml"
    rules_dir: Path = REPO_ROOT / "rules"
    applicationinsights_connection_string: str = ""  # optional, Azure Container Apps only; not used on the VM
    metrics_enabled: bool = True  # Prometheus /metrics on every service
    report_validator_engine: Literal["local", "foundry"] = "local"
    foundry_project_endpoint: str = ""
    foundry_agent_id: str = ""

    @model_validator(mode="after")
    def _guard_production(self) -> Settings:
        if self.app_env == "azure":
            if self.auth_mode == "dev":
                raise ValueError("AUTH_MODE=dev is not allowed when APP_ENV=azure")
            if self.allow_local_repos:
                raise ValueError("ALLOW_LOCAL_REPOS is not allowed when APP_ENV=azure")
            if self.internal_auth_mode == "shared_secret" and "change-me" in self.internal_service_secret:
                raise ValueError("Default INTERNAL_SERVICE_SECRET cannot be used when APP_ENV=azure")
        return self

    @property
    def sqlite_path(self) -> Path:
        return self.data_dir / "codeguardian.db"

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def checkpoint_path(self) -> Path:
        return self.data_dir / "checkpoints.db"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
