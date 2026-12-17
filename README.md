# CodeGuardian AI

Agentic AI code review, vulnerability scanning and pull-request security gate on Microsoft Azure.

CodeGuardian runs as **microservices**:
- an API Gateway in front of a React dashboard;
- 8 domain services, each with its own database: Auth, Repository, Scan Management, Findings, Reporting, GitHub Integration, Knowledge (RAG) and Memory;
- the LangGraph orchestrator;
- 5 A2A agents;
- 3 MCP tool servers.

Services talk to each other over REST in one direction only, and over events (RabbitMQ locally, Azure Service Bus in Azure). See
[docs/microservices.md](docs/microservices.md) for the full catalog.

The six specialised agents:

| Agent | What it does |
|---|---|
| **Orchestrator** | Runs the LangGraph workflow: retries, timeouts, checkpoints, human-in-the-loop, fail-closed routing |
| **Repository Scanner** | Clones the repo through MCP, then runs Semgrep, Bandit, pip-audit, Gitleaks, Ruff and Pylint and normalises the results |
| **Code Validation** | Checks every finding against the real source code, then triages it with RAG-grounded reasoning |
| **Report Generator** | Writes JSON, HTML and PDF reports to Blob Storage |
| **Report Validation** | Recomputes counts and checks paths, lines and hashes against the validated results |
| **PR Gate** | Applies the deterministic YAML policy and publishes the GitHub check run, inline comments and review |

How the pieces fit:
- LangGraph controls the workflow.
- A2A (official `a2a-sdk`, protocol 1.0) carries tasks between separately running agent services.
- MCP (official `mcp` SDK) gives each agent only the tools it needs.

**The LLM never makes the merge decision.** The policy is deterministic Python code, and any incomplete check produces BLOCK.

The original design is in [`docs/CodeGuardian_AI_Architecture.pdf`](docs/CodeGuardian_AI_Architecture.pdf). [`docs/architecture.md`](docs/architecture.md)
describes the current microservice architecture and how it differs from that design.

---

## Running it locally (no cloud credentials)

Every option below uses the clearly labelled local adapters: SQLite and files instead of Cosmos DB, Blob Storage and Service Bus;
a deterministic mock LLM; a BM25 retriever; and a mock GitHub. The UI shows a banner listing every mock component in use.

| Option | Best for | You need |
|---|---|---|
| **A. Native Windows (PowerShell)** | Windows without WSL or Docker | Python 3.12, Node 22, Git for Windows |
| **B. Native Linux / macOS** | Linux and Mac | Python 3.12, Node 22, git, make |
| **C. WSL2** | Windows, with the Linux commands as-is | WSL2 Ubuntu |
| **D. Docker Compose** | Everything containerised, like Azure | Docker Desktop |

After starting, open http://localhost:5173 and sign in with any user name and the **security_admin** role. Then send the demo PR
with the `seed-demo` command shown for your option. You will see:
- the PR scan blocked, with its findings;
- the generated reports;
- the mock GitHub check run;
- the agent timeline.

You can also start a full scan of `demo/demo-shop` from **Start New Scan**. The `main` branch is the secure version and `feature/quick-fixes` is the vulnerable one.

### A. Native Windows (PowerShell, no WSL or Docker)

Install the following first. Tick *Add to PATH* in each installer, then open a new PowerShell window.
- [Python 3.12](https://www.python.org/downloads/)
- [Node.js 22 LTS](https://nodejs.org)
- [Git for Windows](https://git-scm.com/download/win)

From the unzipped `codeguardian-ai` folder:

```powershell
.\cg.cmd setup       # venv, Python deps (incl. Semgrep/Bandit/Pylint/Ruff/pip-audit), gitleaks.exe, npm packages, .env
.\cg.cmd start       # opens the backend and frontend in two windows, then the browser
.\cg.cmd seed-demo   # demo repo + signed PR webhook -> the PR is BLOCKED
```

Other commands:

| Command | What it does |
|---|---|
| `.\cg.cmd stop` | stops all CodeGuardian processes |
| `.\cg.cmd test` | lint + all tests |
| `.\cg.cmd evaluate` | precision / recall / PR decision accuracy |
| `.\cg.cmd reset-data` | deletes local scan data |
| `.\cg.cmd dev` | backend only, in the current window |
| `.\cg.cmd frontend` | frontend only, in the current window |

`cg.cmd` runs `scripts\cg.ps1` with `-ExecutionPolicy Bypass` for that one process, so you don't need to change your system policy.
It works in both Windows PowerShell 5.1 and PowerShell 7. Troubleshooting is in [docs/windows.md](docs/windows.md).

### B. Native Linux / macOS

Requirements: Python 3.12+, Node 22, git, make, and [gitleaks 8.x](https://github.com/gitleaks/gitleaks/releases) on your `PATH`.

```bash
python3 -m venv .venv && source .venv/bin/activate
make install && cp .env.example .env
make dev            # terminal 1: gateway :8000 + 8 domain services + orchestrator + 5 agents + 3 MCP servers
make frontend       # terminal 2: http://localhost:5173
make seed-demo      # terminal 3
```

### C. WSL2 (Windows)

In an Administrator PowerShell, run `wsl --install -d Ubuntu`, then restart. In the Ubuntu terminal:

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip make git curl unzip
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs
curl -fsSL -o /tmp/gl.tgz https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_linux_x64.tar.gz
sudo tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks
cd ~ && unzip /mnt/c/Users/<you>/Downloads/codeguardian-ai.zip && cd codeguardian-ai
```

Then follow option B. http://localhost:5173 works from your Windows browser.

### D. Docker Compose

```bash
cp .env.example .env                  # PowerShell: Copy-Item .env.example .env   (or just: .\cg.cmd docker-up)
docker compose build base             # shared base image for the per-service images
docker compose up --build -d          # frontend http://localhost:5173, gateway http://localhost:8000/docs
docker compose exec mcp-github codeguardian seed-demo --webhook --api-url http://gateway:8000
```

That gives you 18 backend containers, the frontend and RabbitMQ. The RabbitMQ management UI is at http://127.0.0.1:15672 (user `codeguardian`).
Each data-owning service gets its own volume (database per service). Only the frontend and the gateway publish ports. The analysis container mounts the scan workspaces read-only, runs
as non-root with a read-only root filesystem, has no Linux capabilities, and has CPU, memory and PID limits.

### Using real Azure OpenAI, AI Search and GitHub locally

Set the following in `.env`:
- `LLM_MODE=azure` plus the Azure OpenAI variables;
- `RAG_MODE=azure` plus the AI Search variables (then run `codeguardian ingest`);
- `GITHUB_MODE=app` plus the GitHub App variables (see [docs/github-app-setup.md](docs/github-app-setup.md)).

Each mode can be switched independently.

## Tests and evaluation

```bash
make test        # (Windows: .\cg.cmd test)  ruff + 68 unit/contract/integration tests + 7 end-to-end tests (18 services as separate processes)
make evaluate    # precision / recall / PR-decision accuracy on the controlled test set
```

Latest run on the controlled set (mock LLM, local retriever):

| Repository | Reported (>= MINOR) | Precision | Recall | Gate decision |
|---|---|---|---|---|
| `samples/vulnerable-repo` (21 planted issues) | 39 | 0.949 | 1.00 (21/21) | BLOCK (expected BLOCK) |
| `samples/secure-repo` | 1 before validation, 0 after | 1.00 after validation | n/a | APPROVE (expected PASS) |

PR decision accuracy: **2/2**.

The two vulnerable-repo findings counted as false positives are real defects that the ground truth does not list: a
`requests` call without a timeout, and a `yaml.load` call missing its Loader. On the secure repository, validation removes the only
false positive, an open-redirect alert where the target is already checked.

The end-to-end tests cover:
- full scan, reports and integrity;
- a vulnerable PR blocked, with check run, inline comments and review;
- a safe PR approved;
- a disputed finding paused for human review, then resumed;
- authorised overrides (role, reason and no self-approval checks);
- failing closed when the analysis MCP server is down;
- authenticated agent cards, and service-to-service authentication on every microservice;
- secret redaction;
- feedback that never suppresses a finding.

## Repository layout

```
src/codeguardian/
  schemas/v1.py            shared, strict, versioned Pydantic contracts
  common/                  config, JSON logging with secret masking, auth (users + services)
  storage/                 database-per-service stores: local (SQLite/files) and Azure (Cosmos DB/Blob) adapters
  bus/                     event bus (local / RabbitMQ / Service Bus), outbox, idempotent consumers
  a2a_support.py           A2A server/client on a2a-sdk (agent cards, auth, typed errors)
  mcp_support.py           MCP server/client (Streamable HTTP, service auth, per-tool allowlists)
  policy/                  deterministic PR policy + severity normalisation
  rag/  llm/               RAG pipeline (BM25 / Azure AI Search hybrid) and LLM adapters (mock / Azure OpenAI)
  reports/                 JSON/HTML/PDF rendering
  services/common/         shared service framework: app factory, error envelope, service auth, REST clients
  services/gateway/        API Gateway (routing + composed views)
  services/<domain>/       auth, repository, scan, findings, reporting, github_integration, knowledge, memory
  services/orchestrator|agents|mcp_*   LangGraph orchestrator, 5 A2A agents, 3 MCP servers
frontend/                  React + TypeScript + Vite + Tailwind dashboard (11 sections)
policies/  rules/          gate policy, severity map, vendored Semgrep rules, tool configs
knowledge/                 RAG seed corpus (OWASP/CWE summaries, internal standard)
samples/                   controlled vulnerable/secure apps + ground truth
infra/bicep/               Azure: one Container App per service, Cosmos DB database per service, Service Bus topic, MI, KV
deploy/docker/             base image + one Dockerfile per service (generated by scripts/generate_deploy.py)
docker/  docker-compose.yml   frontend image + Compose stack incl. monitoring (generated)
monitoring/                Prometheus config (generated), Grafana provisioning and dashboards (scripts/build_dashboards.py)
docs/                      architecture, API, env vars, GitHub App, Azure deployment, security, testing
```

## Documentation

- [Architecture and implementation notes](docs/architecture.md)
- [Microservice catalog: data, APIs, events, callers](docs/microservices.md)
- [API reference](docs/api.md) (also live at `/docs`)
- [Environment variables](docs/env-vars.md)
- [GitHub App setup and branch protection](docs/github-app-setup.md)
- [Azure deployment](docs/azure-deployment.md)
- [Azure VM with Docker, CI/CD](docs/vm-deployment.md)
- [Monitoring: Prometheus + Grafana, metrics, dashboards](docs/monitoring.md)
- [Logs (ELK: Elasticsearch, Logstash, Kibana, Filebeat) and alerts](docs/logging-and-alerts.md)
- [Real GitHub PRs and Azure Blob Storage (local run)](docs/real-github-and-blob.md)
- [Security model](docs/security.md)
- [Testing and evaluation](docs/testing.md)
