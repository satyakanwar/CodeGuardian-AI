# Testing and evaluation

| Suite | Command | What it covers |
|---|---|---|
| Unit | `pytest tests/unit` | schemas, secret masking, auth, storage/queue/blob adapters, policy truth table and overrides, severity normalisation and merging, evidence matching, report rendering and validator tampering, checkpoint persistence and resume, finding history lifecycle, security score |
| Contract (per service) | `pytest tests/unit/test_services.py` | each microservice in-process with its own database: auth rules, internal-caller allowlists, published and consumed events, idempotency, integrity |
| Architecture | `pytest tests/unit/test_architecture.py tests/unit/test_bus_and_ownership.py` | no service imports another; no unexpected synchronous calls between domain services; every data container has exactly one owner; database ownership enforced; event bus, outbox and dead-lettering |
| Integration | `pytest tests/integration` | RabbitMQ adapter against a real broker (skipped if none is running), MCP servers over real HTTP (allowlists, path traversal, URL refusal, analysers), A2A round trip (agent card, typed errors, auth, unreachable agent), evaluation metrics |
| End-to-end | `pytest tests/e2e` (RabbitMQ: `E2E_EVENT_BUS_MODE=rabbitmq`) | all 18 backend services as separate OS processes, through the gateway: full scan, reports, feedback not suppressing, PR BLOCK via signed webhook (dedupe, bad signature), safe PR APPROVE, HITL pause/resume, overrides, fail-closed with the analysis server killed, agent cards |
| Frontend | `cd frontend && npm run build` | strict TypeScript and production build |
| Infra | `bicep build infra/bicep/main.bicep` | template compiles |

Tests marked `tools` need semgrep, bandit, pylint, ruff, pip-audit (in `requirements/dev.txt`) and gitleaks on `PATH`. pip-audit
needs network access to its vulnerability service.

## Controlled test set
`samples/vulnerable-repo` contains 21 planted issues:
- SQL injection (2), hardcoded secrets (3), vulnerable dependencies (4);
- path traversal, insecure temp file, weak hash, weak random;
- command injection, eval, unsafe YAML, pickle;
- open redirect, missing input validation, TLS disabled, debug mode.

`samples/secure-repo` implements the same features securely. The ground truth is in `samples/expected-findings.json`.
`codeguardian evaluate` reports precision and recall before and after validation, plus the PR decision for both repositories.
The pip-audit results depend on the live advisory database, so bump the secure sample's pins when new advisories appear.
