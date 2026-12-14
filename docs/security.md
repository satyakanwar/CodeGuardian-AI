# Security model

| # | Requirement | Implementation |
|---|---|---|
| 1 | Never execute untrusted code | No install, build, test or hook execution. git runs with `core.hooksPath=/dev/null`, `protocol.allow=never` (https only), no submodules or LFS. pip-audit runs with `--disable-pip --no-deps` on a pinned copy. |
| 2 | Isolated tools | `mcp-analysis` runs in its own image as non-root, with a read-only rootfs, `cap_drop: ALL`, CPU/memory/PID limits, a read-only workspace mount and a scrubbed environment (no credentials). |
| 3, 4 | Untrusted input and prompt injection | Repository text is wrapped in `<untrusted_code>` blocks; the system prompt forbids following instructions inside them; outputs are structured (Pydantic) and citations are checked against the supplied references. The LLM has no write tools and cannot change the decision. `samples/vulnerable-repo/README.md` contains an injection attempt, and the e2e test confirms it has no effect. |
| | Analyser tampering | Repository tool configs are ignored (explicit `--config`/`--rcfile`, `ruff --isolated`). Suppression comments are ignored (`--ignore-nosec`, `--disable-nosem`, `--ignore-noqa`, `--ignore-gitleaks-allow`). Semgrep receives explicit targets, so `.semgrepignore` files cannot hide code. |
| 5 | Secrets in logs | The JSON logger masks bearer tokens, keys, passwords, GitHub/AWS/Stripe tokens, JWTs and private keys. Secret evidence is redacted before it is stored (verified by the e2e test). |
| 6 | Least-privilege GitHub | App permissions: Checks RW, Pull requests RW, Contents R, Metadata R. Only `mcp-github` holds the key. Clone tokens carry `contents:read` only. |
| 7, 8 | Output, path and line validation | Strict schemas at every boundary. Paths are confined to the workspace (no `..`, absolute paths, symlinks or `.git`). Evidence must match the source at the reported lines. The report validator re-checks paths and lines. |
| 9 | Bounded execution | Retries, per-task timeouts, a scan deadline, an execution budget, recursion limit 25, one report regeneration, and repo/file size limits. |
| | Database per service | Every service can read and write only its own data. This is enforced in code (`OwnershipError`), by a separate SQLite file or volume per service locally, and by Cosmos DB RBAC scoped to each service's database in Azure. Blob containers each have one owner. |
| 10, 11 | Authenticated MCP, A2A and API | Every internal call carries a short-lived token bound to its audience (`X-Service-Token` for REST, `Authorization` for A2A and MCP). Each service, each internal endpoint and each MCP tool has its own caller allowlist. The gateway is the only public backend endpoint: it rejects requests without a valid user JWT (Entra ID in Azure) and forwards the user token, so services re-check roles. |
| 12 | Audit trail | Append-only `audit_events` for webhooks, decisions, approvals, overrides, suppressions and feedback. |
| 13, 14 | Deterministic and fail closed | Pure-Python policy. Every failure path publishes BLOCK, and the test suite kills the analysis server to prove it. |
| 15 | Safe file handling | Size and file-count caps, binary detection, symlinks not followed, UTF-8 decoding with replacement, workspace TTL cleanup. |

Additional controls:
- Webhook HMAC is verified over the raw body with constant-time comparison.
- Deliveries are de-duplicated.
- Overrides require security_admin, a reason of at least 20 characters, and no self-approval.
- Feedback never auto-suppresses a finding; suppression is explicit, audited and expires.
- `APP_ENV=azure` refuses dev auth, local repositories and default secrets at start-up.

## Hardening backlog (not implemented)
- Per-agent Entra app registrations, so internal calls use managed-identity tokens (`INTERNAL_AUTH_MODE=managed_identity`; the code path exists).
- Private endpoints for Cosmos, Storage, Service Bus, Search, OpenAI and Key Vault, plus a VNet-integrated environment with egress through Azure Firewall. Egress needs: github.com (clone), the PyPI/OSV advisory API (pip-audit), and Azure endpoints.
- Running each analysis in a per-scan Container Apps Job for stronger isolation between scans.
