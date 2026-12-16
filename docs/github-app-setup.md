# GitHub App setup and branch protection

## 1. Create the GitHub App
GitHub, then **Settings > Developer settings > GitHub Apps > New GitHub App** (use organisation settings for an org).

| Setting | Value |
|---|---|
| Homepage URL | your frontend URL |
| Webhook URL | `https://<api-host>/webhooks/github` (the `webhookUrl` Bicep output) |
| Webhook secret | a long random string, also stored as `GITHUB_WEBHOOK_SECRET` / Key Vault `github-webhook-secret` |
| Repository permissions | **Checks: Read & write**, **Pull requests: Read & write**, **Contents: Read-only**, **Metadata: Read-only** |
| Subscribe to events | **Pull request** |
| Where can it be installed | Only on this account (recommended) |

These are the least-privilege permissions. CodeGuardian never pushes code, never approves a PR, and only writes check runs,
review comments and COMMENT / REQUEST_CHANGES reviews. Clone tokens are minted separately with `contents:read` only.

## 2. Keys and IDs
- Note the **App ID** and set it as `GITHUB_APP_ID`.
- Generate a **private key** (.pem). Locally, set `GITHUB_APP_PRIVATE_KEY_PATH`; in Azure, pass it to the deployment as `githubAppPrivateKey` and it is stored in Key Vault. Never commit it.
- Set `GITHUB_MODE=app`.

## 3. Install the App
Install it on the repositories to protect. The installation ID is discovered automatically per repository.

For local development, expose the API (port 8000) with a tunnel and use `https://<tunnel>/webhooks/github` as the webhook URL: VS Code **Ports** (Public), `cloudflared tunnel --url http://localhost:8000` or `ngrok http 8000`. Do not use smee.io: it re-serialises the JSON body, so the signature check fails. Step-by-step: `docs/real-github-and-blob.md`.

## 4. Make the check required (this is what blocks merges)
A failing check only blocks merging once it is **required**:
1. Open a test PR so GitHub has seen the check name **`CodeGuardian / security-gate`** (configurable with `GITHUB_CHECK_NAME`).
2. In the repository, go to **Settings > Rules > Rulesets > New branch ruleset**, or the classic **Branch protection rules**, for `main`.
3. Enable **Require status checks to pass**, add `CodeGuardian / security-gate`, and enable **Require branches to be up to date**.
4. Optionally, restrict who can bypass the rule.

Results map to GitHub as follows:
- `failure` and `action_required` block the merge.
- `neutral` (minor findings only) and `success` allow it.
- If CodeGuardian cannot publish at all, the required check never completes, so the PR stays blocked.

## 5. Verify
Open a PR that adds `cursor.execute(f"... {user_input}")`. The check should go *in progress* and then *failure*, with an
inline comment on the line. Use a security_admin account to try an override from **Pull Request Reviews**. The override
publishes a new check run, and the audit trail records the actor and reason.
