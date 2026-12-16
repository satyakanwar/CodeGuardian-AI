# Real GitHub pull requests and Azure Blob Storage (local run)

This guide switches two parts from local stand-ins to the real services while everything else keeps running on
your PC with `.\cg.cmd start`:

| Part | Before | After |
|---|---|---|
| Reports and workflow checkpoints | files in `.data\blobs` | **Azure Blob Storage** |
| Pull requests | demo PRs only (mock GitHub) | **real PRs on your GitHub repository**, with a pass/block check |

The databases stay SQLite, and the demo commands (`seed-demo`, `pr-test`) keep working: repositories named `demo/...`
always use the mock.

---

## Part A: Azure Blob Storage

### A1. Create a Storage account (Azure portal)
1. **Create a resource**, then **Storage account**, then **Create**.
2. Choose your resource group and region. Use a name such as `cgstoragesatyapal` (lowercase letters and digits).
3. Set **Performance** to Standard and **Redundancy** to LRS.
4. On the **Advanced** tab, leave **Allow enabling anonymous access** off.
5. Click **Review + create**, then **Create**.

### A2. Copy the connection string
Open the Storage account, go to **Security + networking**, then **Access keys**, then **Show** next to key1, and
copy its **Connection string**.

### A3. Set `.env`
```
BLOB_MODE=azure
AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=...;AccountKey=...;EndpointSuffix=core.windows.net
```
The connection string contains the account key: keep it only in `.env`, which git ignores.

You do not need to create containers. `reports`, `artifacts` and `checkpoints` are created automatically on first
use, and they are private.

### A4. Check, restart, verify
```powershell
.\.venv\Scripts\codeguardian.exe check-azure     # "blob_storage": {"ok": true, ...}
.\cg.cmd stop
.\cg.cmd start
```
Run any scan. In the portal, the Storage account's **Containers** then show `reports` (HTML/PDF/JSON files) and
`checkpoints`. Reports created before the switch still open, because they are read from disk.

---

## Part B: Real GitHub pull requests

The flow: you open a PR on GitHub, GitHub sends a webhook to your PC through a tunnel, CodeGuardian scans it, and the
**`CodeGuardian / security-gate`** check appears on the PR with pass, warn or block.

### B1. A test repository
Use a repository you own, for example a new private repository `codeguardian-test` with a small Python file on `main`.
Private repositories work because the App provides a read token.

### B2. Start a tunnel to port 8000 (GitHub must reach your PC)
Start CodeGuardian first (`.\cg.cmd start`). Then use one of these options:

- **VS Code (simplest):** open the **Ports** panel (next to Terminal), click **Forward a Port** and enter `8000`.
  Then right-click the port, choose **Port Visibility**, and select **Public**. Copy the **Forwarded Address**,
  for example `https://abc123-8000.inc1.devtunnels.ms`.
- **cloudflared:** `winget install Cloudflare.cloudflared`, then `cloudflared tunnel --url http://localhost:8000`,
  and copy the `https://....trycloudflare.com` address.

Check the address in a browser: `https://<tunnel>/health` should answer `{"status":"ok"...}`. Keep the tunnel running while you test.
A quick tunnel's address changes each time you start it; when it does, update the App's webhook URL (B3).

Do not use smee.io: it changes the request body, so the signature check rejects every delivery.

### B3. Create the GitHub App
Go to GitHub, then your avatar, then **Settings > Developer settings > GitHub Apps > New GitHub App**.

| Field | Value |
|---|---|
| GitHub App name | `codeguardian-<yourname>` (must be unique on GitHub) |
| Homepage URL | `http://localhost:5173` |
| Webhook: Active | ticked |
| Webhook URL | `https://<tunnel>/webhooks/github` |
| Webhook secret | a long random value (make one below) |
| Repository permissions | **Checks: Read and write**, **Pull requests: Read and write**, **Contents: Read-only**, Metadata: Read-only (automatic) |
| Subscribe to events | **Pull request** |
| Where can this app be installed | Only on this account |

To make a secret in PowerShell:
```powershell
-join ((48..57)+(97..102) | Get-Random -Count 40 | ForEach-Object {[char]$_})
```

Click **Create GitHub App**. Then, on the App's page:
1. Note the **App ID**, shown near the top.
2. Scroll to **Private keys**, click **Generate a private key**, and a `.pem` file downloads. Move it to a safe folder
   **outside the project**, for example `C:\Users\Administrator\keys\codeguardian.pem`. Never commit it.

### B4. Install the App on your repository
On the App's page, click **Install App**, then **Install** on your account, then **Only select repositories**,
choose `codeguardian-test`, and click **Install**.

### B5. Set `.env`
```
GITHUB_MODE=app
GITHUB_APP_ID=1234567
GITHUB_APP_PRIVATE_KEY_PATH=C:\Users\Administrator\keys\codeguardian.pem
GITHUB_WEBHOOK_SECRET=<the same secret you entered in the App>
PUBLIC_APP_URL=http://localhost:5173
```
`PUBLIC_APP_URL` adds a "Details" link on the GitHub check that opens the scan in CodeGuardian.

### B6. Check the settings
```powershell
.\.venv\Scripts\codeguardian.exe check-github --repo <your-user>/codeguardian-test
```
Expect `"ok": true`. Otherwise the output names the problem:
- `missing_permissions`: fix them in the App, then **accept the new permissions** under the installation
  (GitHub > Settings > Applications > Installed GitHub Apps > Configure).
- `pull_request_events: false`: tick **Pull request** under the App's events.
- `installed_on_repo: null`: install the App on that repository (B4).
- `webhook_secret_set: false`: set `GITHUB_WEBHOOK_SECRET`.

Then restart:
```powershell
.\cg.cmd stop
.\cg.cmd start
```
and make sure the tunnel is still running.

### B7. Open a real pull request
```powershell
cd <your codeguardian-test clone>
git switch -c feature/test-gate
Add-Content app.py "`nPASSWORD = 'SuperSecret123!'`nimport subprocess`ndef run(cmd): return subprocess.run(cmd, shell=True)"
git commit -am "Test CodeGuardian"
git push -u origin feature/test-gate
```
On GitHub, open a pull request from `feature/test-gate` into `main`.

What should happen within a few minutes:
1. GitHub, under the App's **Advanced** tab (**Recent Deliveries**), shows a `pull_request` delivery answered with **202**.
2. CodeGuardian's **Scan History** shows a new **PR** scan for your repository.
3. The PR's **Checks** tab shows **CodeGuardian / security-gate**: first "in progress", then **failure (blocked)**
   for this example. The problem lines get review comments.
4. Push a fix (remove the password and `shell=True`) and a new scan runs on the new commit.

### B8. Make the check block merging (optional, recommended)
Go to the repository, then **Settings > Rules > Rulesets > New branch ruleset**:
1. Target the `main` branch.
2. Enable **Require status checks to pass**.
3. Add **CodeGuardian / security-gate**.
4. Save.

From then on, a PR with critical or major findings cannot be merged.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Delivery shows **401** in GitHub | `GITHUB_WEBHOOK_SECRET` differs from the App's secret; set the same value and restart |
| Delivery fails to connect / 502 | Tunnel not running, wrong URL, or CodeGuardian stopped; check `https://<tunnel>/health` |
| Delivery **202**, but no check appears | Run `check-github --repo ...`; usually missing **Checks: write** or the App is not installed on the repository |
| Scan fails at clone for a private repo | The App is not installed on that repository, or **Contents: Read** is missing |
| PR from a **fork** | Not supported locally; open PRs from branches in the same repository |
| `check-azure` says blob credentials rejected | Copy the full **connection string**, not just the key |

## Security notes
- The App can only write checks, comments and reviews. It never pushes code or approves PRs.
- The private key and connection string stay in `.env` / your key folder; never commit them.
- A public tunnel exposes only what the gateway exposes. Every webhook must carry a valid signature, and the web app
  still needs sign-in. Stop the tunnel when you are not testing, because dev login lets anyone choose a role.
