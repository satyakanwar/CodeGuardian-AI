# Deploying CodeGuardian AI on an Azure Ubuntu VM with Docker

One Azure VM (Ubuntu 24.04) runs everything with Docker Compose: the 18 services, the frontend, RabbitMQ and the
monitoring stack (Prometheus, Grafana, Node Exporter, cAdvisor). Caddy terminates HTTPS with an automatic Let's
Encrypt certificate and is the only container reachable from the internet (ports 80/443).
Azure OpenAI and Azure AI Search are used as before; data lives in Docker volumes on the VM.

```
Internet ─443─> Caddy ─┬─ /            ─> frontend (nginx) ─/api, /webhooks─> gateway ─> 17 services + RabbitMQ
                       └─ /grafana/    ─> Grafana ─> Prometheus ─> /metrics of all services, Node Exporter, cAdvisor
SSH (22, your IP only) ─> VM            (Prometheus 127.0.0.1:9090 and RabbitMQ UI 127.0.0.1:15672 via SSH tunnel)
```

> Status: the Compose files, Prometheus configuration, Caddyfile and dashboards are validated (schema, `promtool`,
> `caddy validate`, every dashboard query run against a live Prometheus), and the application's `/metrics` were
> tested with all 18 services running. Docker images could not be built or pulled in the environment where this
> was prepared, so the **first `docker compose up` on the VM is the first full container test** — follow the
> "Verify" steps at the end.

## 1. Create the VM (Azure CLI)

```bash
az login
az group create -n rg-codeguardian -l centralindia
az vm create -g rg-codeguardian -n vm-codeguardian \
  --image Ubuntu2404 --size Standard_D4s_v5 --os-disk-size-gb 128 \
  --admin-username azureuser --generate-ssh-keys --public-ip-sku Standard --nsg-rule NONE
MYIP=$(curl -s https://api.ipify.org)
az network nsg rule create -g rg-codeguardian --nsg-name vm-codeguardianNSG -n ssh-my-ip --priority 100 \
  --protocol Tcp --destination-port-ranges 22 --source-address-prefixes "$MYIP/32" --access Allow
az network nsg rule create -g rg-codeguardian --nsg-name vm-codeguardianNSG -n https --priority 110 \
  --protocol Tcp --destination-port-ranges 80 443 --source-address-prefixes Internet --access Allow
az vm show -d -g rg-codeguardian -n vm-codeguardian --query publicIps -o tsv
```

(Portal equivalent: Ubuntu Server 24.04 LTS, `Standard_D4s_v5` — 4 vCPU / 16 GB, 128 GB disk, SSH key, inbound
ports: SSH from your IP only, HTTP, HTTPS.)

**Size:** the application with Prometheus/Grafana needs about 3 GB of memory; the ELK stack (logs) adds about
2.5 GB. Use at least **8 GB** (e.g. `Standard_B2ms` / `Standard_D2s_v5`) and add 4 GB of swap; 4 vCPU / 16 GB is
comfortable. Elasticsearch also needs `vm.max_map_count=262144` (docs/logging-and-alerts.md → Set up).

**Network security group: never open 3000, 8000, 9090, 9100, 8080 or 15672.** Those services are bound to
localhost or to private Docker networks anyway; the NSG is the second layer. Create a DNS A record
(e.g. `codeguardian.example.com`) pointing at the public IP. Outbound internet is needed for GitHub, Azure
OpenAI / AI Search, the container registries, the pip-audit vulnerability service and Let's Encrypt.

## 2. Connect

```bash
ssh azureuser@<public-ip>
sudo apt-get update && sudo apt-get -y upgrade
```

## 3. Install Docker Engine and the Compose plugin (official Docker repository)

```bash
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker containerd     # Docker starts at boot -> containers come back after a reboot
sudo usermod -aG docker "$USER" && newgrp docker
docker compose version                            # v2.24 or newer
```

## 4. Clone the repository

```bash
sudo mkdir -p /opt/codeguardian && sudo chown "$USER" /opt/codeguardian
git clone https://github.com/<owner>/CodeGuardian-AI.git /opt/codeguardian
cd /opt/codeguardian
```

Never copy your local `.env`, `.venv`, `.data`, `*.pem` or `frontend/node_modules` to the VM.

## 5. Environment and secrets

```bash
cp .env.example .env && chmod 600 .env
for k in DEV_JWT_SECRET INTERNAL_SERVICE_SECRET GITHUB_WEBHOOK_SECRET; do
  sed -i "s|^$k=.*|$k=$(openssl rand -hex 32)|" .env
done
sed -i "s|^RABBITMQ_PASSWORD=.*|RABBITMQ_PASSWORD=$(openssl rand -hex 24)|" .env
sed -i "s|^GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=$(openssl rand -base64 24 | tr -d '/+=')|" .env
grep ^GRAFANA_ADMIN_PASSWORD .env      # note it in your password manager
nano .env
```

| Setting | Value on the VM | Why |
|---|---|---|
| `CG_DOMAIN`, `CG_ACME_EMAIL` | `codeguardian.example.com`, your e-mail | HTTPS certificate (both required) |
| `GRAFANA_ADMIN_PASSWORD` | generated above | Grafana refuses to start without it |
| `GRAFANA_ALLOWED_CIDRS` | optional, e.g. `203.0.113.10/32` | only these addresses may open `/grafana` |
| `ALLOW_LOCAL_REPOS` | `false` | GitHub repositories only |
| `LLM_MODE`, `AZURE_OPENAI_*`, `RAG_MODE`, `AZURE_SEARCH_*` | as on your PC | existing Azure resources |
| `AUTH_MODE` / `APP_ENV` | `entra` / `azure` (or see step 6) | `dev` lets anyone sign in as admin |
| `GITHUB_MODE`, `GITHUB_APP_*` | `app` + App settings (docs/github-app-setup.md) | real PR checks |
| `PUBLIC_APP_URL` | `https://codeguardian.example.com` | "Details" links on GitHub checks |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | empty | monitoring is Prometheus + Grafana |
| `ELASTIC_PASSWORD`, `KIBANA_SYSTEM_PASSWORD`, `LOGSTASH_WRITER_PASSWORD`, `KIBANA_ENCRYPTION_KEY` | `openssl rand -hex 32` each | ELK stack (required); Kibana login = user `elastic` |
| `ALERT_EMAIL_TO`, `GRAFANA_SMTP_*` | your e-mail + SMTP login | alert e-mails (docs/logging-and-alerts.md) |
| `CG_IMAGE_PREFIX` | `ghcr.io/<owner>/codeguardian` when using CI/CD images | step 7b |

Secrets stay in `.env` on the VM (`chmod 600`, git-ignored) — or in Azure Key Vault if you later move to
Container Apps. The GitHub App private key goes to `./secrets/github-app.pem`, never into git
(`secrets/` and `*.pem` are git-ignored). The production overlay mounts that folder read-only into `mcp-github`
only; the container runs as uid 10001, so: `sudo chown 10001:10001 secrets/github-app.pem && sudo chmod 400
secrets/github-app.pem`, and set `GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/codeguardian/github-app.pem`.

## 6. Sign-in

With `AUTH_MODE=dev` anyone can pick any role. Use Microsoft Entra ID (`AUTH_MODE=entra`, `ENTRA_*`,
`VITE_ENTRA_*`, `APP_ENV=azure`), or for a private demo keep `dev` and restrict ports 80/443 in the NSG to your IP.

## 7. Start

### 7a. Build on the VM

```bash
C="docker compose -f docker-compose.yml -f docker-compose.prod.yml"
$C pull --ignore-buildable          # official images: Caddy, RabbitMQ, Prometheus, Grafana, Node Exporter, cAdvisor
$C --profile build build base       # shared Python base image
$C up -d --build                    # first build takes 10-20 minutes
```

### 7b. Use images built by CI/CD (no build on the VM)

Set `CG_IMAGE_PREFIX=ghcr.io/<owner>/codeguardian` in `.env`. If the GitHub packages are private, log in once
with a token that has only `read:packages`: `echo <token> | docker login ghcr.io -u <github-user> --password-stdin`.
Then deploy any built commit:

```bash
scripts/deploy-vm.sh <commit-sha>   # = docker compose pull + up -d --no-build, waits until all are healthy
```

### Check

```bash
$C ps                               # every container "running" and "(healthy)"
$C logs -f orchestrator             # follow one service (Ctrl+C to stop)
$C logs --tail=50 grafana prometheus
```

Open `https://<CG_DOMAIN>` (application) and `https://<CG_DOMAIN>/grafana/` (dashboards).

## 8. CI/CD (GitHub Actions → GHCR → VM)

`.github/workflows/vm-deploy.yml` on every push to `main`: **test** (lint, unit + integration tests, generated
files up to date, `promtool`, `docker compose config`) → **build** all images and push them to GitHub Container
Registry tagged with the commit SHA → **deploy**: SSH to the VM, check out that commit (so Compose and monitoring
configuration match the images) and run `scripts/deploy-vm.sh <sha>`. "Run workflow" with a `tag` redeploys an
older SHA without rebuilding (rollback).

One-time setup:

1. On the VM: create a deploy key pair `ssh-keygen -t ed25519 -f ~/.ssh/cg_deploy -N ""` and append
   `~/.ssh/cg_deploy.pub` to `~/.ssh/authorized_keys`. Allow SSH from GitHub-hosted runners in the NSG — or,
   better, use a self-hosted runner / Azure Bastion so port 22 stays restricted.
2. Repository **secrets**: `VM_HOST` (IP or DNS), `VM_USER` (`azureuser`), `VM_SSH_KEY` (contents of
   `~/.ssh/cg_deploy`), `VM_SSH_KNOWN_HOSTS` (output of `ssh-keyscan -t ed25519 <VM_HOST>` run from a trusted machine).
3. Repository **variables**: `VM_DEPLOY_ENABLED=true`, `VM_APP_DIR=/opt/codeguardian`; optionally `AUTH_MODE`,
   `ENTRA_SPA_CLIENT_ID`, `AZURE_TENANT_ID`, `ENTRA_API_SCOPE` for the frontend build.
4. Settings → Environments → `production`: add yourself as a required reviewer to approve each deployment.

Container **restart policies** and **deployments** are different things: `restart: unless-stopped` restarts a
crashed container or brings everything back after a reboot with the *same* version; only the workflow (or
`scripts/deploy-vm.sh`) changes the version that runs.

## 9. Operate

| Task | Command |
|---|---|
| Status | `$C ps` |
| Logs | `$C logs -f <service>` |
| Apply a `.env` change | `$C up -d` (recreates the affected containers) |
| Update (build on VM) | `git pull && $C --profile build build base && $C up -d --build` |
| Update (CI images) | push to `main`, or `scripts/deploy-vm.sh <sha>` |
| Roll back | `scripts/deploy-vm.sh <older-sha>` (or "Run workflow" with that tag) |
| Stop / start | `$C stop` / `$C start` (data stays) |
| Remove containers | `$C down` — **never** `down -v` unless you want to delete all data |
| Back up a volume | `docker run --rm -v codeguardian_findings-db:/d -v $PWD:/b alpine tar czf /b/findings-db.tgz -C /d .` |
| Prometheus / RabbitMQ UI | `ssh -L 9090:127.0.0.1:9090 -L 15672:127.0.0.1:15672 azureuser@<vm>` |

Volume names start with the Compose project name (the folder name, `codeguardian` for `/opt/codeguardian`);
`docker volume ls` shows them.

### After a reboot

Docker is enabled at boot and every container has `restart: unless-stopped`, so the stack comes back by itself:

```bash
sudo reboot
# 1-2 minutes later
ssh azureuser@<public-ip>
cd /opt/codeguardian && docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
```

If something stays down: `$C up -d` (starts anything stopped), then `$C logs --tail=100 <service>`.
Containers you stopped by hand (`$C stop`) stay stopped after a reboot, by design of `unless-stopped`.

## 10. Verify the deployment

Follow docs/monitoring.md → "Verify": all containers healthy, 21/21 Prometheus targets up,
`python3 scripts/validate_monitoring.py` green, a scan visible on the agent dashboard, a forced failure
recorded, dashboards still there after `restart`, and everything back after `sudo reboot`.

## Later: managed Azure instead of a VM

`infra/bicep` deploys the same services to Azure Container Apps (`docs/azure-deployment.md`). That path uses
Azure-native logging; the VM path described here uses Prometheus and Grafana.
