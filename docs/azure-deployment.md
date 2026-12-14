# Azure deployment

## Prerequisites
- An Azure subscription and rights to create **role assignments** (Owner, or User Access Administrator plus Contributor) on the resource group.
- Azure OpenAI available in the region, with quota for one chat model and `text-embedding-3-small`. Adjust `chatModelName` and `chatModelVersion` to a model your region offers.
- Azure CLI 2.60+ with Bicep (`az bicep install`).
- Entra ID app registrations:
  - **API**: expose an API with App ID URI `api://codeguardian-api` and app roles `viewer`, `developer` and `security_admin`, then assign users or groups.
  - **SPA**: a single-page app with redirect URI = the frontend URL, and API permission to the API's scope.
- The GitHub App from [github-app-setup.md](github-app-setup.md).

## Steps
```bash
RG=rg-codeguardian; LOC=swedencentral
az group create -n $RG -l $LOC

# 1) Infrastructure only (Cosmos, Blob, Service Bus, Search, OpenAI, Key Vault, ACR, identities, monitoring)
az deployment group create -g $RG -f infra/bicep/main.bicep -p infra/bicep/main.parameters.json \
  -p githubWebhookSecret='<secret>' githubAppPrivateKey="$(cat app.pem)" githubAppId=<id> deployApps=false
ACR=$(az deployment group show -g $RG -n main --query properties.outputs.registryName.value -o tsv)

# 2) Images: one per service, built in ACR (no local Docker required)
az acr build -r $ACR -t codeguardian-base:v1 -f deploy/docker/base.Dockerfile .
for svc in gateway auth repository scan findings reporting github-integration knowledge memory orchestrator \
           scanner validator reporter report-validator pr-gate mcp-repository mcp-github; do
  az acr build -r $ACR -t codeguardian-$svc:v1 -f deploy/docker/$svc.Dockerfile --build-arg BASE_IMAGE=$ACR.azurecr.io/codeguardian-base:v1 .
done
az acr build -r $ACR -t codeguardian-mcp-analysis:v1 -f deploy/docker/mcp-analysis.Dockerfile .
az acr build -r $ACR -t codeguardian-frontend:v1 -f docker/Dockerfile.frontend \
  --build-arg VITE_AUTH_MODE=entra --build-arg VITE_ENTRA_CLIENT_ID=<spa-client-id> \
  --build-arg VITE_ENTRA_TENANT_ID=<tenant> --build-arg VITE_ENTRA_API_SCOPE=api://codeguardian-api/access .

# 3) Container Apps
az deployment group create -g $RG -f infra/bicep/main.bicep -p infra/bicep/main.parameters.json \
  -p githubWebhookSecret='<secret>' githubAppPrivateKey="$(cat app.pem)" githubAppId=<id> deployApps=true imageTag=v1

# 4) Index the knowledge base (the Knowledge service identity holds Search Index Data Contributor)
az containerapp exec -g $RG -n ca-cgai-knowledge --command "codeguardian ingest"
```
The workflow `.github/workflows/deploy.yml` runs the same steps through OIDC federated credentials.

## What gets deployed
- **Container Apps environment** with Log Analytics: **one Container App per microservice** (18) plus the frontend. Only
  `ca-*-gateway` and `ca-*-frontend` are external. Each service can be redeployed alone with
  `az containerapp update -n ca-cgai-<service> --image <acr>/codeguardian-<service>:<tag>`.
- **Cosmos DB: one database per service** (`codeguardian-<service>`). Each service's identity holds the data role on its own database only.
- **Service Bus topic `cg-events`** with a filtered subscription per consuming service (orchestrator, repository, scan, memory), dead-lettering and duplicate detection.
- **User-assigned managed identities**: one per data-owning service, plus shared ones for the agents and the MCP tool servers. All data-plane access is RBAC:
  - Cosmos DB Built-in Data Contributor (local auth disabled);
  - Storage Blob Data Contributor, scoped per container (reporting: reports and artifacts; orchestrator: checkpoints);
  - Service Bus Data Sender on the topic (publishing services) and Data Receiver on each service's own subscription;
  - Search Index Data Reader / Contributor;
  - Cognitive Services OpenAI User;
  - AcrPull;
  - Key Vault Secrets User.
- **Key Vault** (RBAC, purge protection) holding the internal service secret, the webhook secret and the GitHub App key, referenced from Container Apps secrets.
- **Azure Files share** `workspaces`: mounted read-write in `mcp-repository` and **read-only** in `mcp-analysis`.
- **Application Insights**: every service exports OpenTelemetry when `APPLICATIONINSIGHTS_CONNECTION_STRING` is set.

## Not verified in this repository
The Bicep compiles with `bicep build`, but it has **not** been deployed by the authors' test runs. Check region model
availability and quotas, and review the network exposure for your organisation (private endpoints and VNet integration are listed under *Hardening*
in [security.md](security.md)).
