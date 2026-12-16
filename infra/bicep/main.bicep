// CodeGuardian AI - Azure infrastructure for the microservice architecture (resource-group scope).
// Two-step deployment: deployApps=false (infra + registry), build/push images, then deployApps=true.
targetScope = 'resourceGroup'

@minLength(3)
@maxLength(12)
param prefix string = 'cgai'
param location string = resourceGroup().location
param deployApps bool = false
param imageTag string = 'latest'
@description('Chat model deployment (must be available in the region and within your quota)')
param chatModelName string = 'gpt-4o'
param chatModelVersion string = '2024-11-20'
param embeddingModelName string = 'text-embedding-3-small'
param embeddingModelVersion string = '1'
param embeddingDimensions int = 1536
param entraTenantId string = subscription().tenantId
@description('App ID URI of the CodeGuardian API app registration, e.g. api://codeguardian-api')
param entraApiAudience string
param githubAppId string = ''
@secure()
param githubWebhookSecret string
@secure()
param githubAppPrivateKey string = ''
@secure()
param internalServiceSecret string = '${newGuid()}${newGuid()}'

var tags = { application: 'codeguardian-ai', environment: prefix }

// ------------------------------------------------------------------ identities (one per data-owning service)
var identityNames = ['gateway', 'auth', 'repository', 'scan', 'findings', 'reporting', 'github-integration', 'knowledge', 'memory', 'orchestrator', 'agents', 'mcp', 'mcp-github']
module monitoring 'modules/monitoring.bicep' = { name: 'monitoring', params: { location: location, prefix: prefix, tags: tags } }
module identity 'modules/identity.bicep' = { name: 'identity', params: { location: location, prefix: prefix, tags: tags, names: identityNames } }
var ids = toObject(identity.outputs.list, x => x.name)
var allPrincipals = map(identity.outputs.list, x => x.principalId)

// ------------------------------------------------------------------ service registry (mirrors codeguardian.cli.SERVICES)
var apps = [
  { name: 'gateway', port: 8000, identity: 'gateway', owner: 'none', ingress: 'external', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 4 }
  { name: 'auth', port: 8010, identity: 'auth', owner: 'auth', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'repository', port: 8011, identity: 'repository', owner: 'repository', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'scan', port: 8012, identity: 'scan', owner: 'scan', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'findings', port: 8013, identity: 'findings', owner: 'findings', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 3 }
  { name: 'reporting', port: 8014, identity: 'reporting', owner: 'reporting', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'github-integration', port: 8015, identity: 'github-integration', owner: 'github-integration', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'knowledge', port: 8016, identity: 'knowledge', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 3 }
  { name: 'memory', port: 8017, identity: 'memory', owner: 'memory', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'orchestrator', port: 8100, identity: 'orchestrator', owner: 'orchestrator', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 2 }
  { name: 'scanner', port: 8101, identity: 'agents', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 4 }
  { name: 'validator', port: 8102, identity: 'agents', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 4 }
  { name: 'reporter', port: 8103, identity: 'agents', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.5', mem: '1Gi', maxReplicas: 2 }
  { name: 'report-validator', port: 8104, identity: 'agents', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'pr-gate', port: 8105, identity: 'agents', owner: 'none', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
  { name: 'mcp-repository', port: 8201, identity: 'mcp', owner: 'none', ingress: 'internal', mount: 'rw', cpu: '0.5', mem: '1Gi', maxReplicas: 2 }
  { name: 'mcp-analysis', port: 8202, identity: 'mcp', owner: 'none', ingress: 'internal', mount: 'ro', cpu: '2.0', mem: '4Gi', maxReplicas: 4 }
  { name: 'mcp-github', port: 8203, identity: 'mcp-github', owner: 'mcp-github', ingress: 'internal', mount: 'none', cpu: '0.25', mem: '0.5Gi', maxReplicas: 2 }
]

// database-per-service: containers owned by each service (mirrors codeguardian.storage.base.OWNERSHIP)
var dataOwners = [
  { name: 'auth', containers: [{ name: 'role_mappings', pk: '/id', ttl: -1 }] }
  { name: 'repository', containers: [{ name: 'repositories', pk: '/id', ttl: -1 }] }
  { name: 'scan', containers: [{ name: 'scans', pk: '/repository_id', ttl: -1 }] }
  { name: 'findings', containers: [{ name: 'findings', pk: '/scan_id', ttl: -1 }, { name: 'feedback', pk: '/repository_id', ttl: -1 }] }
  { name: 'memory', containers: [{ name: 'finding_history', pk: '/repository_id', ttl: -1 }, { name: 'audit_events', pk: '/target_id', ttl: -1 }, { name: 'feedback_hints', pk: '/repository_id', ttl: -1 }] }
  { name: 'reporting', containers: [{ name: 'reports', pk: '/scan_id', ttl: -1 }] }
  { name: 'github-integration', containers: [{ name: 'webhook_deliveries', pk: '/id', ttl: 604800 }, { name: 'pr_reviews', pk: '/repository_id', ttl: -1 }] }
  { name: 'orchestrator', containers: [{ name: 'agent_runs', pk: '/scan_id', ttl: 2592000 }] }
  { name: 'mcp-github', containers: [{ name: 'github_mock', pk: '/id', ttl: -1 }] }
]

// event topology (mirrors codeguardian.schemas.v1.SUBSCRIPTIONS)
var subscriptions = [
  { name: 'orchestrator', eventTypes: ['scan.requested', 'scan.resume_requested', 'scan.cancelled'] }
  { name: 'repository', eventTypes: ['scan.completed', 'pull_request.opened'] }
  { name: 'scan', eventTypes: ['pull_request.opened', 'pr.decision_overridden'] }
  { name: 'memory', eventTypes: ['feedback.submitted', 'audit.recorded'] }
]

module registry 'modules/registry.bicep' = {
  name: 'registry'
  params: { location: location, prefix: prefix, tags: tags, pullPrincipalIds: allPrincipals }
}
module kv 'modules/keyvault.bicep' = {
  name: 'keyvault'
  params: {
    location: location, prefix: prefix, tags: tags, readerPrincipalIds: allPrincipals
    internalServiceSecret: internalServiceSecret, githubWebhookSecret: githubWebhookSecret, githubAppPrivateKey: githubAppPrivateKey
  }
}
module cosmos 'modules/cosmos.bicep' = {
  name: 'cosmos'
  params: {
    location: location, prefix: prefix, tags: tags
    owners: map(dataOwners, o => { name: o.name, containers: o.containers, principalId: ids[o.name].principalId })
  }
}
module storage 'modules/storage.bicep' = {
  name: 'storage'
  params: {
    location: location, prefix: prefix, tags: tags
    containerOwners: [
      { container: 'reports', principalId: ids.reporting.principalId }
      { container: 'artifacts', principalId: ids.reporting.principalId }
      { container: 'checkpoints', principalId: ids.orchestrator.principalId }
    ]
  }
}
module bus 'modules/servicebus.bicep' = {
  name: 'servicebus'
  params: {
    location: location, prefix: prefix, tags: tags
    publisherPrincipalIds: map(filter(identity.outputs.list, x => contains(['auth', 'repository', 'scan', 'findings', 'reporting', 'github-integration', 'memory', 'orchestrator'], x.name)), x => x.principalId)
    subscribers: map(subscriptions, s => { name: s.name, eventTypes: s.eventTypes, principalId: ids[s.name].principalId })
  }
}
module search 'modules/search.bicep' = {
  name: 'search'
  params: { location: location, prefix: prefix, tags: tags, readerPrincipalIds: [ids.knowledge.principalId], contributorPrincipalIds: [ids.knowledge.principalId] }
}
module openai 'modules/openai.bicep' = {
  name: 'openai'
  params: {
    location: location, prefix: prefix, tags: tags, userPrincipalIds: [ids.agents.principalId, ids.knowledge.principalId]
    chatModelName: chatModelName, chatModelVersion: chatModelVersion, embeddingModelName: embeddingModelName, embeddingModelVersion: embeddingModelVersion
  }
}

var commonEnv = [
  { name: 'APP_ENV', value: 'azure' }
  { name: 'CG_ADAPTER_MODE', value: 'azure' }
  { name: 'EVENT_BUS_MODE', value: 'servicebus' }
  { name: 'SERVICEBUS_NAMESPACE', value: bus.outputs.fqdn }
  { name: 'SERVICEBUS_EVENTS_TOPIC', value: 'cg-events' }
  { name: 'LLM_MODE', value: 'azure' }
  { name: 'RAG_MODE', value: 'azure' }
  { name: 'KNOWLEDGE_MODE', value: 'service' }
  { name: 'AUTH_MODE', value: 'entra' }
  { name: 'ENTRA_TENANT_ID', value: entraTenantId }
  { name: 'ENTRA_API_AUDIENCE', value: entraApiAudience }
  { name: 'GITHUB_MODE', value: empty(githubAppId) ? 'mock' : 'app' }
  { name: 'GITHUB_APP_ID', value: githubAppId }
  { name: 'INTERNAL_AUTH_MODE', value: 'shared_secret' }
  { name: 'COSMOS_ENDPOINT', value: cosmos.outputs.endpoint }
  { name: 'COSMOS_DATABASE', value: 'codeguardian' }
  { name: 'AZURE_STORAGE_ACCOUNT_URL', value: storage.outputs.blobEndpoint }
  { name: 'AZURE_SEARCH_ENDPOINT', value: search.outputs.endpoint }
  { name: 'AZURE_OPENAI_ENDPOINT', value: openai.outputs.endpoint }
  { name: 'AZURE_OPENAI_CHAT_DEPLOYMENT', value: openai.outputs.chatDeployment }
  { name: 'AZURE_OPENAI_EMBEDDING_DEPLOYMENT', value: openai.outputs.embeddingDeployment }
  { name: 'EMBEDDING_DIMENSIONS', value: string(embeddingDimensions) }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: monitoring.outputs.appInsightsConnectionString }
]

module containerApps 'modules/containerapps.bicep' = if (deployApps) {
  name: 'containerapps'
  params: {
    location: location, prefix: prefix, tags: tags
    logAnalyticsCustomerId: monitoring.outputs.workspaceCustomerId, logAnalyticsSharedKey: monitoring.outputs.workspaceSharedKey
    storageAccountName: storage.outputs.name, registryServer: registry.outputs.loginServer, imageTag: imageTag
    identities: ids, keyVaultUri: kv.outputs.vaultUri, commonEnv: commonEnv, apps: apps
  }
}

output registryLoginServer string = registry.outputs.loginServer
output registryName string = registry.outputs.name
output keyVaultName string = kv.outputs.name
output services array = map(apps, a => a.name)
output apiUrl string = deployApps ? containerApps!.outputs.apiUrl : ''
output frontendUrl string = deployApps ? containerApps!.outputs.frontendUrl : ''
output webhookUrl string = deployApps ? '${containerApps!.outputs.apiUrl}/webhooks/github' : ''
