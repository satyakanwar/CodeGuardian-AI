// One Container App per microservice. Only the API gateway and the frontend have external ingress.
param location string
param prefix string
param tags object
param logAnalyticsCustomerId string
@secure()
param logAnalyticsSharedKey string
param storageAccountName string
param registryServer string
param imageTag string
@description('identity name -> { id, principalId, clientId }')
param identities object
param keyVaultUri string
param commonEnv array
@description('[{ name, port, identity, owner, ingress, mount, cpu, mem, maxReplicas }]')
param apps array

resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' existing = { name: storageAccountName }

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-${prefix}'
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: { destination: 'log-analytics', logAnalyticsConfiguration: { customerId: logAnalyticsCustomerId, sharedKey: logAnalyticsSharedKey } }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
  }
}

resource workspaces 'Microsoft.App/managedEnvironments/storages@2024-03-01' = {
  parent: env
  name: 'workspaces'
  properties: { azureFile: { accountName: sa.name, accountKey: sa.listKeys().keys[0].value, shareName: 'workspaces', accessMode: 'ReadWrite' } }
}

// Every service reaches every other through the environment's internal DNS: http://ca-<prefix>-<name>
var urlEnv = [for a in apps: {
  name: '${toUpper(replace(a.name, '-', '_'))}_INTERNAL_URL'
  value: 'http://ca-${prefix}-${a.name}'
}]
var serviceUrls = [
  { name: 'GATEWAY_URL', value: 'http://ca-${prefix}-gateway' }
  { name: 'AUTH_SERVICE_URL', value: 'http://ca-${prefix}-auth' }
  { name: 'REPOSITORY_SERVICE_URL', value: 'http://ca-${prefix}-repository' }
  { name: 'SCAN_SERVICE_URL', value: 'http://ca-${prefix}-scan' }
  { name: 'FINDINGS_SERVICE_URL', value: 'http://ca-${prefix}-findings' }
  { name: 'REPORTING_SERVICE_URL', value: 'http://ca-${prefix}-reporting' }
  { name: 'GITHUB_INTEGRATION_URL', value: 'http://ca-${prefix}-github-integration' }
  { name: 'KNOWLEDGE_SERVICE_URL', value: 'http://ca-${prefix}-knowledge' }
  { name: 'MEMORY_SERVICE_URL', value: 'http://ca-${prefix}-memory' }
  { name: 'ORCHESTRATOR_URL', value: 'http://ca-${prefix}-orchestrator' }
  { name: 'A2A_SCANNER_URL', value: 'http://ca-${prefix}-scanner' }
  { name: 'A2A_VALIDATOR_URL', value: 'http://ca-${prefix}-validator' }
  { name: 'A2A_REPORTER_URL', value: 'http://ca-${prefix}-reporter' }
  { name: 'A2A_REPORT_VALIDATOR_URL', value: 'http://ca-${prefix}-report-validator' }
  { name: 'A2A_PR_GATE_URL', value: 'http://ca-${prefix}-pr-gate' }
  { name: 'MCP_REPOSITORY_URL', value: 'http://ca-${prefix}-mcp-repository/mcp' }
  { name: 'MCP_ANALYSIS_URL', value: 'http://ca-${prefix}-mcp-analysis/mcp' }
  { name: 'MCP_GITHUB_URL', value: 'http://ca-${prefix}-mcp-github/mcp' }
]

resource cas 'Microsoft.App/containerApps@2024-03-01' = [for a in apps: {
  name: 'ca-${prefix}-${a.name}'
  location: location
  tags: union(tags, { service: a.name })
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identities[a.identity].id}': {} } }
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: { external: a.ingress == 'external', targetPort: a.port, transport: 'auto', allowInsecure: a.ingress != 'external' }
      registries: [{ server: registryServer, identity: identities[a.identity].id }]
      secrets: concat([
        { name: 'internal-service-secret', keyVaultUrl: '${keyVaultUri}secrets/internal-service-secret', identity: identities[a.identity].id }
      ], a.name == 'github-integration' ? [
        { name: 'github-webhook-secret', keyVaultUrl: '${keyVaultUri}secrets/github-webhook-secret', identity: identities[a.identity].id }
      ] : a.name == 'mcp-github' ? [
        { name: 'github-app-private-key', keyVaultUrl: '${keyVaultUri}secrets/github-app-private-key', identity: identities[a.identity].id }
      ] : [])
    }
    template: {
      containers: [{
        name: a.name
        image: '${registryServer}/codeguardian-${a.name}:${imageTag}'
        resources: { cpu: json(a.cpu), memory: a.mem }
        env: concat(commonEnv, serviceUrls, [
          { name: 'SERVICE_NAME', value: a.name }
          { name: 'DB_OWNER', value: a.owner }
          { name: 'AZURE_CLIENT_ID', value: identities[a.identity].clientId }
          { name: 'INTERNAL_SERVICE_SECRET', secretRef: 'internal-service-secret' }
        ], a.name == 'github-integration' ? [{ name: 'GITHUB_WEBHOOK_SECRET', secretRef: 'github-webhook-secret' }]
          : a.name == 'mcp-github' ? [{ name: 'GITHUB_APP_PRIVATE_KEY', secretRef: 'github-app-private-key' }] : [])
        volumeMounts: a.mount == 'none' ? [] : [{ volumeName: 'workspaces', mountPath: '/data/workspaces' }]
        probes: [
          { type: 'Liveness', httpGet: { path: '/health', port: a.port }, periodSeconds: 30 }
          { type: 'Readiness', httpGet: { path: '/health', port: a.port }, periodSeconds: 15 }
        ]
      }]
      volumes: a.mount == 'none' ? [] : [{ name: 'workspaces', storageType: 'AzureFile', storageName: workspaces.name, mountOptions: a.mount == 'ro' ? 'ro' : null }]
      scale: { minReplicas: 1, maxReplicas: a.maxReplicas }
    }
  }
}]

resource web 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-${prefix}-frontend'
  location: location
  tags: union(tags, { service: 'frontend' })
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identities.gateway.id}': {} } }
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: { external: true, targetPort: 8080 }
      registries: [{ server: registryServer, identity: identities.gateway.id }]
    }
    template: {
      containers: [{
        name: 'frontend'
        image: '${registryServer}/codeguardian-frontend:${imageTag}'
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
        env: [{ name: 'API_UPSTREAM', value: 'http://ca-${prefix}-gateway' }]
      }]
      scale: { minReplicas: 1, maxReplicas: 2 }
    }
  }
  dependsOn: [cas]
}

var gatewayIndex = indexOf(map(apps, a => a.name), 'gateway')
output apiUrl string = 'https://${cas[gatewayIndex].properties.configuration.ingress.fqdn}'
output frontendUrl string = 'https://${web.properties.configuration.ingress.fqdn}'
output internalUrls array = urlEnv
