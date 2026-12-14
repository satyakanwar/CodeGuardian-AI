// Blob containers are owned by exactly one service; RBAC is scoped to the container.
param location string
param prefix string
param tags object
@description('[{ container, principalId }]')
param containerOwners array

resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  #disable-next-line BCP334
  name: take(replace('st${prefix}x${uniqueString(resourceGroup().id)}', '-', ''), 24)
  location: location
  tags: tags
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
    allowSharedKeyAccess: true // required by the Container Apps Azure Files mount for scan workspaces
  }
}

resource blob 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = { parent: sa, name: 'default' }
resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for c in ['reports', 'artifacts', 'checkpoints']: {
  parent: blob
  name: c
  properties: { publicAccess: 'None' }
}]

resource files 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = { parent: sa, name: 'default' }
resource share 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
  parent: files
  name: 'workspaces'
  properties: { shareQuota: 100 }
}

var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
resource scoped 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = [for o in containerOwners: {
  parent: blob
  name: o.container
}]
resource ra 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (o, i) in containerOwners: {
  name: guid(sa.id, o.container, o.principalId, blobContributor)
  scope: scoped[i]
  properties: { roleDefinitionId: blobContributor, principalId: o.principalId, principalType: 'ServicePrincipal' }
  dependsOn: [containers]
}]

output name string = sa.name
output blobEndpoint string = sa.properties.primaryEndpoints.blob
