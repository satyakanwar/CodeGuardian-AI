param location string
param prefix string
param tags object
param pullPrincipalIds array

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: replace('acr${prefix}${uniqueString(resourceGroup().id)}', '-', '')
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { adminUserEnabled: false, publicNetworkAccess: 'Enabled' }
}

var acrPull = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
resource pull 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in pullPrincipalIds: {
  name: guid(acr.id, p, acrPull)
  scope: acr
  properties: { roleDefinitionId: acrPull, principalId: p, principalType: 'ServicePrincipal' }
}]

output loginServer string = acr.properties.loginServer
output name string = acr.name
