param location string
param prefix string
param tags object
param userPrincipalIds array
@description('Chat model available in your region/quota, e.g. gpt-4o')
param chatModelName string
param chatModelVersion string
param chatCapacity int = 30
param embeddingModelName string = 'text-embedding-3-small'
param embeddingModelVersion string = '1'
param embeddingCapacity int = 30

resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'aoai-${prefix}-${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  kind: 'OpenAI'
  sku: { name: 'S0' }
  properties: { customSubDomainName: 'aoai-${prefix}-${uniqueString(resourceGroup().id)}', disableLocalAuth: true, publicNetworkAccess: 'Enabled' }
}

resource chat 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: aoai
  name: 'chat'
  sku: { name: 'Standard', capacity: chatCapacity }
  properties: { model: { format: 'OpenAI', name: chatModelName, version: chatModelVersion } }
}

resource embed 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: aoai
  name: 'embedding'
  sku: { name: 'Standard', capacity: embeddingCapacity }
  properties: { model: { format: 'OpenAI', name: embeddingModelName, version: embeddingModelVersion } }
  dependsOn: [chat]
}

var openAiUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
resource ra 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in userPrincipalIds: {
  name: guid(aoai.id, p, openAiUser)
  scope: aoai
  properties: { roleDefinitionId: openAiUser, principalId: p, principalType: 'ServicePrincipal' }
}]

output endpoint string = aoai.properties.endpoint
output chatDeployment string = chat.name
output embeddingDeployment string = embed.name
