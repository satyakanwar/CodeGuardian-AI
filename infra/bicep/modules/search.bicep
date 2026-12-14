param location string
param prefix string
param tags object
param readerPrincipalIds array
param contributorPrincipalIds array

resource search 'Microsoft.Search/searchServices@2023-11-01' = {
  name: 'srch-${prefix}-${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  sku: { name: 'basic' }
  properties: { replicaCount: 1, partitionCount: 1, authOptions: { aadOrApiKey: { aadAuthFailureMode: 'http401WithBearerChallenge' } } }
}

var reader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '1407120a-92aa-4202-b7e9-c0e197c71c8f')
var contributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8ebe5a00-799e-43f5-93ac-243d3dce84a7')
var serviceContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7ca78c08-252a-4471-8644-bb5ff32d4ba0')
resource rr 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in readerPrincipalIds: {
  name: guid(search.id, p, reader)
  scope: search
  properties: { roleDefinitionId: reader, principalId: p, principalType: 'ServicePrincipal' }
}]
resource rc 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in contributorPrincipalIds: {
  name: guid(search.id, p, contributor)
  scope: search
  properties: { roleDefinitionId: contributor, principalId: p, principalType: 'ServicePrincipal' }
}]
resource rsc 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in contributorPrincipalIds: {
  name: guid(search.id, p, serviceContributor)
  scope: search
  properties: { roleDefinitionId: serviceContributor, principalId: p, principalType: 'ServicePrincipal' }
}]

output endpoint string = 'https://${search.name}.search.windows.net'
