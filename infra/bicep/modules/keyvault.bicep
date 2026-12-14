param location string
param prefix string
param tags object
param readerPrincipalIds array
@secure()
param internalServiceSecret string
@secure()
param githubWebhookSecret string
@secure()
param githubAppPrivateKey string

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('kv-${prefix}-${uniqueString(resourceGroup().id)}', 24)
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 30
    enablePurgeProtection: true
  }
}

resource s1 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'internal-service-secret', properties: { value: internalServiceSecret } }
resource s2 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'github-webhook-secret', properties: { value: githubWebhookSecret } }
resource s3 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'github-app-private-key', properties: { value: empty(githubAppPrivateKey) ? 'not-configured' : githubAppPrivateKey } }

var secretsUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
resource ra 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in readerPrincipalIds: {
  name: guid(kv.id, p, secretsUser)
  scope: kv
  properties: { roleDefinitionId: secretsUser, principalId: p, principalType: 'ServicePrincipal' }
}]

output vaultUri string = kv.properties.vaultUri
output name string = kv.name
