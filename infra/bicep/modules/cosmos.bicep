// Database-per-service: one Cosmos DB database per data-owning service. Each service's managed identity gets the
// data-plane role scoped to ITS database only, so no service can read another service's data.
param location string
param prefix string
param tags object
@description('[{ name, principalId, containers: [{ name, pk, ttl }] }]')
param owners array

var perService = [
  { name: 'processed_events', pk: '/id', ttl: 1209600 }
  { name: 'outbox', pk: '/id', ttl: -1 }
]
var containers = flatten(map(owners, o => map(concat(o.containers, perService), c => {
  db: 'codeguardian-${o.name}'
  name: c.name
  pk: c.pk
  ttl: c.ttl
})))

resource account 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' = {
  name: 'cosmos-${prefix}-${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    locations: [{ locationName: location, failoverPriority: 0 }]
    capabilities: [{ name: 'EnableServerless' }]
    disableLocalAuth: true
    minimalTlsVersion: 'Tls12'
    consistencyPolicy: { defaultConsistencyLevel: 'Session' }
  }
}

resource dbs 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' = [for o in owners: {
  parent: account
  name: 'codeguardian-${o.name}'
  properties: { resource: { id: 'codeguardian-${o.name}' } }
}]

resource cs 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = [for c in containers: {
  name: '${account.name}/${c.db}/${c.name}'
  properties: {
    resource: {
      id: c.name
      partitionKey: { paths: [c.pk], kind: 'Hash' }
      defaultTtl: c.ttl
      indexingPolicy: {
        indexingMode: 'consistent'
        includedPaths: [{ path: '/*' }]
        excludedPaths: [{ path: '/evidence/?' }, { path: '/description/?' }, { path: '/explanation/?' }, { path: '/"_etag"/?' }]
      }
    }
  }
  dependsOn: [dbs]
}]

// Built-in "Cosmos DB Built-in Data Contributor", scoped to the owning service's database
resource roles 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = [for o in owners: {
  parent: account
  name: guid(account.id, o.principalId, o.name)
  properties: {
    roleDefinitionId: '${account.id}/sqlRoleDefinitions/00000000-0000-0000-0000-000000000002'
    principalId: o.principalId
    scope: '${account.id}/dbs/codeguardian-${o.name}'
  }
  dependsOn: [dbs]
}]

output endpoint string = account.properties.documentEndpoint
