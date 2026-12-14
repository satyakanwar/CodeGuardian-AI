param location string
param prefix string
param tags object
@description('One user-assigned identity per service that owns data, plus shared identities for stateless groups')
param names array

resource ids 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = [for n in names: {
  name: 'id-${prefix}-${n}'
  location: location
  tags: tags
}]

output list array = [for (n, i) in names: {
  name: n
  id: ids[i].id
  principalId: ids[i].properties.principalId
  clientId: ids[i].properties.clientId
}]
