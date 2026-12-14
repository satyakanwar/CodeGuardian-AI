// Asynchronous messaging: topic 'cg-events' with one subscription per consuming service, filtered on the
// event_type application property (mirrors codeguardian.schemas.v1.SUBSCRIPTIONS).
param location string
param prefix string
param tags object
param publisherPrincipalIds array
@description('[{ name, principalId, eventTypes: [] }]')
param subscribers array

resource ns 'Microsoft.ServiceBus/namespaces@2022-10-01-preview' = {
  name: 'sb-${prefix}-${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Standard' }
  properties: { disableLocalAuth: true, minimumTlsVersion: '1.2' }
}

resource topic 'Microsoft.ServiceBus/namespaces/topics@2022-10-01-preview' = {
  parent: ns
  name: 'cg-events'
  properties: { defaultMessageTimeToLive: 'P7D', requiresDuplicateDetection: true, duplicateDetectionHistoryTimeWindow: 'PT10M' }
}

resource subs 'Microsoft.ServiceBus/namespaces/topics/subscriptions@2022-10-01-preview' = [for s in subscribers: {
  parent: topic
  name: s.name
  properties: { lockDuration: 'PT5M', maxDeliveryCount: 5, deadLetteringOnMessageExpiration: true }
}]

// Replace the default match-all rule with an event-type filter
resource rules 'Microsoft.ServiceBus/namespaces/topics/subscriptions/rules@2022-10-01-preview' = [for (s, i) in subscribers: {
  parent: subs[i]
  name: '$Default'
  properties: {
    filterType: 'SqlFilter'
    sqlFilter: { sqlExpression: 'event_type IN (${join(map(s.eventTypes, t => '\'${t}\''), ', ')})' }
  }
}]

var sender = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39')
var receiver = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')
resource rs 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for p in publisherPrincipalIds: {
  name: guid(topic.id, p, sender)
  scope: topic
  properties: { roleDefinitionId: sender, principalId: p, principalType: 'ServicePrincipal' }
}]
resource rr 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (s, i) in subscribers: {
  name: guid(subs[i].id, s.principalId, receiver)
  scope: subs[i]
  properties: { roleDefinitionId: receiver, principalId: s.principalId, principalType: 'ServicePrincipal' }
}]

output fqdn string = '${ns.name}.servicebus.windows.net'
