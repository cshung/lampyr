targetScope = 'resourceGroup'

param installationId string
param tenantId string
param subscriptionId string
param resourceGroupName string
param clusterName string
param location string
param kubernetesVersion string
param nodeVmSize string
@minValue(1)
@maxValue(100)
param nodeCount int
param eventingEnabled bool
param eventingResourceGroup string
param ingressResourceGroup string
param lampyrSourceDigest string
param managedEntra bool = false
param operatorPrincipalId string = ''
param ingressDnsEnabled bool = false
param clusterOidcIssuerEnabled bool = false
param clusterWorkloadIdentityEnabled bool = false
param ingressDnsSubscriptionId string = ''
param ingressDnsResourceGroup string = ''
param ingressDnsZone string = ''
param ingressDnsRecord string = ''

var tags = {
  'lampyr-installation-id': installationId
}

var clusterProperties = {
  dnsPrefix: clusterName
  kubernetesVersion: kubernetesVersion
  enableRBAC: true
  agentPoolProfiles: [
    {
      name: 'nodepool1'
      count: nodeCount
      mode: 'System'
      osSKU: 'Ubuntu2404'
      osType: 'Linux'
      type: 'VirtualMachineScaleSets'
      vmSize: nodeVmSize
    }
  ]
  networkProfile: {
    networkPlugin: 'azure'
    networkPluginMode: 'overlay'
    networkDataplane: 'cilium'
    networkPolicy: 'cilium'
  }
  oidcIssuerProfile: {
    enabled: eventingEnabled || clusterOidcIssuerEnabled
  }
  securityProfile: {
    workloadIdentity: {
      enabled: eventingEnabled || clusterWorkloadIdentityEnabled
    }
  }
}

resource cluster 'Microsoft.ContainerService/managedClusters@2025-07-01' = {
  name: clusterName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: union(clusterProperties, managedEntra ? {
    aadProfile: {
      managed: true
      enableAzureRBAC: true
    }
    disableLocalAccounts: true
  } : {})
}

resource operatorAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (managedEntra) {
  name: guid(cluster.id, installationId, 'entra-operator')
  scope: cluster
  properties: {
    principalId: operatorPrincipalId
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      'b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b'
    )
  }
}

module ingressInfrastructure 'modules/ingress.bicep' = if (ingressDnsEnabled) {
  name: 'lampyr-ingress-${take(installationId, 12)}'
  scope: resourceGroup(ingressResourceGroup)
  params: {
    installationId: installationId
    location: location
    clusterPrincipalId: cluster.identity.principalId!
  }
}

module ingressDns 'modules/ingress-dns.bicep' = if (ingressDnsEnabled) {
  name: 'lampyr-ingress-dns-${take(installationId, 12)}'
  scope: resourceGroup(ingressDnsSubscriptionId, ingressDnsResourceGroup)
  params: {
    installationId: installationId
    zoneName: ingressDnsZone
    recordName: ingressDnsRecord
  }
}

module eventing 'modules/eventing.bicep' = if (eventingEnabled) {
  name: 'lampyr-eventing-${take(installationId, 12)}'
  scope: resourceGroup(eventingResourceGroup)
  params: {
    installationId: installationId
    location: location
    oidcIssuer: cluster.properties.oidcIssuerProfile.issuerURL
    clusterPrincipalId: cluster.identity.principalId!
    kubeletPrincipalId: cluster.properties.identityProfile.kubeletidentity.objectId
  }
}

module publisherAccess 'modules/publisher-access.bicep' = if (eventingEnabled) {
  name: 'lampyr-publisher-${take(installationId, 12)}'
  params: {
    installationId: installationId
    principalId: eventing!.outputs.controllerPrincipalId
  }
}

output lampyr object = {
  installationId: installationId
  sourceDigest: lampyrSourceDigest
  tenantId: tenantId
  subscriptionId: subscriptionId
  clusterId: cluster.id
  clusterName: cluster.name
  resourceGroup: resourceGroupName
  ingress: ingressDnsEnabled ? {
    resourceGroup: ingressResourceGroup
    resourceGroupId: ingressInfrastructure!.outputs.resourceGroupId
    publicIpAddress: ingressInfrastructure!.outputs.publicIpAddress
    publicIpId: ingressInfrastructure!.outputs.publicIpId
    publicIpName: ingressInfrastructure!.outputs.publicIpName
    publicIpRoleAssignmentId: ingressInfrastructure!.outputs.publicIpRoleAssignmentId
    clusterPrincipalId: cluster.identity.principalId!
    dnsZoneId: ingressDns!.outputs.zoneId
    dnsRecordSetIds: ingressDns!.outputs.recordSetIds
  } : {}
  eventing: eventingEnabled ? union(eventing!.outputs.platform, {
    resourceGroup: eventingResourceGroup
    publisherResourceGroup: resourceGroup().name
    publisherRoleAssignments: publisherAccess!.outputs.roleAssignments
  }) : {}
}
