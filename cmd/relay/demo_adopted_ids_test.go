// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	// adoptHost is the provider host of the policy of these tests.
	adoptHost = "iaas.eu-frankfurt-1.oraclecloud.com"
	// adoptScope is the compartment of the realization context of these tests.
	adoptScope = "ocid1.compartment.oc1..adoptscope0001"
	// adoptAD is the availability domain the boot volume attachments are read in, and bootVolume a boot volume the attachment names.
	adoptAD    = "GZpn:EU-FRANKFURT-1-AD-1"
	bootVolume = "ocid1.bootvolume.oc1.eu-frankfurt-1.abtheljrbootvolume0001"
	// realInstance and realSubnet are identifiers of the shape a real provider gives, not the demonstration's fixed ones.
	realInstance = "ocid1.instance.oc1.eu-frankfurt-1.anuwiljrrealinstance0001"
	realSubnet   = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaarealsubnet0001"
	// otherInstance is an instance the operator did not name.
	otherInstance = "ocid1.instance.oc1.eu-frankfurt-1.anuwiljrotherinstance0002"
)

// adoptPolicy is the host's observation policy of the release builder for the adopted objects: the read of an object by its identifier and the
// companion read of the attachments of an instance, with the bindings the builder gives them.
func adoptPolicy(instanceID, subnetID string) hostsign.Policy {
	p := hostsign.Policy{Hosts: []string{adoptHost}, Bindings: map[string]string{}, Operations: map[string]hostsign.OperationPolicy{}}
	p.Operations["observe"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", IDPrefix: "ocid1.vcn.",
		AlsoPaths: []hostsign.AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}, {PathTemplate: "/20160918/instances/{resource_id}", IDPrefix: "ocid1.instance."}}}
	p.Operations["observe-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}}
	p.Operations["observe-boot-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumeAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "availabilityDomain", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"},
		QueryPin: map[string][]string{"availabilityDomain": {adoptAD}}}
	p.Operations["observe-boot-volume"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumes/{related_id}", RelatedFrom: "observe-boot-attachments",
		RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "ATTACHED"}, RelatedPattern: `^ocid1\.bootvolume\.[A-Za-z0-9._-]+$`}
	bindAdoptedObjects(p.Bindings, instanceID, subnetID)
	return p
}

// TestTheAdoptedObjectsOfARealRunAreBoundExactlyAndNothingElseIsAllowed is the positive and the negative control of the release builder's
// parameterized identifiers: the instance and the subnet the operator names are read, an instance it did not name is refused by the policy.
func TestTheAdoptedObjectsOfARealRunAreBoundExactlyAndNothingElseIsAllowed(t *testing.T) {
	p := adoptPolicy(realInstance, realSubnet)
	read := func(op, id, path string, q map[string]string) string {
		return p.ValidateTargetIn(adoptScope, hostsign.TargetIntent{Operation: op, ResourceID: id, BindingDigest: cwBind}, "GET", adoptHost, path, q)
	}
	// positive: the named instance and subnet, with their own paths
	require.Empty(t, read("observe", realInstance, "/20160918/instances/"+realInstance, nil))
	require.Empty(t, read("observe", realSubnet, "/20160918/subnets/"+realSubnet, nil))
	require.Empty(t, read("observe-attachments", realInstance, "/20160918/vnicAttachments", map[string]string{"compartmentId": adoptScope, "instanceId": realInstance}))
	// positive, to the last companion read of the instance's observation: the boot volume attachments, and the volume the attachment names
	bootQuery := func(id string) map[string]string {
		return map[string]string{"compartmentId": adoptScope, "availabilityDomain": adoptAD, "instanceId": id}
	}
	require.Empty(t, read("observe-boot-attachments", realInstance, "/20160918/bootVolumeAttachments", bootQuery(realInstance)))
	require.Empty(t, read("observe-boot-volume", realInstance, "/20160918/bootVolumes/"+bootVolume, nil))
	// negative: another instance is refused on every read, and the named one cannot be read through another's path or query
	require.Equal(t, hostsign.CodePolicyTarget, read("observe", otherInstance, "/20160918/instances/"+otherInstance, nil))
	require.Equal(t, hostsign.CodePolicyTarget, read("observe-attachments", otherInstance, "/20160918/vnicAttachments", map[string]string{"compartmentId": adoptScope, "instanceId": otherInstance}))
	require.Equal(t, hostsign.CodePolicyTarget, read("observe-boot-attachments", otherInstance, "/20160918/bootVolumeAttachments", bootQuery(otherInstance)))
	require.Equal(t, hostsign.CodePolicyTarget, read("observe-boot-volume", otherInstance, "/20160918/bootVolumes/"+bootVolume, nil))
	require.Equal(t, hostsign.CodePolicyPath, read("observe-boot-attachments", realInstance, "/20160918/bootVolumeAttachments", bootQuery(otherInstance)))
	require.Equal(t, hostsign.CodePolicyPath, read("observe", realInstance, "/20160918/instances/"+otherInstance, nil))
	require.Equal(t, hostsign.CodePolicyPath, read("observe-attachments", realInstance, "/20160918/vnicAttachments", map[string]string{"compartmentId": adoptScope, "instanceId": otherInstance}))
	// the fixed identifiers of the demonstration are not bound by this policy
	require.Equal(t, hostsign.CodePolicyTarget, read("observe", demoInstanceID, "/20160918/instances/"+demoInstanceID, nil))
	// exactly the two identifiers were added: no prefix, no wildcard
	require.Len(t, p.Bindings, 2)
	for k := range p.Bindings {
		require.Regexp(t, adoptedIDShape, k)
	}
}

// TestAnAdoptedIdentifierIsOneWholeIdentifierOfItsKind pins what the variables may name: unset gives the fixed demonstration identifiers, a set
// one must be one whole identifier of the kind, and a prefix, a wildcard, a list or an identifier of another kind is refused.
func TestAnAdoptedIdentifierIsOneWholeIdentifierOfItsKind(t *testing.T) {
	t.Setenv(demoAdoptInstanceEnv, "")
	id, err := adoptedObjectID(demoAdoptInstanceEnv, "instance", demoInstanceID)
	require.NoError(t, err)
	require.Equal(t, demoInstanceID, id)
	t.Setenv(demoAdoptInstanceEnv, realInstance)
	id, err = adoptedObjectID(demoAdoptInstanceEnv, "instance", demoInstanceID)
	require.NoError(t, err)
	require.Equal(t, realInstance, id)
	for _, bad := range []string{"ocid1.instance.", "ocid1.instance.*", "ocid1.instance.oc1.eu-frankfurt-1.*", realInstance + "," + otherInstance, realInstance + "\n",
		" " + realInstance, realSubnet, "ocid1.vcn.oc1.eu-frankfurt-1.aaaa", "*", "instance"} {
		t.Setenv(demoAdoptInstanceEnv, bad)
		_, err = adoptedObjectID(demoAdoptInstanceEnv, "instance", demoInstanceID)
		require.Error(t, err, "%q", bad)
	}
	t.Setenv(demoAdoptSubnetEnv, realSubnet)
	id, err = adoptedObjectID(demoAdoptSubnetEnv, "subnet", demoSubnetID)
	require.NoError(t, err)
	require.Equal(t, realSubnet, id)
	t.Setenv(demoAdoptSubnetEnv, realInstance)
	_, err = adoptedObjectID(demoAdoptSubnetEnv, "subnet", demoSubnetID)
	require.Error(t, err)
}
