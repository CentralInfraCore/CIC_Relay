package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/realizationrel"
)

// oracleSubnetContractDoc is a SYNTHETIC member contract for the create body of an Oracle subnet (compartment, parent VCN, name, CIDR
// block and free-form tags, all set when the object is created; the name is the one mutable member). It is a model: nothing measured it
// against the provider, and "measured" says so; no claim of conformance with the real provider is made from it.
func oracleSubnetContractDoc() map[string]any {
	member := func(body string, covers, mutable, createOnly []string, sem string) map[string]any {
		return map[string]any{"body_member": body, "covers": covers, "semantics": sem, "unchanged": realizationrel.UnchangedOmit,
			"mutable": mutable, "create_only": createOnly, "carried": []string{}, "reserved": []string{}, "volatile": []string{}}
	}
	return map[string]any{"kind": realizationrel.KindContractV3, "contract_id": "oracle-subnet-synthetic", "version": "0.1.0", "serializer_id": realizationrel.SerializerCanonicalV1,
		"measured": realizationrel.MeasuredSynthetic, "members": []any{
			member("compartmentId", []string{"compartment"}, []string{}, []string{"compartmentId"}, realizationrel.SemReplaceScalar),
			member("vcnId", []string{"vcn"}, []string{}, []string{"vcnId"}, realizationrel.SemReplaceScalar),
			member("displayName", []string{"name"}, []string{"displayName"}, []string{}, realizationrel.SemReplaceScalar),
			member("cidrBlock", []string{"cidr"}, []string{}, []string{"cidrBlock"}, realizationrel.SemReplaceScalar),
			member("freeformTags", []string{"tags.*"}, []string{}, []string{"freeformTags.*"}, realizationrel.SemMergeKeys),
		}}
}

// oracleSubnetContract admits oracleSubnetContractDoc by its own digest.
func oracleSubnetContract(t *testing.T) *realizationrel.Admitted {
	t.Helper()
	raw, err := json.Marshal(oracleSubnetContractDoc())
	require.NoError(t, err)
	d, err := realizationrel.DigestOf(raw)
	require.NoError(t, err)
	a, err := realizationrel.Admit(raw, []string{d})
	require.NoError(t, err)
	return a
}

// subnetDesiredState is the desired state of the subnet the fixture proposes.
func subnetDesiredState(t *testing.T) *realizationrel.SCS {
	t.Helper()
	scs, err := realizationrel.ParseSCS([]byte(`{"kind":"` + realizationrel.KindSCS + `","preserve":{},"changes":{
		"compartment":{"to":"ocid1.compartment.oc1..c"},"vcn":{"to":"ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaaaaa"},"name":{"to":"prod-subnet"},"cidr":{"to":"10.0.1.0/24"}}}`))
	require.NoError(t, err)
	return scs
}

// The request the real module builds for a subnet is what the host derives from the desired state and the marker under the subnet's
// synthetic contract, byte for byte; the marker is the host's, and the VCN's contract does not admit the subnet's body.
func TestTheRealModulesSubnetBodyIsWhatTheHostDerivesWithTheMarker(t *testing.T) {
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	adm := oracleSubnetContract(t)
	in := proposalInputFrom(t, "testdata/create-subnet-marked-input.json", nil)
	p, err := cabinet.ProposeOperation(context.Background(), o.svc, o.mod.ID(), "create_subnet", in)
	require.NoError(t, err)
	assert.Equal(t, "create_subnet", p.Grant.Operation)
	assert.Equal(t, cabinet.EffectExternalWrite, p.Grant.Effect)
	assert.Nil(t, o.doer.gotReq, "nothing was sent")
	assert.Nil(t, o.signer.gotData, "nothing was signed")
	var wire struct {
		Request struct {
			Method, Path string
			Body         struct {
				B64 string `json:"base64"`
			} `json:"body"`
		} `json:"request"`
	}
	require.NoError(t, json.Unmarshal(p.Request.Raw, &wire))
	body, err := base64.StdEncoding.DecodeString(wire.Request.Body.B64)
	require.NoError(t, err)
	derive := func(marker string) *realizationrel.ExpectedRequest {
		scs, derr := subnetDesiredState(t).WithCorrelation("tags.cic_approval", marker)
		require.NoError(t, derr)
		exp, derr := realizationrel.DeriveCreate(adm, scs)
		require.NoError(t, derr)
		return exp
	}
	sendable, err := realizationrel.Compare(adm, derive(markerOfTheFixture), body)
	require.NoError(t, err, "the module's body is what the host derives")
	assert.Contains(t, string(sendable.Bytes), `"cic_approval":"`+markerOfTheFixture+`"`)
	assert.JSONEq(t, string(body), string(sendable.Bytes))

	_, err = realizationrel.Compare(adm, derive("sha256:"+"2222222222222222222222222222222222222222222222222222222222222222"), body)
	require.Error(t, err, "a marker that is not this Approval's digest")
	// the VCN's contract does not cover the subnet's desired state: nothing is derived from it, so no body is admitted under it
	scs, err := subnetDesiredState(t).WithCorrelation("tags.cic_approval", markerOfTheFixture)
	require.NoError(t, err)
	_, err = realizationrel.DeriveCreate(oracleVcnContract(t), scs)
	assert.Error(t, err, "the desired state of a subnet is not derivable under the VCN's contract")
}
