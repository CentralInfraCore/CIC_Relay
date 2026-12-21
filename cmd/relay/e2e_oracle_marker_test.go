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

// markerOfTheFixture is the value the marked fixture's desired state carries as the correlation tag: the test stands it for the
// digest of the Approval, which the host would compute.
const markerOfTheFixture = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// oracleVcnContract is a SYNTHETIC member contract for the create body of an Oracle VCN (compartment, name, CIDR blocks and free-form
// tags, all set when the object is created). It is a model: nothing measured it against the provider, and "measured" says so. A
// provider-measured contract needs the provider (a real OCI call is not allowed here); until then no claim of conformance with the
// real provider is made from this one.
func oracleVcnContract(t *testing.T) *realizationrel.Admitted {
	t.Helper()
	raw, err := json.Marshal(oracleVcnContractDoc())
	require.NoError(t, err)
	d, err := realizationrel.DigestOf(raw)
	require.NoError(t, err)
	a, err := realizationrel.Admit(raw, []string{d})
	require.NoError(t, err)
	return a
}

// oracleVcnContractDoc is the document of oracleVcnContract.
func oracleVcnContractDoc() map[string]any {
	member := func(body string, covers, mutable, createOnly []string, sem string) map[string]any {
		return map[string]any{"body_member": body, "covers": covers, "semantics": sem, "unchanged": realizationrel.UnchangedOmit,
			"mutable": mutable, "create_only": createOnly, "carried": []string{}, "reserved": []string{}, "volatile": []string{}}
	}
	doc := map[string]any{"kind": realizationrel.KindContractV3, "contract_id": "oracle-vcn-synthetic", "version": "0.1.0", "serializer_id": realizationrel.SerializerCanonicalV1,
		"measured": realizationrel.MeasuredSynthetic, "members": []any{
			member("compartmentId", []string{"compartment"}, []string{}, []string{"compartmentId"}, realizationrel.SemReplaceScalar),
			member("displayName", []string{"name"}, []string{"displayName"}, []string{}, realizationrel.SemReplaceScalar),
			member("cidrBlocks", []string{"cidr"}, []string{}, []string{"cidrBlocks"}, realizationrel.SemReplaceScalar),
			member("freeformTags", []string{"tags.*"}, []string{}, []string{"freeformTags.*"}, realizationrel.SemMergeKeys),
		}}
	return doc
}

func vcnDesiredState(t *testing.T) *realizationrel.SCS {
	t.Helper()
	scs, err := realizationrel.ParseSCS([]byte(`{"kind":"` + realizationrel.KindSCS + `","preserve":{},"changes":{
		"compartment":{"to":"ocid1.compartment.oc1..c"},"name":{"to":"prod-vcn"},"cidr":{"to":["10.0.0.0/16"]}}}`))
	require.NoError(t, err)
	return scs
}

// The request the real module builds is what the host derives from the desired state and the marker, byte for byte in its canonical
// form; the marker is the host's, so a module that put another value in is refused by the same comparison.
func TestTheRealModulesBodyIsWhatTheHostDerivesWithTheMarker(t *testing.T) {
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	adm := oracleVcnContract(t)
	propose := func() []byte {
		in := proposalInputFrom(t, "testdata/create-vcn-marked-input.json", nil)
		p, err := cabinet.ProposeOperation(context.Background(), o.svc, o.mod.ID(), "create_vcn", in)
		require.NoError(t, err)
		var wire struct {
			Request struct {
				Body struct {
					B64 string `json:"base64"`
				} `json:"body"`
			} `json:"request"`
		}
		require.NoError(t, json.Unmarshal(p.Request.Raw, &wire))
		b, err := base64.StdEncoding.DecodeString(wire.Request.Body.B64)
		require.NoError(t, err)
		return b
	}
	derive := func(approvalDigest string) *realizationrel.ExpectedRequest {
		scs, err := vcnDesiredState(t).WithCorrelation("tags.cic_approval", approvalDigest)
		require.NoError(t, err)
		exp, err := realizationrel.DeriveCreate(adm, scs)
		require.NoError(t, err)
		return exp
	}
	body := propose()
	sendable, err := realizationrel.Compare(adm, derive(markerOfTheFixture), body)
	require.NoError(t, err, "the module's body is what the host derives")
	assert.Contains(t, string(sendable.Bytes), `"cic_approval":"`+markerOfTheFixture+`"`, "the bytes the host sends carry the marker")
	assert.JSONEq(t, string(body), string(sendable.Bytes), "and say what the module said")

	// the module cannot choose the marker: the Approval is another one, so the module's value is not the host's
	other := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	_, err = realizationrel.Compare(adm, derive(other), body)
	require.Error(t, err, "a marker that is not this Approval's digest")
	// and a module that leaves the marker out is no better
	noMarker := proposalInputFrom(t, "testdata/create-vcn-proposal-input.json", nil)
	p, err := cabinet.ProposeOperation(context.Background(), o.svc, o.mod.ID(), "create_vcn", noMarker)
	require.NoError(t, err)
	var wire struct {
		Request struct {
			Body struct {
				B64 string `json:"base64"`
			} `json:"body"`
		} `json:"request"`
	}
	require.NoError(t, json.Unmarshal(p.Request.Raw, &wire))
	bare, err := base64.StdEncoding.DecodeString(wire.Request.Body.B64)
	require.NoError(t, err)
	_, err = realizationrel.Compare(adm, derive(markerOfTheFixture), bare)
	require.Error(t, err, "a body without the marker")
}
