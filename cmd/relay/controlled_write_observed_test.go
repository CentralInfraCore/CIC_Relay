// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
)

// observedFlow is an engine flow whose send policy also holds the host's read of one object by its identifier, with the entity tag recorded.
func observedFlow(t *testing.T) *engineFlow { return observedFlowOn(t, newVCNUpdateFlow(t)) }

// observedFlowOn is observedFlow on the flow f, with or without a module behind it.
func observedFlowOn(t *testing.T, f *vcnFlow) *engineFlow {
	t.Helper()
	e := &engineFlow{vcnFlow: f, d: &cwDoer{}, sg: &cwSigner{}}
	pol := vcnEnginePolicy()
	pol.Operations["observe"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}
	pol.RecordResponseHeaders = []string{"opc-next-page", "etag"}
	require.NoError(t, f.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, pol, "/20160918", vcnCompartment))
	return e
}

// vcnObject is the provider's answer for the VCN with the given env tag.
func vcnObject(id, env string) string {
	b, _ := json.Marshal(map[string]any{"id": id, "compartmentId": vcnCompartment, "displayName": vcnName, "cidrBlocks": []any{"10.0.0.0/16"},
		"freeformTags": map[string]any{"env": env, "team": "net"}, "lifecycleState": "AVAILABLE"})
	return string(b)
}

// The host reads the object itself and answers its projection with its origin: the identifier, the binding, the revision from the
// recorded headers of the same read, the digest of the projection by the contract; the record is kept, a read of another object, one
// without a revision and one outside the scope are refused, and an update is refused when no read of the host produced its projection.
func TestTheHostObservedProjectionHasOneVerifiableOrigin(t *testing.T) {
	e := observedFlow(t)
	e.d.list, e.d.getETag = vcnObject(vcnID, "dev"), "etag-1"
	ask := func(resource, scope string) (int, map[string]any) {
		return e.post("/v1/controlled-write/observed", map[string]any{"module_id": e.o.mod.ID(), "resource_id": resource, "scope_id": scope})
	}
	code, out := ask(vcnID, vcnCompartment)
	require.Equal(t, http.StatusOK, code, "%v", out)
	rec := out["record"].(map[string]any)
	want, err := realizationrel.ObservedDigest(map[string]any{"compartment": vcnCompartment, "name": vcnName, "cidr": []any{"10.0.0.0/16"}, "tags.env": "dev", "tags.team": "net"})
	require.NoError(t, err)
	assert.Equal(t, want, rec["observed_digest"], "the digest is the contract's projection of the provider's answer")
	assert.Equal(t, "etag-1", rec["revision"], "the revision is the entity tag the record of the read binds")
	assert.Equal(t, vcnID, rec["resource_id"])
	assert.Equal(t, cwBind, rec["binding_digest"])
	assert.NotEmpty(t, rec["interaction_digest"])
	kept, err := controlledWriteFiles.hostObservedFor(want)
	require.NoError(t, err)
	assert.Len(t, kept, 1, "the projection's record is kept")
	assert.Len(t, engineRecords(t), 1, "one read reached the provider")

	e.d.list = vcnObject("ocid1.vcn.oc1..someoneelse", "dev")
	code, out = ask(vcnID, vcnCompartment)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "an answer for another object is not this object's state: %v", out)
	e.d.list, e.d.getETag = vcnObject(vcnID, "dev"), ""
	code, out = ask(vcnID, vcnCompartment)
	assert.Equal(t, http.StatusBadGateway, code, "a read without a revision is not a basis for a conditional update: %v", out)
	code, out = ask(vcnID, "ocid1.compartment.oc1..other")
	assert.Equal(t, http.StatusForbidden, code, "%v", out)

	// the gate: a projection no read of the host produced is refused, one it produced for another revision or binding as well
	decision := func(observeDigest, etag, binding string) []byte {
		return synthetic.Bytes(t, map[string]any{"kind": approval.KindDecision, "scs_digest": cwBind, "observe_digest": observeDigest, "etag": etag,
			"target":                 map[string]any{"operation": "update_vcn", "resource_id": vcnID, "binding_digest": binding},
			"member_contract_digest": e.contract.Digest(), "derivation_id": realizationrel.DerivationID,
			"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version})
	}
	code2, _ := controlledWriteFiles.requireHostObserved(decision(want, "etag-1", cwBind))
	assert.Equal(t, "", code2, "the projection, the object, the binding, the revision and the contract are the host's")
	for name, d := range map[string][]byte{
		"another revision": decision(want, "etag-2", cwBind), "another binding": decision(want, "etag-1", "sha256:"+"7777777777777777777777777777777777777777777777777777777777777777"),
		"a projection nobody read": decision("sha256:6666666666666666666666666666666666666666666666666666666666666666", "etag-1", cwBind)} {
		c, _ := controlledWriteFiles.requireHostObserved(d)
		assert.NotEqual(t, "", c, name)
	}
	t.Setenv(controlledWriteHostObservedEnv, "required")
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	before := len(engineRecords(t))
	code, out = e.update(d, e.updateInput(t, vcnRenamed))
	assert.Equal(t, http.StatusUnprocessableEntity, code, "an update on a hand-built observed state is refused: %v", out)
	assert.Equal(t, before, len(engineRecords(t)), "nothing was sent")
	_, err = os.Stat(filepath.Join(controlledWriteFiles.packageDir, observedDirName))
	assert.NoError(t, err)
}
