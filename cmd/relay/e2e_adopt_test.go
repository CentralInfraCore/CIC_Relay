package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
)

// adoptObserve asks the host to read the logical name and the object the caller means to adopt.
func (e *engineFlow) adoptObserve(resource string) (int, map[string]any) {
	return e.post("/v1/controlled-write/adopt-observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": resource})
}

// adoptBody builds the adoption of the object on the evidence it names.
func (e *engineFlow) adoptBody(t *testing.T, resource string, ev []byte, evB64 string, signer string, mut func(map[string]any)) (map[string]any, string) {
	t.Helper()
	m := map[string]any{"kind": approval.KindAdoptDecision, "operation": "create_vcn", "binding_digest": cwBind, "scope_id": vcnCompartment, "logical_target": vcnName,
		"resource_id": resource, "evidence_digest": "sha256:" + sha(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	d, err := approval.ParseAdopt(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	e.tag++
	e.sc.ApprovalNonce = "nonce-vcn-adopt-" + string(rune('a'+e.tag)) + "-0123456789"
	key := e.w.Approver
	if signer == "writer" {
		key = e.w.Writer
	}
	ap := e.sc.ApprovalFor(dg, key, key.ID)
	pa, err := approval.ParseApproval(ap)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(ap), "evidence_base64": evB64}, ad
}

// An object the provider already has is taken into management by an authorised binding, not by a write: nothing reaches the provider, the
// name and the object are held durably (across a restart) against a create, a second adoption and an unnamed delete, a drifted object can be
// adopted, and the delete that ends it rests on the ledger's entry and verifies offline.
func TestAnExistingObjectIsAdoptedByAnAuthorisedBindingAndHeldAcrossARestart(t *testing.T) {
	e := newEngineDeleteFlow(t)
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	require.Equal(t, true, obs["shown"], "%v", obs)
	evB64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	// an object the read does not show under the name is not shown
	code, other := e.adoptObserve("ocid1.vcn.oc1..someoneelse")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, false, other["shown"])
	sent := len(e.d.seen)

	// unauthorised: the writer key; a Decision for evidence the read is not
	body, _ := e.adoptBody(t, vcnID, ev, evB64, "writer", nil)
	code, out := e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	body, _ = e.adoptBody(t, vcnID, []byte("another read"), evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	body, _ = e.adoptBody(t, "ocid1.vcn.oc1..someoneelse", ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "the read does not show this object under the name: %v", out)

	body, ad := e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "ADOPTED", out["state"])
	assert.Len(t, e.d.seen, sent, "an adoption sends nothing to the provider")
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad))

	checkHeld := func() {
		// repeated and conflicting: the same Approval, the same binding by a new Approval, a create of the name, an unnamed delete
		code, _ := e.post("/v1/controlled-write/adopt", body)
		assert.NotEqual(t, http.StatusOK, code)
		again, _ := e.adoptBody(t, vcnID, ev, evB64, "", nil)
		code, _ = e.post("/v1/controlled-write/adopt", again)
		assert.NotEqual(t, http.StatusOK, code)
		e.documents()
		code, _ = e.create(t, e.moduleInput(t, e.approval))
		assert.NotEqual(t, http.StatusOK, code)
		dn := e.deleteDocuments(t, "sha256:"+sha([]byte("no adoption")), func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
		code, _ = e.deleteVCN(dn, e.deleteInput(t, vcnEtagBefore))
		assert.NotEqual(t, http.StatusOK, code, "an adoption that is not on the ledger proves no binding")
		assert.Len(t, e.d.seen, sent, "nothing reached the provider")
	}
	checkHeld()
	e.restart(t)
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad), "the occupation survives a restart")
	checkHeld()

	// the delete that names the adoption
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, ad, func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
	code, dbody := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", dbody)
	assert.Equal(t, "REQUESTED", dbody["state"])
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	aev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, aev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, 202, facts.Status)
	assert.Equal(t, string(approvalledger.StateReleased), e.ledgerState(d.approvalDigest))

	// the name and the object are free again: a new Approval binds them
	e.d.list = vcnListing("AVAILABLE")
	code, obs = e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code)
	evB64 = obs["evidence_base64"].(string)
	ev, err = base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	body, _ = e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, http.StatusOK, code, "%v", out)
}
