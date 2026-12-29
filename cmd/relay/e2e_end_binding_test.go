package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// endBody builds the ending of the binding of an approval on the evidence it names.
func (e *engineFlow) endBody(t *testing.T, bindingAD, bindingDD string, evidence []byte, signer string, mut func(map[string]any)) map[string]any {
	t.Helper()
	m := map[string]any{"kind": approval.KindExternalAbsence, "binding_approval_digest": bindingAD, "binding_decision_digest": bindingDD, "operation": "create_vcn",
		"scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": vcnID, "class": approval.AbsenceConfirmed, "evidence_digest": "sha256:" + sha(evidence),
		"min_observations": 1, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	d, err := approval.ParseExternalAbsence(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	e.tag++
	e.sc.ApprovalNonce = "nonce-vcn-end-" + string(rune('a'+e.tag)) + "-0123456789"
	key := e.w.Approver
	if signer == "writer" {
		key = e.w.Writer
	}
	ap := e.sc.ApprovalFor(dg, key, key.ID)
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(ap), "evidence_base64": base64.StdEncoding.EncodeToString(evidence)}
}

// An adopted object that someone else removed is ended by an authorised, evidence-based step, not by a delete the relay never made: nothing
// reaches the provider, a binding that is still there, a read that does not show the object gone, another object or name, a wrong signer or a
// repeated Approval end nothing, the ledger keeps the binding and its end, and the same logical name is then created again and bound to the
// new object.
func TestAnAdoptedObjectRemovedOutsideTheRelayIsEndedOnEvidenceAndTheNameIsCreatedAgain(t *testing.T) {
	e := newEngineDeleteFlow(t)
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	evB64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	body, ad := e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out := e.post("/v1/controlled-write/adopt", body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	ad0, err := approval.ParseAdopt(body["decision"].(json.RawMessage))
	require.NoError(t, err)
	add, err := ad0.Digest()
	require.NoError(t, err)
	writes := func() (n int) {
		for _, r := range e.d.seen {
			if r.Method != http.MethodGet {
				n++
			}
		}
		return n
	}
	sent := writes()

	// the object is still listed: the evidence shows no absence, and the binding stands
	presentB64, present := e.observeForBinding(t, vcnName)
	_ = presentB64
	stillThere, err := resolutionjudge.AssembleExternalAbsence(present, present)
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, stillThere, "", nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad))

	// someone else removes the object at the provider
	e.d.list = vcnListing("")
	_, gone := e.observeForBinding(t, vcnName)
	good, err := resolutionjudge.AssembleExternalAbsence(present, gone)
	require.NoError(t, err)

	// not ended: no later read; a read made before the listing (swapped order); another object; another name; the writer's key; a Decision for other evidence
	noLater, err := resolutionjudge.AssembleExternalAbsence(present)
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, noLater, "", nil))
	assert.NotEqual(t, http.StatusOK, code, "no later read: %v", out)
	swapped, err := resolutionjudge.AssembleExternalAbsence(gone, present)
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, swapped, "", nil))
	assert.NotEqual(t, http.StatusOK, code, "the order is the host's, not the caller's: %v", out)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, good, "", func(m map[string]any) { m["resource_id"] = "ocid1.vcn.oc1..someoneelse" }))
	assert.NotEqual(t, http.StatusOK, code, "another object: %v", out)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, good, "", func(m map[string]any) { m["logical_target"] = "other-vcn" }))
	assert.NotEqual(t, http.StatusOK, code, "another name: %v", out)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, good, "writer", nil))
	assert.NotEqual(t, http.StatusOK, code, "the writer's key: %v", out)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, good, "", func(m map[string]any) { m["evidence_digest"] = "sha256:" + sha([]byte("other")) }))
	assert.NotEqual(t, http.StatusOK, code, "evidence the Decision does not name: %v", out)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, "sha256:"+sha([]byte("no binding")), add, good, "", nil))
	assert.NotEqual(t, http.StatusOK, code, "a binding that is not on the ledger: %v", out)
	forged, err := resolutionjudge.AssembleExternalAbsence(present, []byte(`{"not":"a host read"}`))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/end-binding", e.endBody(t, ad, add, forged, "", nil))
	assert.NotEqual(t, http.StatusOK, code, "a read the host did not make: %v", out)
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad), "none of these ended the binding")
	// and the name is still held against a create
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code, "the logical name is held while the binding stands")

	// the authorised ending
	endReq := e.endBody(t, ad, add, good, "", nil)
	code, out = e.post("/v1/controlled-write/end-binding", endReq)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "ENDED", out["state"])
	assert.Equal(t, writes(), sent, "an ending sends nothing to the provider")
	code, _ = e.post("/v1/controlled-write/end-binding", endReq)
	assert.NotEqual(t, http.StatusOK, code, "the same ending twice")

	// the ending survives a restart, and the name is free: a create of it is no longer refused as occupied
	e.restart(t)
	code, out = e.post("/v1/controlled-write/end-binding", endReq)
	assert.NotEqual(t, http.StatusOK, code, "the ending is durable: %v", out)
	e.d.list = vcnListing("")
	e.documents()
	code, out = e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "the logical name is created again once the binding is ended: %v", out)
	newAD := e.approval
	cpk, _ := out["package"].(map[string]any)
	require.Equal(t, true, cpk["written"], "%v", cpk)
	cres, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(cpk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, cres.Accepted, "the create after the ending verifies offline against a ledger that holds the ending: %s: %s (after %v)", cres.Code, cres.Detail, cres.Checks)

	// the provider made another object under the same name: the binding of the new create is to the new provider identity, and never to the old one
	const newID = "ocid1.vcn.oc1.eu-frankfurt-1.replacement"
	e.d.list = `[{"id":"` + newID + `","displayName":"` + vcnName + `","lifecycleState":"AVAILABLE","freeformTags":{"cic_approval":"` + newAD + `"}}]`
	nb64, _ := e.observeForBinding(t, vcnName)
	code, out = e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": newAD, "evidence_base64": nb64})
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, controlledwrite.ObjectKey(newID), out["object"])
	assert.Equal(t, controlledwrite.ObjectKey(newID), mustBound(t, newAD))
	pk, _ := out["package"].(map[string]any)
	require.Equal(t, true, pk["written"], "%v", pk)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(pk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, newAD, facts.Approval)

	// the ledger keeps both lives of the name: the adoption (ended outside the relay) and the new create (held), and replays offline
	raw, err := os.ReadFile(filepath.Join(os.Getenv(controlledWriteDirEnv), "approvals.ledger"))
	require.NoError(t, err)
	bs, _, err := m5evidence.LedgerBindings(raw, 0)
	require.NoError(t, err)
	require.Len(t, bs, 2)
	assert.Equal(t, m5evidence.BindingAdopted, bs[0].Origin)
	assert.Equal(t, m5evidence.BindingEnded, bs[0].State)
	assert.True(t, bs[0].EndedExternally, "ended on evidence, not by a delete of the relay")
	assert.Equal(t, controlledwrite.ObjectKey(vcnID), bs[0].Object)
	assert.Equal(t, m5evidence.BindingCreated, bs[1].Origin)
	assert.Equal(t, m5evidence.BindingHeld, bs[1].State)
	assert.Equal(t, controlledwrite.ObjectKey(newID), bs[1].Object)
	assert.Equal(t, bs[0].Logical, bs[1].Logical, "the same logical role")

	assert.Equal(t, writes(), sent+1, "the new create is the only write of the relay")
}
