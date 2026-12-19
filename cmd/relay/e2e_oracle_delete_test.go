package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
)

// These tests run the delete of a VCN the whole way: the real WASM module's proposal through the cabinet, the controller, the ledger,
// the relay's own sign+send engine and a stub doer standing for the provider. The provider's acceptance of a delete is REQUESTED; only
// the host's own reads of the listing, after the request, and a signed closing release the logical target.

// vcnDeletePolicy is the operator's send policy of the VCN writes and the list read.
func vcnDeletePolicy() hostsign.Policy {
	p := vcnEnginePolicy()
	p.Operations["delete_vcn"] = hostsign.OperationPolicy{Methods: []string{"DELETE"}, PathTemplate: "/20160918/vcns/{resource_id}"}
	p.Operations["list_vcns"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns", Collection: true, QueryKeys: []string{"compartmentId", "displayName"},
		QueryBind: map[string]string{"compartmentId": "scope", "displayName": "resource_id"}, RetainResponse: true}
	return p
}

// deleteTargetDocument is the operator's pinned delete target of the VCN: no declared effects, one observation, the provider's
// life-cycle states, and no adopted binding.
func deleteTargetDocument() map[string]any {
	return map[string]any{"operation": "delete_vcn", "path_template": "/20160918/vcns/{resource_id}", "binding_digest": cwBind, "effects": []string{},
		"absence_operation": "list_vcns", "min_observations": 1, "dependents_path": "dependents", "adopted": map[string]string{},
		"id_field": "id", "state_field": "lifecycleState", "terminal_states": []string{"TERMINATED"}, "progress_states": []string{"TERMINATING"}}
}

// newVCNDeleteFlow is the VCN flow with the update target and the verifier's pins of the delete.
func newVCNDeleteFlow(t *testing.T) *vcnFlow {
	t.Helper()
	d := deleteTargetDocument()
	v := vcnVariant().withUpdate()
	v.policyExtra = map[string]any{
		"delete_target": map[string]any{"operation": d["operation"], "path_template": d["path_template"], "binding_digest": d["binding_digest"], "effects": d["effects"],
			"absence_operation": d["absence_operation"], "min_observations": d["min_observations"], "dependents_path": d["dependents_path"], "adopted": d["adopted"]},
		"absence_judge": map[string]any{"id_field": d["id_field"], "state_field": d["state_field"], "terminal_states": d["terminal_states"], "progress_states": d["progress_states"]}}
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	x := newCWCreateVariant(t, true, v)
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		return cabinet.AuthorizeOperation(o.svc, moduleID, operation, effect)
	}
	controlledWriteProposer = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error) {
		return cabinet.ProposeOperation(ctx, o.svc, moduleID, operation, input)
	}
	return &vcnFlow{cwCreate: x, o: o}
}

// newEngineDeleteFlow is the engine flow with the delete target pinned and the list read admitted for the module.
func newEngineDeleteFlow(t *testing.T) *engineFlow {
	t.Helper()
	f := newVCNDeleteFlow(t)
	f.write("delete-target.json", synthetic.Bytes(t, deleteTargetDocument()))
	t.Setenv(controlledWriteDeleteTargetEnv, filepath.Join(f.dir, "delete-target.json"))
	prev := controlledWriteAuthorizer
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		if operation == "list_vcns" {
			return &cabinet.OperationGrant{ModuleID: moduleID, EnvelopeDigest: "sha256:" + strings.Repeat("e", 64), ProfileID: "cic:provider@0.1.0",
				ProfileDigest: "sha256:" + strings.Repeat("f", 64), Operation: operation, HostBoundary: "sign+send", Effect: effect}, nil
		}
		return prev(moduleID, operation, effect)
	}
	e := &engineFlow{vcnFlow: f, d: &cwDoer{writeStatus: 0}, sg: &cwSigner{}}
	require.NoError(t, f.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, vcnDeletePolicy(), "/20160918", vcnCompartment))
	return e
}

// created makes the create that binds the object to the logical target and returns the Approval digest that is its marker.
func (e *engineFlow) created(t *testing.T) string {
	t.Helper()
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	return e.approval
}

// deleteDocs is the operator's side of a delete: the observed state, the Decision and its Approval.
type deleteDocs struct {
	observed, decision, approval []byte
	approvalDigest               string
}

// deleteDocuments builds the delete of the bound VCN on the state observed with the marker of its create.
func (e *engineFlow) deleteDocuments(t *testing.T, marker string, mut func(map[string]any)) deleteDocs {
	t.Helper()
	e.tag++
	obs := vcnBefore()
	obs["tags.cic_approval"] = marker
	obs["dependents"] = []any{}
	d := deleteDocs{observed: synthetic.Bytes(t, obs)}
	po, err := realizationrel.ParseObserved(d.observed)
	require.NoError(t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(t, err)
	dec := map[string]any{"kind": approval.KindDeleteDecision, "scope_id": vcnCompartment, "logical_target": vcnName, "operation": "delete_vcn", "resource_id": vcnID,
		"binding_digest": cwBind, "observe_digest": od, "etag": vcnEtagBefore, "member_contract_digest": e.contract.Digest(), "derivation_id": realizationrel.DeriveDeleteID,
		"binding_origin": approval.OriginCreate, "binding_evidence": marker, "declared_effects": []any{}, "absence_operation": "list_vcns", "min_observations": 1,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(dec)
	}
	d.decision = synthetic.Bytes(t, dec)
	pd, err := approval.ParseDeleteDecision(d.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	e.sc.ApprovalNonce = "nonce-vcn-del-" + string(rune('a'+e.tag)) + "-0123456789"
	d.approval = e.sc.ApprovalFor(dd, e.w.Approver, e.w.Approver.ID)
	pa, err := approval.ParseApproval(d.approval)
	require.NoError(t, err)
	d.approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return d
}

// deleteInput is what the operator hands the module's delete: the resource and the revision it is made against.
func (e *engineFlow) deleteInput(t *testing.T, rev string) json.RawMessage {
	t.Helper()
	in, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID,
		"binding_digest": sendBind, "resource_id": vcnID, "revision": rev}})
	require.NoError(t, err)
	return in
}

func (e *engineFlow) deleteVCN(d deleteDocs, input json.RawMessage) (int, map[string]any) {
	return e.post("/v1/controlled-write/delete", map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": input})
}

// absence observes the delete once more, with the earlier observations.
func (e *engineFlow) absence(ad string, previous ...string) (int, map[string]any) {
	return e.post("/v1/controlled-write/absence", map[string]any{"module_id": e.o.mod.ID(), "approval_digest": ad, "previous": previous})
}

// closing builds the closing of the delete d on the evidence.
func (e *engineFlow) closing(t *testing.T, d deleteDocs, named []byte, evidenceB64 string, mut func(map[string]any)) map[string]any {
	t.Helper()
	pd, err := approval.ParseDeleteDecision(d.decision)
	require.NoError(t, err)
	ddig, err := pd.Digest()
	require.NoError(t, err)
	m := map[string]any{"kind": approval.KindAbsenceClose, "delete_approval_digest": d.approvalDigest, "delete_decision_digest": ddig, "target": pd.TargetString(),
		"class": approval.AbsenceConfirmed, "evidence_digest": "sha256:" + sha(named), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	cd, err := approval.ParseAbsenceClose(raw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	e.tag++
	e.sc.ApprovalNonce = "nonce-vcn-close-" + string(rune('a'+e.tag)) + "-0123456789"
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(e.sc.ApprovalFor(cdig, e.w.Approver, e.w.Approver.ID)), "delete_approval_digest": d.approvalDigest, "evidence_base64": evidenceB64}
}

func vcnListing(state string) string {
	if state == "" {
		return `[]`
	}
	return `[{"id":"` + vcnID + `","displayName":"` + vcnName + `","lifecycleState":"` + state + `"}]`
}

// The whole delete: what the engine signed and sent is what the host derived (a DELETE on the object, conditional on the Decision's
// etag, no body), the provider's acceptance is REQUESTED and holds the name, a listing that still shows the object (even going) closes
// nothing, and the closing on the host's own read of its absence frees the name, which a new create then takes.
func TestAVCNDeleteIsRequestedAndOnlyAVerifiedAbsenceFreesTheName(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REQUESTED", body["state"])
	assert.Equal(t, false, body["succeeded"], "the provider's acceptance is not a completed delete")
	require.Len(t, e.d.seen, 2, "the create and the delete")
	got := e.d.seen[1]
	assert.Equal(t, "DELETE", got.Method)
	assert.Equal(t, "/20160918/vcns/"+vcnID, got.URL.Path)
	assert.Equal(t, vcnEtagBefore, got.Header.Get("If-Match"))
	assert.Empty(t, e.d.bodies[1], "a delete carries no body")
	s := e.sg.signed[1]
	assert.Contains(t, s, "(request-target): delete /20160918/vcns/"+vcnID)
	assert.NotContains(t, strings.ToLower(s), "if-match", "measured: the signing profile does not cover the condition")
	assert.Contains(t, got.Header.Get("Authorization"), `headers="(request-target) host date"`, "no body, so no content headers are signed")
	rec := body["record"].(map[string]any)
	recs := engineRecords(t)
	require.Len(t, recs, 2)
	dg, err := hostsign.RecordDigest(recs[1])
	require.NoError(t, err)
	assert.Equal(t, dg, rec["interaction_digest"])
	require.NotNil(t, recs[1].Intent.ApprovalDigest)
	assert.Equal(t, d.approvalDigest, *recs[1].Intent.ApprovalDigest, "the host's record carries the Approval that authorised it")
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateRequested, st)

	// the name is held: not by the create, not by a second delete
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, 2, "nothing more was sent")

	// still present, going, and gone: only the last closes
	e.d.list = vcnListing("AVAILABLE")
	code, o1 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o1)
	assert.Equal(t, "PRESENT", o1["class"])
	e.d.list = vcnListing("TERMINATING")
	code, o2 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o2)
	assert.Equal(t, "IN_PROGRESS", o2["class"])
	for _, o := range []map[string]any{o1, o2} {
		ev, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
		require.NoError(t, err)
		code, out := e.post("/v1/controlled-write/close", e.closing(t, d, ev, o["evidence_base64"].(string), nil))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, "ABSENCE_NOT_SHOWN", errCode(out))
	}
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateRequested, st)

	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	assert.Equal(t, "ABSENT_CONFIRMED", o3["class"], "a TERMINATED element is gone under the provider's own states")
	ev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	// an evidence the closing does not name is refused
	code, out := e.post("/v1/controlled-write/close", e.closing(t, d, []byte("something else"), o3["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, ev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, dg, facts.InteractionDigest, "the package is tied to the host's record of this delete")
	assert.Equal(t, 202, facts.Status)
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)

	// the name is free: a new create is accepted
	e.d.writeStatus = 0
	e.documents()
	code, body = e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

// A delete whose condition is not the Decision's reaches neither the key nor the transport; a lost answer blocks the object for every
// operation across a restart, and a closing of a delete the provider never accepted releases nothing.
func TestADeleteTheEngineLostBlocksTheObjectAcrossARestart(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	sent, signed := len(e.d.seen), len(e.sg.signed)
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, "etag-moved-on"))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
	assert.Len(t, e.sg.signed, signed)

	e.d.err = io.ErrUnexpectedEOF
	code, body = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	e.d.err = nil
	e.restart(t)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	sent = len(e.d.seen)
	// the same delete, another delete, an update of the same object, and the name: none reaches the transport
	code, _ = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, _ = e.update(u, e.updateInput(t, vcnRenamed))
	assert.NotEqual(t, http.StatusOK, code, "an unknown delete blocks an update of the object")
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent)
	// an absence cannot be observed for a delete the provider never accepted
	e.d.list = vcnListing("")
	code, out := e.absence(d.approvalDigest)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "DELETE_NOT_REQUESTED", errCode(out))
}

// The other way round: an unresolved UNCERTAIN update blocks a delete of the same object.
func TestAnUncertainUpdateBlocksADeleteOnTheEngine(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	e.d.err = io.ErrUnexpectedEOF
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	e.d.err = nil
	e.restart(t)
	sent := len(e.d.seen)
	d := e.deleteDocuments(t, marker, nil)
	code, body = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
}

// A request the caller built itself, a module that is not the delete's and a delete nothing pinned are refused before anything is reserved.
func TestADeleteIsNotTakenOnTheCallersRequestOrWithoutATarget(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	d := e.deleteDocuments(t, marker, nil)
	sent := len(e.d.seen)
	code, body := e.post("/v1/controlled-write/delete", map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "request": map[string]any{"method": "DELETE"}, "module_input": e.deleteInput(t, vcnEtagBefore)})
	assert.Equal(t, http.StatusBadRequest, code, "%v", body)
	assert.Equal(t, "REQUEST_NOT_ACCEPTED", errCode(body))
	// without module input there is no proposal
	code, _ = e.post("/v1/controlled-write/delete", map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval), "observed": json.RawMessage(d.observed)})
	assert.NotEqual(t, http.StatusOK, code)
	// another resource than the Decision's
	other := e.deleteDocuments(t, marker, func(m map[string]any) { m["resource_id"] = "ocid1.vcn.oc1..other" })
	code, body = e.deleteVCN(other, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
	// with no delete target document the route says so
	t.Setenv(controlledWriteDeleteTargetEnv, "")
	e.restart(t)
	code, body = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", body)
	assert.Equal(t, "DELETE_NOT_CONFIGURED", errCode(body))
}
