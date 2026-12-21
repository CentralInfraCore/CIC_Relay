package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
)

// These tests run the delete of a VCN through the relay's real routes, controller, ledger and sign+send engine, with the provider's
// transport substituted. The one thing that is not the real one is the module's proposal: the request a module builds is named in the
// module input (test_request), as the route tests of the create name it, so the tests run where no module is built. The run with the real
// module is e2e_oracle_delete_test.go; what these tests add is that the routes, the ledger and the packages are exercised in every run.

// fakeOracle stands for the admitted module: a descriptor with an identity and nothing that runs. Its authority is the test authorizer's.
func fakeOracle(t *testing.T) *oracleProposer {
	t.Helper()
	mod, err := cabinet.NewModuleDescriptor(context.Background(), cabinet.BaseBlock{Name: "fake-oracle", Version: "0.1.0"}, "wasm", nil, nil, []byte("\x00asm\x01\x00\x00\x00"))
	require.NoError(t, err)
	return &oracleProposer{mod: mod, doer: &stubDoer{}, signer: &stubSigner{}}
}

// newHermeticVCNUpdateFlow is newVCNUpdateFlow without the module: the VCN variant with the update target pinned, the test authorizer and
// the test proposer behind the route.
func newHermeticVCNUpdateFlow(t *testing.T) *vcnFlow {
	return newHermeticFlowOf(t, vcnVariant().withUpdate())
}

// newHermeticFlowOf is the hermetic flow of the variant v.
func newHermeticFlowOf(t *testing.T, v *cwVariant) *vcnFlow {
	t.Helper()
	x := newCWCreateVariant(t, true, v)
	// every module id is the one module of the test: the descriptor's identity is not a name the test authorizer knows
	controlledWriteAuthorizer = func(_, operation, effect string) (*cabinet.OperationGrant, error) {
		return cwAuthorizer(cwModule, operation, effect)
	}
	controlledWriteProposer = func(ctx context.Context, _, operation string, input []byte) (*cabinet.Proposal, error) {
		return cwProposer(ctx, cwModule, operation, input)
	}
	return &vcnFlow{cwCreate: x, o: fakeOracle(t), hermetic: true}
}

// newHermeticDeleteFlow is newEngineDeleteFlow without the module: the same pins, the same policy, the same engine.
func newHermeticDeleteFlow(t *testing.T) *engineFlow {
	t.Helper()
	d := deleteTargetDocument()
	v := vcnVariant().withUpdate()
	v.policyExtra = map[string]any{
		"delete_target": map[string]any{"operation": d["operation"], "path_template": d["path_template"], "binding_digest": d["binding_digest"], "effects": d["effects"],
			"absence_operation": d["absence_operation"], "min_observations": d["min_observations"], "dependents_path": d["dependents_path"], "adopted": d["adopted"],
			"accepted_statuses": d["accepted_statuses"], "refused_statuses": d["refused_statuses"]},
		"absence_judge": map[string]any{"id_field": d["id_field"], "state_field": d["state_field"], "terminal_states": d["terminal_states"], "progress_states": d["progress_states"]},
		"write_request": map[string]any{"create": map[string]any{"accepted_statuses": []int{200, 201}, "refused_statuses": []int{400, 409}},
			"update": map[string]any{"operation": "update_vcn", "method": "PUT", "path_template": "/20160918/vcns/{resource_id}", "binding_digest": cwBind,
				"accepted_statuses": []int{200}, "refused_statuses": []int{412}}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}
	f := newHermeticFlowOf(t, v)
	f.write("delete-target.json", synthetic.Bytes(t, deleteTargetDocument()))
	t.Setenv(controlledWriteDeleteTargetEnv, f.dir+"/delete-target.json")
	f.write("request-pins.json", synthetic.Bytes(t, map[string]any{
		"create":       map[string]any{"accepted_statuses": []int{200, 201}, "refused_statuses": []int{400, 409}},
		"update":       map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}))
	t.Setenv(controlledWriteRequestPinsEnv, f.dir+"/request-pins.json")
	e := &engineFlow{vcnFlow: f, d: &cwDoer{writeStatus: 0}, sg: &cwSigner{}}
	require.NoError(t, f.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, vcnDeletePolicy(), "/20160918", vcnCompartment))
	return e
}

// createInput is the request the module builds for the create: the POST of the collection with the body the host derives (the desired
// state with the marker, the digest of the Approval).
func (e *vcnFlow) createInput(t *testing.T, marker string) json.RawMessage {
	t.Helper()
	scs, err := realizationrel.ParseSCS(e.scsRaw)
	require.NoError(t, err)
	marked, err := scs.WithCorrelation("tags.cic_approval", marker)
	require.NoError(t, err)
	exp, err := realizationrel.DeriveCreate(e.contract, marked)
	require.NoError(t, err)
	return testRequest(t, "POST", "/20160918/vcns", map[string]string{"content-type": "application/json"}, exp.CanonicalBytes)
}

// hermeticDeleteInput is the request the module builds for the delete: the DELETE of the object, conditional on the revision.
func hermeticDeleteInput(t *testing.T, rev string) json.RawMessage {
	t.Helper()
	return testRequest(t, "DELETE", "/20160918/vcns/"+vcnID, map[string]string{"if-match": rev}, nil)
}

// testRequest is the module input the route tests' proposer turns into the module's request.
func testRequest(t *testing.T, method, path string, headers map[string]string, body []byte) json.RawMessage {
	t.Helper()
	in, err := json.Marshal(map[string]any{"test_request": map[string]any{"method": method, "path": path, "headers": headers, "body_base64": base64.StdEncoding.EncodeToString(body)}})
	require.NoError(t, err)
	return in
}

// hermeticCreated is the create that binds the object to the logical target; the Approval digest it returns is the marker.
func (e *engineFlow) hermeticCreated(t *testing.T) string {
	t.Helper()
	e.documents()
	code, body := e.create(t, e.createInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	return e.approval
}

// The whole delete: what the engine signed and sent is what the host derived, the provider's acceptance is REQUESTED and holds the name,
// a listing that still shows the object (even going) closes nothing, and the closing on the host's own read of its absence frees the name,
// which a new create then takes.
func TestAHermeticDeleteIsRequestedAndOnlyAVerifiedAbsenceFreesTheName(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REQUESTED", body["state"])
	assert.Equal(t, false, body["succeeded"], "the provider's acceptance is not a completed delete")
	require.Len(t, e.d.seen, 2, "the create and the delete")
	got := e.d.seen[1]
	assert.Equal(t, "DELETE", got.Method)
	assert.Equal(t, "/20160918/vcns/"+vcnID, got.URL.Path)
	assert.Equal(t, vcnEtagBefore, got.Header.Get("If-Match"))
	assert.Empty(t, e.d.bodies[1], "a delete carries no body")
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateRequested, st)

	// the name is held: not by the create, not by a second delete
	e.documents()
	code, _ = e.create(t, e.createInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, hermeticDeleteInput(t, vcnEtagBefore))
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
	assert.Equal(t, "ABSENT_CONFIRMED", o3["class"])
	ev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out := e.post("/v1/controlled-write/close", e.closing(t, d, []byte("something else"), o3["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "an evidence the closing does not name: %v", out)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, ev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, 202, facts.Status)
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)

	// the name is free: a new create is accepted
	e.d.writeStatus = 0
	e.documents()
	code, body = e.create(t, e.createInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

// A delete whose condition is not the Decision's reaches neither the key nor the transport; a lost answer blocks the object for every
// operation across a restart, and the absence of a delete the provider never accepted is not observed.
func TestAHermeticDeleteTheEngineLostBlocksTheObjectAcrossARestart(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.hermeticCreated(t)
	sent, signed := len(e.d.seen), len(e.sg.signed)
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, hermeticDeleteInput(t, "etag-moved-on"))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
	assert.Len(t, e.sg.signed, signed)

	e.d.err = io.ErrUnexpectedEOF
	code, body = e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	e.d.err = nil
	e.restart(t)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	sent = len(e.d.seen)
	// the same delete, another delete and the name: none reaches the transport
	code, _ = e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, hermeticDeleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	e.documents()
	code, _ = e.create(t, e.createInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent)
	// an absence cannot be observed for a delete the provider never accepted
	e.d.list = vcnListing("")
	code, out := e.absence(d.approvalDigest)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "DELETE_NOT_REQUESTED", errCode(out))
}

// The delete route refuses what it cannot take: a body that is not JSON, a request the caller built, no module input, a module that is
// not admitted, and a kind that has no delete target.
func TestTheHermeticDeleteRouteRefusesWhatItCannotTake(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.hermeticCreated(t)
	d := e.deleteDocuments(t, marker, nil)
	post := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/delete", m) }
	good := func() map[string]any {
		return map[string]any{"module_id": cwModule, "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval), "observed": json.RawMessage(d.observed),
			"module_input": hermeticDeleteInput(t, vcnEtagBefore)}
	}
	sent := len(e.d.seen)
	code, out := post(map[string]any{"module_id": cwModule, "unknown_member": 1})
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	m := good()
	delete(m, "module_id")
	code, out = post(m)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "MODULE_REQUIRED", errCode(out))
	m = good()
	m["module_id"] = ""
	code, out = post(m)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "MODULE_REQUIRED", errCode(out))
	m = good()
	m["request"] = map[string]any{"method": "DELETE"}
	code, out = post(m)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "REQUEST_NOT_ACCEPTED", errCode(out))
	m = good()
	delete(m, "module_input")
	code, out = post(m)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "MODULE_INPUT_REQUIRED", errCode(out))
	m = good()
	m["module_input"] = "not an object"
	code, _ = post(m)
	assert.NotEqual(t, http.StatusOK, code)
	m = good()
	m["decision"] = json.RawMessage(`{"kind":"CICDeleteDecisionV0"}`)
	code, _ = post(m)
	assert.NotEqual(t, http.StatusOK, code)
	m = good()
	m["approval"] = json.RawMessage(`"x"`)
	code, _ = post(m)
	assert.NotEqual(t, http.StatusOK, code)
	// a module whose proposal aims at another path than the Decision's is not sent
	m = good()
	m["module_input"] = testRequest(t, "DELETE", "/20160918/vcns/ocid1.other", map[string]string{"if-match": vcnEtagBefore}, nil)
	code, _ = post(m)
	assert.NotEqual(t, http.StatusOK, code)
	m = good()
	m["module_input"] = testRequest(t, "PUT", "/20160918/vcns/"+vcnID, map[string]string{"if-match": vcnEtagBefore}, nil)
	code, _ = post(m)
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "none of them reached the transport")
}
