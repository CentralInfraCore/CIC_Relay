package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
)

const (
	vcnCompartment = "ocid1.compartment.oc1..c"
	vcnName        = "prod-vcn"
	vcnKeyID       = "tenancy/user/fp"
)

// vcnVariant is the create of an Oracle VCN as the operator pins it: the synthetic member contract, the create target whose path is
// the collection the module proposes against, and the judge that looks for the marker in the tag map of a listed VCN.
func vcnVariant() *cwVariant {
	return &cwVariant{contract: oracleVcnContractDoc(),
		target: map[string]any{"operation": "create_vcn", "method": "POST", "path": "/20160918/vcns", "binding_digest": cwBind,
			"scopes": []string{vcnCompartment}, "scope_path": "compartment", "name_path": "name", "correlation_path": "tags.cic_approval"},
		judge: map[string]string{"operation": "create_vcn", "name_field": "displayName", "correlation_field": "freeformTags.cic_approval", "read_operation": "list_vcns",
			"read_path": "/20160918/vcns", "scope_query_key": "compartmentId", "name_query_key": "displayName", "paging_header": "opc-next-page"}}
}

// vcnFlow is one create of an Oracle VCN, from the operator's documents to the module's request, under the real cabinet.
type vcnFlow struct {
	*cwCreate
	o        *oracleProposer
	approval string
	// hermetic is a flow with no module behind it: the request the module would build is named in the module input instead (see hermetic_delete_test.go).
	hermetic bool
}

// newVCNFlow builds the relay for the VCN variant with the REAL cabinet and module behind the route's authorizer and proposer. The
// transport behind the controller is the substituted one (createSender), and nothing the cabinet does can reach a provider.
func newVCNFlow(t *testing.T, withPackages bool) *vcnFlow {
	t.Helper()
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	x := newCWCreateVariant(t, withPackages, vcnVariant())
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		return cabinet.AuthorizeOperation(o.svc, moduleID, operation, effect)
	}
	controlledWriteProposer = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error) {
		return cabinet.ProposeOperation(ctx, o.svc, moduleID, operation, input)
	}
	return &vcnFlow{cwCreate: x, o: o}
}

// documents is what the operator does before anything runs: the desired state, the Decision that names its digest, and the
// Approval. The marker is not in the desired state: the host adds it.
func (f *vcnFlow) documents() {
	t := f.t
	f.tag++
	f.scsRaw = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"compartment": map[string]any{"to": vcnCompartment}, "name": map[string]any{"to": vcnName}, "cidr": map[string]any{"to": []any{"10.0.0.0/16"}}}})
	scs, err := realizationrel.ParseSCS(f.scsRaw)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	f.absence = synthetic.Bytes(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": vcnCompartment, "logical_target": vcnName})
	f.decRaw = synthetic.Bytes(t, map[string]any{"kind": approval.KindCreateDecision, "scope_id": vcnCompartment, "logical_target": vcnName, "operation": "create_vcn",
		"binding_digest": cwBind, "absence_digest": cwHex(f.absence), "scs_digest": scsDigest, "member_contract_digest": f.contract.Digest(),
		"derivation_id": realizationrel.DeriveCreateID, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": f.w.Current.Version})
	cd, err := approval.ParseCreateDecision(f.decRaw)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	f.sc.ApprovalNonce = "nonce-vcn-" + string(rune('a'+f.tag)) + "-0123456789"
	f.apRaw = f.sc.ApprovalFor(dd, f.w.Approver, f.w.Approver.ID)
	pa, err := approval.ParseApproval(f.apRaw)
	require.NoError(t, err)
	f.approval, err = pa.Payload.Digest()
	require.NoError(t, err)
}

func vcnPayload(id string, data map[string]any) map[string]any {
	return map[string]any{"schema_id": id, "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": data}
}

// moduleInput is what the operator hands the module's create: the plan the MODULE derived (a local operation of the same module, run
// through the same cabinet), for the desired state that carries the marker the operator was told: the digest of the Approval.
func (f *vcnFlow) moduleInput(t *testing.T, marker string) json.RawMessage {
	t.Helper()
	if f.hermetic {
		return f.createInput(t, marker)
	}
	data := map[string]any{"compartmentId": vcnCompartment, "displayName": vcnName, "cidrBlocks": []any{"10.0.0.0/16"}, "freeformTags": map[string]any{"cic_approval": marker}}
	desired, observed := vcnPayload("cic:network:vcn-config", data), vcnPayload("cic:network:vcn-state", map[string]any{})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind}
	planReq, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	res, err := cabinet.RunLocalOperation(context.Background(), f.o.svc, f.o.mod.ID(), "plan", planReq)
	require.NoError(t, err)
	assert.Nil(t, f.o.doer.gotReq, "a plan sends nothing")
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Response, &env))
	require.Equal(t, "ok", env.Status, string(res.Response))
	in, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired,
		"binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": "", "revision": ""}})
	require.NoError(t, err)
	return in
}

func (f *vcnFlow) create(t *testing.T, input json.RawMessage) (int, map[string]any) {
	return f.post("/v1/controlled-write/create", map[string]any{"module_id": f.o.mod.ID(), "decision": json.RawMessage(f.decRaw), "approval": json.RawMessage(f.apRaw),
		"scs": json.RawMessage(f.scsRaw), "absence": json.RawMessage(f.absence), "module_input": input})
}

// The whole create: operator documents, the module's own plan, the module's proposal through the cabinet, the host's derivation with
// the marker, the ledger, the (substituted) transport, and the offline verification of the package the route wrote.
func TestAVCNCreateRunsFromTheOperatorsDocumentsToTheOfflineVerifier(t *testing.T) {
	f := newVCNFlow(t, true)
	f.documents()
	input := f.moduleInput(t, f.approval)
	assert.Equal(t, 0, f.snd.calls, "the plan and the proposal are made before anything is sent")

	code, body := f.create(t, input)
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Equal(t, 1, f.snd.calls, "the host sent once")
	assert.Nil(t, f.o.doer.gotReq, "the cabinet that ran the module reached no provider")
	assert.Nil(t, f.o.signer.gotData, "and signed nothing")
	g := body["module"].(map[string]any)
	assert.Equal(t, "create_vcn", g["Operation"])
	assert.Equal(t, cabinet.EffectExternalWrite, g["Effect"])
	assert.Equal(t, "synthetic", body["record"].(map[string]any)["measured"], "the contract the host derived with is a model, and says so")

	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, cwHex([]byte("the host record of the send")), facts.InteractionDigest)
	sent, err := os.ReadFile(pkg["path"].(string) + "/sent_body.bin")
	require.NoError(t, err)
	assert.Contains(t, string(sent), `"cic_approval":"`+f.approval+`"`, "the bytes sent carry the digest of this Approval")

	// the consumed Approval is refused, and nothing more is sent
	code, _ = f.create(t, input)
	assert.NotEqual(t, http.StatusOK, code)
	assert.Equal(t, 1, f.snd.calls)
}

// A module input that names another marker, or none, is a request the host did not derive: refused before the ledger, nothing sent.
func TestAModuleThatDoesNotCarryTheHostsMarkerIsNotSent(t *testing.T) {
	f := newVCNFlow(t, true)
	f.documents()
	other := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	code, body := f.create(t, f.moduleInput(t, other))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	e, _ := body["error"].(map[string]any)
	assert.Equal(t, "enforcement", e["stage"], "refused where the module's body is compared with the host's: %v", body)
	assert.Equal(t, 0, f.snd.calls)
	assert.Nil(t, f.o.doer.gotReq)
	// positive control: with this Approval's digest the same documents go through
	code, body = f.create(t, f.moduleInput(t, f.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, f.snd.calls)
}

// ---- the update of a VCN ----

const (
	vcnID         = sendRes
	vcnEtagBefore = "etag-observed-before-1"
	vcnRenamed    = "renamed-vcn"
)

// withUpdate adds to the VCN variant the pinned update target: the operation of the module's update, PUT on the named VCN.
func (v *cwVariant) withUpdate() *cwVariant {
	v.update = map[string]string{"operation": "update_vcn", "method": "PUT", "path_template": "/20160918/vcns/{resource_id}", "binding_digest": cwBind}
	return v
}

// vcnBefore is the observed projection of the VCN before the update, the state the operator observed and the Decision binds.
func vcnBefore() map[string]any {
	return map[string]any{"compartment": vcnCompartment, "name": vcnName, "cidr": []any{"10.0.0.0/16"}, "tags.cic_approval": "sha256:" + strings.Repeat("c", 64)}
}

// newVCNUpdateFlow is newVCNFlow with the update target pinned.
func newVCNUpdateFlow(t *testing.T) *vcnFlow {
	t.Helper()
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	x := newCWCreateVariant(t, true, vcnVariant().withUpdate())
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		return cabinet.AuthorizeOperation(o.svc, moduleID, operation, effect)
	}
	controlledWriteProposer = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error) {
		return cabinet.ProposeOperation(ctx, o.svc, moduleID, operation, input)
	}
	return &vcnFlow{cwCreate: x, o: o}
}

// updateDocuments is the operator's side of the update: the observed state, the desired change, the Decision that binds both and the
// resource, and the Approval.
type updateDocs struct {
	scs, observed, decision, approval []byte
}

func (f *vcnFlow) updateDocuments(t *testing.T, changes map[string]any) updateDocs {
	t.Helper()
	f.tag++
	d := updateDocs{}
	d.observed = synthetic.Bytes(t, vcnBefore())
	d.scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "changes": changes,
		"preserve": map[string]any{"compartment": vcnCompartment, "cidr": []any{"10.0.0.0/16"}}})
	scs, err := realizationrel.ParseSCS(d.scs)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	obs, err := realizationrel.ParseObserved(d.observed)
	require.NoError(t, err)
	obsDigest, err := realizationrel.ObservedDigest(obs)
	require.NoError(t, err)
	dec := synthetic.Bytes(t, map[string]any{"kind": approval.KindDecision, "scs_digest": scsDigest, "observe_digest": obsDigest, "etag": vcnEtagBefore,
		"target":                 map[string]any{"operation": "update_vcn", "resource_id": vcnID, "binding_digest": cwBind},
		"member_contract_digest": f.contract.Digest(), "derivation_id": realizationrel.DerivationID,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": f.w.Current.Version})
	pd, err := approval.ParseDecision(dec)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	f.sc.ApprovalNonce = "nonce-vcn-upd-" + string(rune('a'+f.tag)) + "-0123456789"
	d.decision, d.approval = dec, f.sc.ApprovalFor(dd, f.w.Approver, f.w.Approver.ID)
	return d
}

// updateInput is what the operator hands the module's update: the plan the module derived locally for the desired change against the
// state the operator observed, on the target that names the resource and the revision.
func (f *vcnFlow) updateInput(t *testing.T, name string) json.RawMessage {
	t.Helper()
	return f.updateInputRev(t, name, vcnEtagBefore)
}

// updateInputRev is updateInput for a module whose observed revision is rev.
func (f *vcnFlow) updateInputRev(t *testing.T, name, rev string) json.RawMessage {
	t.Helper()
	if f.hermetic {
		return testRequest(t, "PUT", "/20160918/vcns/"+vcnID, map[string]string{"content-type": "application/json", "if-match": rev}, []byte(`{"displayName":"`+name+`"}`))
	}
	desired := vcnPayload("cic:network:vcn-config", map[string]any{"displayName": name})
	observed := vcnPayload("cic:network:vcn-state", map[string]any{"displayName": vcnName})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": vcnID, "revision": rev}
	planReq, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	res, err := cabinet.RunLocalOperation(context.Background(), f.o.svc, f.o.mod.ID(), "plan", planReq)
	require.NoError(t, err)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Response, &env))
	require.Equal(t, "ok", env.Status, string(res.Response))
	in, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired, "binding": target})
	require.NoError(t, err)
	return in
}

func (f *vcnFlow) update(d updateDocs, input json.RawMessage) (int, map[string]any) {
	return f.post("/v1/controlled-write/execute", map[string]any{"module_id": f.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"scs": json.RawMessage(d.scs), "observed": json.RawMessage(d.observed), "module_input": input})
}

func renameChange(to string) map[string]any {
	return map[string]any{"name": map[string]any{"from": vcnName, "to": to}}
}

// The whole update, from the operator's documents with the observed state to the offline verifier of the package that includes the state after.
func TestAVCNUpdateRunsFromTheObservedStateToTheOfflineVerifier(t *testing.T) {
	f := newVCNUpdateFlow(t)
	d := f.updateDocuments(t, renameChange(vcnRenamed))
	input := f.updateInput(t, vcnRenamed)
	assert.Equal(t, 0, f.snd.calls, "the plan and the proposal are made before anything is sent")

	code, body := f.update(d, input)
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Equal(t, 1, f.snd.calls)
	assert.Nil(t, f.o.doer.gotReq, "the cabinet that ran the module reached no provider")
	assert.Nil(t, f.o.signer.gotData)
	rec := body["record"].(map[string]any)
	assert.Equal(t, vcnEtagBefore, rec["if_match"], "the update is conditional on the etag the Decision was made on")
	assert.Equal(t, "/20160918/vcns/"+vcnID, rec["path"])
	assert.Equal(t, "update_vcn", body["module"].(map[string]any)["Operation"])
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)

	// the state after the write, as the operator observed it
	after := vcnBefore()
	after["name"] = vcnRenamed
	code, ev := f.evidence(rec["approval_digest"].(string), after, "etag-after-1")
	require.Equal(t, http.StatusOK, code, "%v", ev)
	pkg := ev["package"].(map[string]any)
	res := m5evidence.Verify(os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	assert.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	sent, err := os.ReadFile(pkg["path"].(string) + "/sent_body.bin")
	require.NoError(t, err)
	assert.JSONEq(t, `{"displayName":"renamed-vcn"}`, string(sent), "an update sends the changed field and nothing of the create-only ones")
}

// What the host derives binds the update: a module whose body is not that, whose revision is not the Decision's etag, or whose
// request tries a create-only field is not sent.
func TestAnUpdateTheHostDidNotDeriveIsNotSent(t *testing.T) {
	f := newVCNUpdateFlow(t)
	d := f.updateDocuments(t, renameChange(vcnRenamed))
	enforcement := func(code int, body map[string]any, what string) {
		t.Helper()
		assert.NotEqual(t, http.StatusOK, code, "%s: %v", what, body)
		e, _ := body["error"].(map[string]any)
		assert.Equal(t, "enforcement", e["stage"], "%s: %v", what, body)
		assert.Equal(t, 0, f.snd.calls, what)
	}
	// the module is asked for another change than the Decision approved
	code, body := f.update(d, f.updateInput(t, "another-name"))
	enforcement(code, body, "another change")
	// the module's revision is not the etag the Decision names
	in := f.updateInput(t, vcnRenamed)
	var m map[string]any
	require.NoError(t, json.Unmarshal(in, &m))
	m["binding"].(map[string]any)["revision"] = "etag-some-other"
	// the plan binds the target, so the module itself refuses a changed revision: no proposal at all
	bad, _ := json.Marshal(m)
	code, body = f.update(d, bad)
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 0, f.snd.calls)
	// positive control
	code, body = f.update(d, f.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, f.snd.calls)
}

// A create-only field cannot be changed by an update, whatever the module does: the host's derivation refuses the desired state.
func TestAnUpdateCannotChangeACreateOnlyField(t *testing.T) {
	f := newVCNUpdateFlow(t)
	d := f.updateDocuments(t, map[string]any{"cidr": map[string]any{"from": []any{"10.0.0.0/16"}, "to": []any{"10.9.0.0/16"}}})
	code, body := f.update(d, f.updateInput(t, vcnRenamed))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	e, _ := body["error"].(map[string]any)
	assert.Equal(t, "derivation", e["stage"], "%v", body)
	assert.Equal(t, 0, f.snd.calls)
}
