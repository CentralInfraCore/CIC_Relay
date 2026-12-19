package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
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
