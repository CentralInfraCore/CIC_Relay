package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/hostsign"
)

// engineCounter stands for the send engine: it counts what reaches it.
type engineCounter struct{ calls int }

func (e *engineCounter) Handle(context.Context, []byte) []byte {
	e.calls++
	return []byte(`{"v":1,"outcome":"sent"}`)
}

// A request under the proposal intent is taken by a proposal run and refused everywhere else; it never reaches the engine, whatever
// an operator's policy says. Any other request is the engine's.
func TestAProposalIsNeverHandedToTheSendEngine(t *testing.T) {
	proposal := []byte(`{"v":1,"intent":{"operation":"cic.propose"},"request":{"method":"POST","host":"h","path":"/p"}}`)
	other := []byte(`{"v":1,"intent":{"operation":"observe"},"request":{"method":"GET","host":"h","path":"/p"}}`)

	e := &engineCounter{}
	ctx, capture := cabinet.WithProposalCapture(context.Background())
	assert.JSONEq(t, `{"v":1,"outcome":"captured"}`, string(routeSend(ctx, e, proposal)))
	_, one := capture.Result()
	assert.True(t, one)
	assert.Equal(t, 0, e.calls, "in a proposal run the engine is not reached")

	out := routeSend(context.Background(), e, proposal)
	assert.Contains(t, string(out), "PROPOSAL_OUTSIDE_PROPOSAL_RUN")
	assert.Equal(t, 0, e.calls, "outside a proposal run the proposal intent is refused before the engine")

	routeSend(context.Background(), e, other)
	assert.Equal(t, 1, e.calls, "positive control: another request is the engine's")
	// even in a proposal run, a request that is not a send request is no proposal
	ctx2, _ := cabinet.WithProposalCapture(context.Background())
	assert.Contains(t, string(routeSend(ctx2, e, []byte(`{"v":2}`))), "PROPOSAL_MALFORMED")
	assert.Equal(t, 1, e.calls)
}

// Even where the operator's send policy names the proposal intent and allows the very request, the real module's proposal sends and
// signs nothing: the host takes it.
func TestAProposalSendsNothingEvenWhereASendPolicyWouldAllowIt(t *testing.T) {
	o := newOracleProposerWithPolicy(t, map[string]hostsign.OperationPolicy{
		"cic.propose": {Methods: []string{"POST"}, PathTemplate: "/20160918/vcns/{resource_id}"}}, false, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	p, err := cabinet.ProposeOperation(context.Background(), o.svc, o.mod.ID(), "create_vcn", proposalInput(t, nil))
	require.NoError(t, err)
	assert.NotEmpty(t, p.Request.Raw)
	assert.Nil(t, o.doer.gotReq, "nothing was sent")
	assert.Nil(t, o.signer.gotData, "nothing was signed")
}

// A local operation is the module's own derivation and nothing else: only an operation that crosses no boundary and has the local
// effect runs, under the operator's policy, and the request passes the profile's schema.
func TestALocalOperationRunsOnlyWhereItCrossesNoBoundary(t *testing.T) {
	ctx := context.Background()
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	goodPlan := func() map[string]any {
		return map[string]any{"kind": "cic:network:vcn",
			"desired":  vcnPayload("cic:network:vcn-config", map[string]any{"compartmentId": vcnCompartment, "displayName": vcnName, "cidrBlocks": []any{"10.0.0.0/16"}}),
			"observed": vcnPayload("cic:network:vcn-state", map[string]any{}),
			"target":   map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID}}
	}
	run := func(op string, mutate func(map[string]any)) error {
		m := goodPlan()
		if mutate != nil {
			mutate(m)
		}
		b, _ := json.Marshal(m)
		_, err := cabinet.RunLocalOperation(ctx, o.svc, o.mod.ID(), op, b)
		return err
	}
	require.NoError(t, run("plan", nil))
	assert.Nil(t, o.doer.gotReq)
	for name, c := range map[string]struct {
		op     string
		mutate func(map[string]any)
		want   string
	}{
		"an operation that sends":        {"create_vcn", nil, cabinet.CodeBindingModuleUnauthorized},
		"an operation that reads":        {"observe", nil, cabinet.CodeBindingModuleUnauthorized},
		"an operation the profile lacks": {"destroy", nil, cabinet.CodeBindingModuleUnauthorized},
		"a request outside the schema":   {"plan", func(m map[string]any) { m["extra"] = 1 }, cabinet.CodeRequestSchemaInvalid},
		"a target the schema does not fit": {"plan", func(m map[string]any) {
			m["target"] = map[string]any{"host": "NOT A HOST", "base_path": "/20160918", "key_id": "k"}
		}, cabinet.CodeRequestSchemaInvalid},
	} {
		err := run(c.op, c.mutate)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.want, name)
	}
	_, err := cabinet.RunLocalOperation(ctx, o.svc, "nobody", "plan", []byte(`{}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), cabinet.CodeBindingModuleUnauthorized)

	noLocal := newOracleProposer(t, cabinet.EffectExternalRead)
	_, err = cabinet.RunLocalOperation(ctx, noLocal.svc, noLocal.mod.ID(), "plan", []byte(`{}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), cabinet.CodeEffectNotAuthorized, "the operator's policy does not allow local effects")
}

// A workflow step cannot be the way a create gets written: even with the external-write effect allowed and a send policy that names
// the proposal intent, a step that runs the module's create operation sends nothing (the proposal is refused before the engine).
func TestAWorkflowStepCannotTurnTheProposalIntoASend(t *testing.T) {
	ctx := context.Background()
	o := newOracleProposerWithPolicy(t, map[string]hostsign.OperationPolicy{
		"cic.propose": {Methods: []string{"POST"}, PathTemplate: "/20160918/vcns/{resource_id}"}}, true, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.create", Steps: []string{o.mod.ID() + ".create_vcn(input) -> out"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, o.svc.PutWorkflow(wf))
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "p-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	var in map[string]any
	require.NoError(t, json.Unmarshal(proposalInput(t, nil), &in))
	resp, err := o.svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: in})
	if err != nil {
		assert.NotContains(t, err.Error(), "EVIDENCE_NOT_RECORDABLE", "the step ran: it was not refused for want of a recorder")
	}
	require.NotNil(t, resp, "the step ran: %v", err)
	out, _ := json.Marshal(resp.Results["out"])
	assert.JSONEq(t, `{"status":"error","error":{"class":"provider","message":"the host did not take the proposal","retryable":false}}`, string(out),
		"the module's create reports no proposal where no proposal run took it")
}
