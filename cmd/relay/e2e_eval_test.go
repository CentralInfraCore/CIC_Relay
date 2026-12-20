package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/realization"
)

// scriptedRunner answers in place of the evaluator process: this test is about the host chain, the real evaluator is
// exercised by the cross-repository acceptance.
type scriptedRunner struct {
	err      error
	requests [][]byte
}

func (r *scriptedRunner) Evaluate(_ context.Context, request []byte) (*enginecli.Result, error) {
	r.requests = append(r.requests, request)
	if r.err != nil {
		return nil, r.err
	}
	return &enginecli.Result{Response: []byte("answer"), Verdict: []byte("verdict")}, nil
}

// runEvalE2E runs one step of a real WASM guest that calls cic-eval.evaluate through the production host setup. granted says
// whether the admitted policy grants this module release binding:evaluate.
func runEvalE2E(t *testing.T, runner evalhost.Runner, granted bool) (*e2eRun, error) {
	t.Helper()
	return runEvalGuest(t, runner, granted, nil, nil)
}

// runEvalGuest is runEvalE2E with the guest and the profile open to change.
func runEvalGuest(t *testing.T, runner evalhost.Runner, granted bool, guest []byte, mutate func(map[string]any)) (*e2eRun, error) {
	t.Helper()
	sum := sha256.Sum256([]byte("evaluator"))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	host, err := evalhost.New(map[string]evalhost.Evaluator{engineProcessContract: {BinarySHA256: pin, Runner: runner}})
	require.NoError(t, err)
	return runBinding(t, bindingRun{host: host, pin: pin, granted: granted, guest: guest, operation: "describe", payload: map[string]any{"k": "v"}, mutate: mutate})
}

// bindingRun is one recorded step over a binding module.
type bindingRun struct {
	host      *evalhost.Host
	pin       string // the evaluator binary the policy allows
	granted   bool
	guest     []byte // nil: the hand-written guest that asks for one evaluation
	operation string
	payload   map[string]any
	mutate    func(map[string]any) // the profile
	required  bool                 // evidence is mandatory
	prepare   func(dir string)     // runs on the trace directory before the step
	refs      bool                 // the policy lists the contract that closes a reference resolution, too
}

// runBinding runs the step through the production host setup, signed persistence included.
func runBinding(t *testing.T, o bindingRun) (*e2eRun, error) {
	t.Helper()
	host, pin, granted, guest, mutate := o.host, o.pin, o.granted, o.guest, o.mutate
	ctx := context.Background()
	profileOperator = profileFixtureOperator()
	a, err := realization.Admit([]byte(realizationDoc), realization.Digest([]byte(realizationDoc)))
	require.NoError(t, err)
	admittedRealization = a
	t.Cleanup(func() { profileOperator, admittedRealization = nil, nil })

	raw := profileJSON(t, func(p map[string]any) {
		describe := p["operations"].([]any)[0].(map[string]any)
		describe["host_boundary"] = cabinet.HostBoundaryEvaluate
		describe["name"] = o.operation
		p["operations"], p["required_host_capabilities"] = []any{describe}, []any{}
		if mutate != nil {
			mutate(p)
		}
	})
	profile, err := cabinet.ParseProfile(raw)
	require.NoError(t, err)

	request := []byte(`{"protocol":2}`)
	var input boundrecord.InputBinding
	input.Request.Digest = boundrecord.Digest(request)
	call, err := json.Marshal(map[string]string{"contract_id": engineProcessContract,
		"input_binding_b64": base64.StdEncoding.EncodeToString(input.Bytes()), "request_b64": base64.StdEncoding.EncodeToString(request)})
	require.NoError(t, err)
	require.Less(t, len(call), 4096, "the test guest keeps the call below its response segment")
	if guest == nil {
		guest = callingGuestWasm("cic-eval", "evaluate", string(call), `{"data":{"status":"ok"},"error":null}`)
	}
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "e2e.bind", Version: "1.0"}, "wasm", nil, nil, guest)
	require.NoError(t, err)
	envDigest := d64("12")
	binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(raw), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(raw)}, []string{o.operation})
	require.NoError(t, err)

	modules := []evalpolicy.Module{}
	if granted {
		modules = append(modules, evalpolicy.Module{EnvelopeDigest: envDigest, ProfileID: profile.ProfileID, ProfileDigest: cabinet.ProfileDigest(raw)})
	}
	contracts := []any{map[string]any{"contract_id": engineProcessContract, "evaluators": []any{map[string]string{"binary_sha256": pin, "label": "scripted"}}}}
	if o.refs {
		contracts = append(contracts, map[string]any{"contract_id": evalhost.ReferencesContract, "evaluators": []any{map[string]string{"binary_sha256": pin, "label": "scripted"}}})
	}
	policyDoc, err := json.Marshal(map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version, "binding_modules": modules, "contracts": contracts})
	require.NoError(t, err)
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policyPath, policyDoc, 0o600))
	t.Setenv(evaluatorPolicyEnv, policyPath)

	reg := newIdentityRegistry()
	reg.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, []byte("manifest"), envDigest, binding))
	src := newTraceSource(reg, "prod", nil)
	run := &e2eRun{dir: t.TempDir(), rec: newE2EKey(t), accepted: []string{evalpolicy.Digest(policyDoc)}}
	sink := src.traceSink(run.dir, &recorderKey{priv: run.rec.priv, spki: run.rec.spki, id: run.rec.id}, logrus.New())
	if o.prepare != nil {
		o.prepare(run.dir)
	}
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 30, HostSetupFn: productionHostSetup(&stubGitOps{}, newCICFlowRegistry(nil, nil), host)},
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest), cabinet.WithEvidenceRequired(o.required),
		cabinet.WithRecorder(nopRecorder{}),
		cabinet.WithTraceV2(src, func(c context.Context, art *cabinet.ProofArtifactV2) error { run.art = art; return sink(c, art) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	}).SetModuleProfile(mod.ID(), binding)
	admitted, err := installEvaluatorPolicy(svc, []string{evalpolicy.Digest(policyDoc)})
	require.NoError(t, err)
	require.NotNil(t, admitted)

	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.eval", Steps: []string{mod.ID() + "." + o.operation + "(input)"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "binder-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	_, runErr := svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: o.payload})
	require.NotNil(t, run.art)
	run.chain = run.art.ChainHash
	return run, runErr
}

// nopRecorder is a V1 recorder that always succeeds, so that mandatory evidence turns on the V2 evidence alone.
type nopRecorder struct{}

func (nopRecorder) Record(context.Context, string, interface{}) error { return nil }

// runEvalStored is runEvalE2E with mandatory evidence on request and the trace directory open to interference.
func runEvalStored(t *testing.T, required bool, prepare func(dir string)) (*e2eRun, error) {
	t.Helper()
	sum := sha256.Sum256([]byte("evaluator"))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	host, err := evalhost.New(map[string]evalhost.Evaluator{engineProcessContract: {BinarySHA256: pin, Runner: &scriptedRunner{}}})
	require.NoError(t, err)
	return runBinding(t, bindingRun{host: host, pin: pin, granted: true, operation: "describe", payload: map[string]any{"k": "v"}, required: required, prepare: prepare})
}

// onlyEvaluation is the single evaluation record in the run's archived interaction list.
func onlyEvaluation(t *testing.T, in *inputs, run *e2eRun) evalrecord.Record {
	t.Helper()
	list := in.interactions[run.art.Steps[0].References.HostInteractions.Digest]
	require.Len(t, list, 1)
	text, ok := list[0][evalrecord.Header].(string)
	require.True(t, ok)
	rec, err := evalrecord.Parse([]byte(text))
	require.NoError(t, err)
	return rec
}

func TestWP4E2E_AGuestEvaluationIsRecordedInTheProofChain(t *testing.T) {
	runner := &scriptedRunner{}
	run, err := runEvalE2E(t, runner, true)
	require.NoError(t, err)
	require.Len(t, runner.requests, 1)
	in := run.load(t)
	// the chain and the records hold, but a hand-written guest's output binds nothing: the evaluation does not support it
	res := in.verify()
	require.Len(t, res.Problems, 1, problems(res))
	assert.Contains(t, res.Problems[0], "EVIDENCE_KIND_UNKNOWN")
	assert.Equal(t, o1verify.VerificationFailed, res.Dimensions.Verification)
	rec := onlyEvaluation(t, in, run)
	assert.Equal(t, evalrecord.Allowed, rec.Decision)
	claim, ok := o1verify.ClaimOf(in.doc, in.contexts)
	require.True(t, ok)
	assert.Equal(t, claim.ExecutionID, rec.ExecutionID, "the record names the execution the context binds")
	assert.Equal(t, run.art.Steps[0].InputDigest, rec.InputDigest)
	assert.Equal(t, *run.art.Steps[0].Executed.EnvelopeDigest, *rec.ModuleEnvelopeDigest)
}

func TestWP4E2E_AFailedEvaluationFailsTheStepThoughTheGuestReportsSuccess(t *testing.T) {
	run, err := runEvalE2E(t, &scriptedRunner{err: &enginecli.Error{Code: enginecli.CodeTimeout}}, true)
	require.ErrorContains(t, err, enginecli.CodeTimeout)
	assert.Equal(t, cabinet.ExecutionFailed, run.art.Steps[0].Outcome.Execution)
	assert.Nil(t, run.art.Steps[0].OutputDigest)
	in := run.load(t)
	assert.Empty(t, in.verify().Problems, "a failed execution is verifiable evidence of its failure")
	assert.Equal(t, evalrecord.Failed, onlyEvaluation(t, in, run).Decision)
}

func TestWP4E2E_AModuleWithoutTheGrantNeverReachesTheEvaluator(t *testing.T) {
	runner := &scriptedRunner{}
	run, err := runEvalE2E(t, runner, false)
	require.ErrorContains(t, err, cabinet.CodeBindingModuleUnauthorized)
	assert.Empty(t, runner.requests)
	assert.Equal(t, cabinet.ExecutionRejected, run.art.Steps[0].Outcome.Execution)
	assert.Equal(t, cabinet.AuthorizationDenied, run.art.Steps[0].Outcome.Authorization)
}
