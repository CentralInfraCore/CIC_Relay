package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/realization"
)

// ORIGIN-1 end to end: one workflow reads the object through the host's send boundary and evaluates what it read. The
// reading guest is hand-written (the pinned provider module does not use cic-flow.send yet) and states the observation
// itself, so it can state a false one; the evaluating module, the runtime, the evaluator and the verifier are the real ones.

const bindContext = `{"kind":"CICRealizationContext","version":1,"context_id":"oci-fra-bind","provider":"oci","region":"eu-frankfurt-1",` +
	`"host":"` + sendHost + `","base_path":"/20160918","scope_id":"` + bindScope + `"}`

// providerAnswer is the provider's answer to the read of the object.
func providerAnswer(displayName string) string {
	return `{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","displayName":"` + displayName + `","dnsLabel":"prod"}`
}

// runObserved runs the two steps: the provider answers with body, the reading guest states the observation of claimed.
func runObserved(t *testing.T, host *evalhost.Host, pin string, wasm []byte, body, claimed string) *e2eRun {
	t.Helper()
	ctx := context.Background()
	profileOperator = profileFixtureOperator()
	a, err := realization.Admit([]byte(bindContext), realization.Digest([]byte(bindContext)))
	require.NoError(t, err)
	admittedRealization = a
	t.Cleanup(func() { profileOperator, admittedRealization = nil, nil })

	policy := hostsign.Policy{
		Hosts:      []string{sendHost},
		Operations: map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}},
		Bindings:   map[string]string{bindVCN: sendBind},
		Limits:     hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096},
	}
	cfg, err := loadSendConfigForTest(policy)
	require.NoError(t, err)
	doer := &stubDoer{resp: okResponse(200, body, nil)}
	reg := newCICFlowRegistry(func(string) (signer, error) { return &stubSigner{sig: "RAW-SIGNATURE-b64"}, nil }, doer)
	reg.configureSend(cfg)

	send := sendReq("GET", "observe")
	send["request"].(map[string]any)["path"] = "/20160918/vcns/" + bindVCN
	send["intent"].(map[string]any)["resource_id"] = bindVCN
	reqDoc, err := json.Marshal(send)
	require.NoError(t, err)
	stated, err := json.Marshal(map[string]any{"data": bindInput(claimed), "error": nil})
	require.NoError(t, err)
	require.Less(t, len(stated), 4096, "the test guest keeps its answer below the response segment")

	ids := newIdentityRegistry()
	mods := cabinet.NewMemModuleStore()
	load := func(name, operation, envDigest string, guest []byte, profileMutate func(map[string]any)) (*cabinet.ModuleDescriptor, *cabinet.ModuleProfileBinding, string) {
		raw := profileJSON(t, profileMutate)
		profile, err := cabinet.ParseProfile(raw)
		require.NoError(t, err)
		mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: name, Version: "1.0"}, "wasm", nil, nil, guest)
		require.NoError(t, err)
		binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(raw), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(raw)}, []string{operation})
		require.NoError(t, err)
		ids.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, []byte("manifest"), envDigest, binding))
		mods.Put(mod)
		return mod, binding, cabinet.ProfileDigest(raw)
	}
	reader, readerBinding, _ := load("e2e.read", "observe", d64("12"), sendGuestWasm(string(reqDoc), string(stated)), func(p map[string]any) {
		p["operations"] = []any{p["operations"].([]any)[1]}
	})
	require.NoError(t, reg.stageVerified(reader.ID(), []byte(sendE2EModuleYAML), reader.Checksum(), d64("12")))
	reg.commitGrant(reader.ID(), reader.Checksum())
	var binderProfile string
	binder, binderBinding, binderProfile := load("e2e.bind", "bind", d64("34"), wasm, func(p map[string]any) {
		describe := p["operations"].([]any)[0].(map[string]any)
		describe["host_boundary"], describe["name"] = cabinet.HostBoundaryEvaluate, "bind"
		p["operations"], p["required_host_capabilities"] = []any{describe}, []any{}
		reactorProfile(p)
	})
	policyDoc, err := json.Marshal(map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version,
		"binding_modules": []evalpolicy.Module{{EnvelopeDigest: d64("34"), ProfileID: "cic:provider@0.1.0", ProfileDigest: binderProfile}},
		"contracts":       []any{map[string]any{"contract_id": engineProcessContract, "evaluators": []any{map[string]string{"binary_sha256": pin, "label": "real"}}}}})
	require.NoError(t, err)
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policyPath, policyDoc, 0o600))
	t.Setenv(evaluatorPolicyEnv, policyPath)

	src := newTraceSource(ids, "prod", nil)
	run := &e2eRun{dir: t.TempDir(), rec: newE2EKey(t), accepted: []string{evalpolicy.Digest(policyDoc)},
		sendPolicies: []string{policy.Digest()}, realizations: []string{a.Digest}}
	sink := src.traceSink(run.dir, &recorderKey{priv: run.rec.priv, spki: run.rec.spki, id: run.rec.id}, logrus.New())
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 30, HostSetupFn: productionHostSetup(&stubGitOps{}, reg, host), InstanceBinding: reg.bindingFor},
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest), cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(nopRecorder{}),
		cabinet.WithTraceV2(src, func(c context.Context, art *cabinet.ProofArtifactV2) error { run.art = art; return sink(c, art) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	profiles := svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	})
	profiles.SetModuleProfile(reader.ID(), readerBinding)
	profiles.SetModuleProfile(binder.ID(), binderBinding)
	admitted, err := installEvaluatorPolicy(svc, []string{evalpolicy.Digest(policyDoc)})
	require.NoError(t, err)
	require.NotNil(t, admitted)

	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.origin",
		Steps: []string{reader.ID() + ".observe(input) -> observed", binder.ID() + ".bind(observed)"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	_, err = svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"read": bindVCN}})
	require.NoError(t, err)
	require.NotNil(t, run.art)
	require.NotNil(t, doer.gotReq, "the host sent the read")
	run.chain = run.art.ChainHash
	return run
}

// claimOf is one claim of a result.
func claimOf(t *testing.T, res o1verify.Result, id string) o1verify.Claim {
	t.Helper()
	for _, c := range res.Claims {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no claim %s", id)
	return o1verify.Claim{}
}

func TestWP4E2E_RealEngineObservationOrigin(t *testing.T) {
	host, pin := realEvaluator(t)
	wasm := buildBindModule(t)

	t.Run("the observation of the recorded response is established", func(t *testing.T) {
		run := runObserved(t, host, pin, wasm, providerAnswer("prod-vcn"), "prod-vcn")
		in := run.load(t)
		res := in.verify()
		require.Empty(t, res.Problems, problems(res))
		c := claimOf(t, res, o1verify.ClaimObservationResponse)
		assert.Equal(t, o1verify.ClaimEstablished, c.Status, c.Reason)
		assert.Equal(t, []int{1}, c.Steps)
		assert.Equal(t, []string{"realization_context=" + run.realizations[0], "send_policy=" + run.sendPolicies[0]}, c.Basis)
		assert.Equal(t, o1verify.ClaimNotEstablished, claimOf(t, res, o1verify.ClaimEffectiveConfig).Status)
		assert.Equal(t, o1verify.AcceptanceNotAccepted, res.FullAcceptance, "the other origins are not established")
		exportRun(t, "observed", run, o1verify.AcceptanceAccepted)

		unpinned := run.load(t)
		unpinned.sendPolicies = nil
		assert.Equal(t, o1verify.ReasonSendPolicyNotPinned, claimOf(t, unpinned.verify(), o1verify.ClaimObservationResponse).Reason)
		unpinned = run.load(t)
		unpinned.realizations = nil
		assert.Equal(t, o1verify.ReasonRealizationNotPinned, claimOf(t, unpinned.verify(), o1verify.ClaimObservationResponse).Reason)
	})
	t.Run("a guest that states another observation than the provider answered is not established", func(t *testing.T) {
		run := runObserved(t, host, pin, wasm, providerAnswer("drifted"), "prod-vcn")
		res := run.load(t).verify()
		require.Empty(t, res.Problems, problems(res))
		assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance, "the evaluation of what was stated holds")
		assert.Equal(t, o1verify.ReasonStateMismatch, claimOf(t, res, o1verify.ClaimObservationResponse).Reason)
		exportRun(t, "observed-foreign", run, o1verify.AcceptanceAccepted)
	})
	t.Run("a repeated key in the provider's answer is not established", func(t *testing.T) {
		body := strings.Replace(providerAnswer("prod-vcn"), `"dnsLabel"`, `"displayName":"other","dnsLabel"`, 1)
		run := runObserved(t, host, pin, wasm, body, "prod-vcn")
		assert.Equal(t, o1verify.ReasonDuplicateKey, claimOf(t, run.load(t).verify(), o1verify.ClaimObservationResponse).Reason)
	})
}
