package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/o1verify"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero/api"
)

// The step authority regressions: what leaves the host is what the step of an authenticated caller was authorized to do.
// Every refusal is measured at the signer and at the transport: nothing is signed and nothing is sent. The send policy of
// these runs allows DELETE for the destroy operation, so the policy alone would let it pass.

func TestStepAuthority_AnObserveStepCannotSendAWrite(t *testing.T) {
	for name, c := range map[string]struct{ method, intent, code string }{
		"a delete under the intent destroy": {"DELETE", "destroy", hostsign.CodeStepOperation},
		"a delete under the step's intent":  {"DELETE", "observe", hostsign.CodeStepEffect},
		"a read under another intent":       {"GET", "destroy", hostsign.CodeStepOperation},
	} {
		t.Run(name, func(t *testing.T) {
			run, doer, sg, err := trySendE2E(t, sendHost, c.method, c.intent, true)
			require.NoError(t, err, "the guest is answered with a denial")
			assert.Nil(t, doer.gotReq, "nothing was sent")
			assert.Nil(t, sg.gotData, "nothing was signed")
			require.NotNil(t, run.art)
			in := run.load(t)
			recs := in.interactions[run.art.Steps[0].References.HostInteractions.Digest]
			require.Len(t, recs, 1)
			assert.Equal(t, "denied", recs[0]["decision"])
			assert.Equal(t, c.code, recs[0]["code"])
			res := in.verify()
			assert.Empty(t, res.Problems, "the refusal is evidence")
			assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict)
		})
	}
}

func TestStepAuthority_AnUnauthenticatedCallerCausesNoProviderEffect(t *testing.T) {
	for name, c := range map[string]struct{ method, intent string }{"a read": {"GET", "observe"}, "a delete": {"DELETE", "destroy"}} {
		t.Run(name, func(t *testing.T) {
			run, doer, sg, err := trySendE2E(t, sendHost, c.method, c.intent, false)
			assert.True(t, cabinet.IsUnauthorized(err), "got %v", err)
			assert.Nil(t, doer.gotReq, "nothing was sent")
			assert.Nil(t, sg.gotData, "nothing was signed")
			if run.art != nil {
				assert.NotEqual(t, o1verify.AcceptanceAccepted, run.load(t).verify().Acceptance)
			}
		})
	}
}

// A real guest of a verified module, run outside an authorized step, gets nothing through any cic-flow call; sign and
// actuate get nothing even inside one.
func TestStepAuthority_SignAndActuateReachNothing(t *testing.T) {
	sg, doer := &stubSigner{sig: "RAW-SIGNATURE-b64"}, &stubDoer{resp: okResponse(200, "{}", nil)}
	deps := cicFlowDeps{sign: sg, doer: doer, egress: egressPolicy{{Host: "api.example.com"}}}
	ctx := hostsign.WithStepAuthority(context.Background(), hostsign.StepAuthority{Operation: "destroy", Effect: hostsign.EffectExternalWrite, HostBoundary: hostsign.BoundarySignSend})
	for name, c := range map[string]struct {
		fn  func(cicFlowDeps) func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32
		req map[string]any
	}{
		"sign":    {makeSignFn, map[string]any{"data_base64": "aGk="}},
		"actuate": {makeActuateFn, map[string]any{"method": "DELETE", "url": "https://api.example.com/x"}},
	} {
		t.Run(name, func(t *testing.T) {
			mod := newMod(1 << 16)
			n := putJSON(mod, 0, c.req)
			out := unbound(name, c.fn(deps))(ctx, mod, 0, n, 1<<15, 1<<14)
			require.Positive(t, out)
			assert.Contains(t, string(mod.mem.buf[1<<15:(1<<15)+uint32(out)]), "refused")
			assert.Nil(t, doer.gotReq, "nothing was sent")
			assert.Nil(t, sg.gotData, "nothing was signed")
		})
	}
}

func TestStepAuthority_GitNeedsTheEffectOfItsCall(t *testing.T) {
	read := hostsign.StepAuthority{Operation: "observe", Effect: hostsign.EffectExternalRead}
	write := hostsign.StepAuthority{Operation: "apply", Effect: hostsign.EffectExternalWrite}
	local := hostsign.StepAuthority{Operation: "plan", Effect: hostsign.EffectLocal}
	for _, op := range []string{"clone", "fetch", "checkout", "commit", "status", "push"} {
		reads := op == "clone" || op == "fetch" || op == "status"
		assert.False(t, stepAllowsGit(hostsign.StepAuthority{}, op), "%s without an authorized step", op)
		assert.False(t, stepAllowsGit(local, op), "%s under a local step", op)
		assert.Equal(t, reads, stepAllowsGit(read, op), "%s under a read step", op)
		assert.True(t, stepAllowsGit(write, op), "%s under a write step", op)
	}
}

// The same through the HTTP API: /set without a token is refused for a provider workflow before anything is signed or sent;
// with the token the same call goes out.
func TestStepAuthority_SetWithoutATokenCausesNoProviderEffect(t *testing.T) {
	run, doer, sg, err := trySendE2E(t, sendHost, "GET", "observe", false)
	require.True(t, cabinet.IsUnauthorized(err), "got %v", err)
	logger := logrus.New()
	logger.SetOutput(new(bytes.Buffer))
	mux := newMux(&relayServer{api: run.svc, config: &config{MaxJSONInputSize: 1 << 20}, logger: logger, apiToken: testAPIToken})
	body, err := json.Marshal(cabinet.SetPayload{WorkflowID: run.wfID, SourceDigest: "git:abc", Payload: observeInput(t)})
	require.NoError(t, err)
	post := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/set", bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := post("")
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	assert.Nil(t, doer.gotReq, "nothing was sent")
	assert.Nil(t, sg.gotData, "nothing was signed")
	w = post(testAPIToken)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotNil(t, doer.gotReq, "the authenticated caller's read goes out")
	assert.Equal(t, "GET", doer.gotReq.Method)
}

// The native http capability sends to an external system and binds no step effect: an unauthenticated caller never reaches it.
func TestStepAuthority_TheHTTPCapabilityIsProtected(t *testing.T) {
	assert.Contains(t, protectedModuleIDs, "http@1.0")
}

// A module that is granted git.fetch, run as the observe step of an authenticated caller through the production wiring and
// recorder: the call is the effect the step may have, and it still reaches nothing.
const gitStepModuleYAML = `
abi:
  imports:
    - module: git
      functions: [fetch]
capability_manifest:
  git:
    - repo: r
      ops: [fetch]
      remotes: [origin]
`

func TestStepAuthority_AGitCallOfAnAuthorizedStepReachesNothing(t *testing.T) {
	ctx := context.Background()
	var digests map[string]string
	require.NoError(t, json.Unmarshal(readProviderFile(t, "digests.json"), &digests))
	cfgDoc, _ := json.Marshal(map[string]any{"kind": "AbiOperatorConfig", "version": 1,
		"limits": map[string]int{"max_request_bytes": 1048576, "max_response_bytes": 1048576, "timeout_ms": 60000},
		"schemas": []map[string]string{
			{"id": "cic:provider:describe-request", "digest": digests["describe-request"], "body_file": "describe-request.json"},
			{"id": "cic:provider:module-manifest", "digest": digests["module-manifest"], "body_file": "module-manifest.json"},
			{"id": "cic:provider:observe-request", "digest": digests["observe-request"], "body_file": "observe-request.json"},
			{"id": "cic:provider:observation", "digest": digests["observation"], "body_file": "observation.json"}}})
	var err error
	profileOperator, err = parseProfileOperatorConfig(cfgDoc, providerSchemaDir)
	require.NoError(t, err)
	t.Cleanup(func() { profileOperator = nil })
	sg, doer := &stubSigner{sig: "S"}, &stubDoer{resp: okResponse(200, `{}`, nil)}
	reg := sendRegistry(t, sg, doer)
	raw := profileJSON(t, func(p map[string]any) {
		ops := p["operations"].([]any)
		ref := func(id, d string) map[string]any { return map[string]any{"id": id, "digest": d} }
		ops[0].(map[string]any)["request_schema"] = ref("cic:provider:describe-request", digests["describe-request"])
		ops[0].(map[string]any)["response_schema"] = ref("cic:provider:module-manifest", digests["module-manifest"])
		ops[1].(map[string]any)["request_schema"] = ref("cic:provider:observe-request", digests["observe-request"])
		ops[1].(map[string]any)["response_schema"] = ref("cic:provider:observation", digests["observation"])
	})
	profile, err := cabinet.ParseProfile(raw)
	require.NoError(t, err)
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "e2e.gitobserve", Version: "1.0"}, "wasm", nil, nil,
		callingGuestWasm("git", "fetch", `{"repo_id":"r","remote":"origin"}`, `{"data":`+strings.TrimSpace(string(readProviderFile(t, "sample-observation.json")))+`,"error":null}`))
	require.NoError(t, err)
	envDigest := d64("12")
	require.NoError(t, reg.stageVerified(mod.ID(), []byte(gitStepModuleYAML), mod.Checksum(), envDigest))
	reg.commitGrant(mod.ID(), mod.Checksum())
	binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(raw), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(raw)}, []string{"observe"})
	require.NoError(t, err)
	ids := newIdentityRegistry()
	ids.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, []byte("manifest"), envDigest, binding))
	src := newTraceSource(ids, "prod", nil)
	run := &e2eRun{dir: t.TempDir(), rec: newE2EKey(t)}
	rk := &recorderKey{priv: run.rec.priv, spki: run.rec.spki, id: run.rec.id}
	sink := src.traceSink(run.dir, rk, logrus.New())
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	git := &countingGit{}
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5, HostSetupFn: productionHostSetup(git, reg, nil), InstanceBinding: reg.bindingFor},
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest), cabinet.WithProtectedModules(protectedModuleIDs...),
		cabinet.WithTraceV2(src, func(c context.Context, a *cabinet.ProofArtifactV2) error { run.art = a; return sink(c, a) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	}).SetModuleProfile(mod.ID(), binding)
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.git", Steps: []string{mod.ID() + ".observe(input)"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	_, err = svc.Setx(cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService}),
		&cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: observeInput(t)})
	require.NoError(t, err)
	run.chain = run.art.ChainHash
	assert.Empty(t, git.n, "the call of the authorized step reached no repository")
	assert.Zero(t, run.art.Steps[0].References.HostInteractions.Count)
	res := run.load(t).verify()
	assert.Empty(t, res.Problems)
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, "the evidence of no effect is complete")
}
