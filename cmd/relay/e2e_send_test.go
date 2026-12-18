package main

// O-1 end to end with a REAL guest-initiated send (INT-14): a WASM guest that imports cic-flow.send and calls it is executed
// through the real cabinet; the host function resolves the guest's authenticated capability, the host boundary enforces the
// operator's policy and the realization context, signs and sends (the HTTP transport is a stub: no network), and the
// interaction lands in the step's own list. The same run is persisted, attested and verified independently with a non-empty
// host-interaction list.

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
	"centralrelay/pkg/o1verify"
)

// sendGuestWasm is a guest with the cic ABI that, on Call, sends `request` through cic-flow.send (request at memory 0, the
// answer into a buffer at 8192) and returns the fixed document `response` stored at 4096.
func sendGuestWasm(request, response string) []byte {
	return callingGuestWasm("cic-flow", "send", request, response)
}

// callingGuestWasm is a guest whose Call hands the fixed request to one host function and then answers with the fixed
// response, whatever the host said.
func callingGuestWasm(hostModule, hostFn, request, response string) []byte {
	code := func(body ...byte) []byte { return append(uleb(len(body)), body...) }
	callBody := []byte{0x00}
	for _, v := range []int{0, len(request), 8192, 4096} {
		callBody = append(callBody, 0x41)
		callBody = append(callBody, sleb(v)...)
	}
	callBody = append(callBody, 0x10, 0x00, 0x1a, 0x42) // call send; drop its result; i64.const packed
	callBody = append(callBody, sleb(len(response)<<32|4096)...)
	callBody = append(callBody, 0x0b)
	imp := append(append(name(hostModule), name(hostFn)...), 0x00, 3) // func import of type 3
	m := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	m = append(m, section(1, vec(
		[]byte{0x60, 1, 0x7e, 1, 0x7e}, []byte{0x60, 2, 0x7e, 0x7e, 0},
		[]byte{0x60, 6, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 1, 0x7e}, []byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f}))...)
	m = append(m, section(2, vec(imp))...)
	m = append(m, section(3, []byte{3, 0, 1, 2})...)
	m = append(m, section(5, []byte{1, 0x00, 0x01})...)
	m = append(m, section(7, vec(append(name("memory"), 0x02, 0), append(name("allocate"), 0x00, 1), append(name("deallocate"), 0x00, 2), append(name("Call"), 0x00, 3)))...)
	m = append(m, section(10, vec(code(append(append([]byte{0x00, 0x42}, sleb(16384)...), 0x0b)...), code(0x00, 0x0b), code(callBody...)))...)
	seg := func(off int, data string) []byte {
		return append(append(append([]byte{0x00, 0x41}, sleb(off)...), 0x0b), append(uleb(len(data)), data...)...)
	}
	m = append(m, section(11, vec(seg(0, request), seg(4096, response)))...)
	return m
}

const sendE2EModuleYAML = sendModuleYAML

// runSendE2E runs one observe step whose guest sends through the real host boundary. realizationHost is the host the operator's
// realization context names (the request addresses sendHost).
func runSendE2E(t *testing.T, realizationHost string) (*e2eRun, *stubDoer, *stubSigner) {
	t.Helper()
	run, doer, sg, err := trySendE2E(t, realizationHost, "GET", "observe", true)
	require.NoError(t, err)
	require.NotNil(t, run.art)
	run.chain = run.art.ChainHash
	return run, doer, sg
}

// trySendE2E runs the observe step with a guest that asks for method under the intent operation, with or without an
// authenticated caller, and returns what the run answered.
func trySendE2E(t *testing.T, realizationHost, method, intent string, authenticated bool) (*e2eRun, *stubDoer, *stubSigner, error) {
	t.Helper()
	return trySendE2EWith(t, realizationHost, method, intent, authenticated, sendSetup{})
}

// sendSetup varies what is around the send: other steps of the workflow, the service's options and how recording fails.
type sendSetup struct {
	after    []*cabinet.ModuleDescriptor // native steps with function "echo" after the provider step
	options  []cabinet.CabinetOption
	noV2     bool
	sinkErr  error
	source   func(cabinet.TraceV2Source) cabinet.TraceV2Source
	response string // the guest's answer instead of the real observation
}

// trySendE2EWith is trySendE2E under a setup.
func trySendE2EWith(t *testing.T, realizationHost, method, intent string, authenticated bool, setup sendSetup) (*e2eRun, *stubDoer, *stubSigner, error) {
	t.Helper()
	ctx := context.Background()
	// the REAL provider payload schemas, admitted through the real operator-configuration path: each body's sha256 must be the
	// digest the profile pins, and the guest's answer is the module's real observe answer
	var digests map[string]string
	require.NoError(t, json.Unmarshal(readProviderFile(t, "digests.json"), &digests))
	cfgDoc, err := json.Marshal(map[string]any{"kind": "AbiOperatorConfig", "version": 1,
		"limits": map[string]int{"max_request_bytes": 1048576, "max_response_bytes": 1048576, "timeout_ms": 60000},
		"schemas": []map[string]string{
			{"id": "cic:provider:describe-request", "digest": digests["describe-request"], "body_file": "describe-request.json"},
			{"id": "cic:provider:module-manifest", "digest": digests["module-manifest"], "body_file": "module-manifest.json"},
			{"id": "cic:provider:observe-request", "digest": digests["observe-request"], "body_file": "observe-request.json"},
			{"id": "cic:provider:observation", "digest": digests["observation"], "body_file": "observation.json"}}})
	require.NoError(t, err)
	profileOperator, err = parseProfileOperatorConfig(cfgDoc, providerSchemaDir)
	require.NoError(t, err)
	t.Cleanup(func() { profileOperator = nil })

	sg, doer := &stubSigner{sig: "RAW-SIGNATURE-b64"}, &stubDoer{resp: okResponse(200, `{"id":"x"}`, map[string]string{"etag": "e1"})}
	reg := sendRegistry(t, sg, doer) // admits the realization context for sendHost
	if realizationHost != sendHost {
		admitRealization(t, realizationHost, "/20160918")
	}

	reqDoc, err := json.Marshal(sendReq(method, intent))
	require.NoError(t, err)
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
	answer := setup.response
	if answer == "" {
		answer = `{"data":` + strings.TrimSpace(string(readProviderFile(t, "sample-observation.json"))) + `,"error":null}`
	}
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "e2e.send", Version: "1.0"}, "wasm", nil, nil, sendGuestWasm(string(reqDoc), answer))
	require.NoError(t, err)
	envDigest := d64("12")
	require.NoError(t, reg.stageVerified(mod.ID(), []byte(sendE2EModuleYAML), mod.Checksum(), envDigest))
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
	steps := []string{mod.ID() + ".observe(input)"}
	for _, m := range setup.after {
		mods.Put(m)
		steps = append(steps, m.ID()+".echo(input)")
	}
	options := []cabinet.CabinetOption{
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest), cabinet.WithProtectedModules(protectedModuleIDs...)}
	var source cabinet.TraceV2Source = src
	if setup.source != nil {
		source = setup.source(src)
	}
	if !setup.noV2 {
		options = append(options, cabinet.WithTraceV2(source, func(c context.Context, a *cabinet.ProofArtifactV2) error {
			run.art = a
			if setup.sinkErr != nil {
				return setup.sinkErr
			}
			return sink(c, a)
		}))
	}
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5, HostSetupFn: makeCICFlowHostSetupFn(reg), InstanceBinding: reg.bindingFor},
		append(options, setup.options...)...)
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	}).SetModuleProfile(mod.ID(), binding)

	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.send", Steps: steps}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	run.svc, run.wfID = svc, wf.ID()
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	if !authenticated {
		callCtx = ctx
	}
	_, err = svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: observeInput(t)})
	if run.art != nil {
		run.chain = run.art.ChainHash
	}
	return run, doer, sg, err
}

// observeInput is the real observe-request sample as the step's input.
func observeInput(t *testing.T) map[string]any {
	var m map[string]any
	require.NoError(t, json.Unmarshal(readProviderFile(t, "sample-observe-request.json"), &m))
	return m
}

func TestO1E2E_GuestInitiatedSendWithANonEmptyInteractionList(t *testing.T) {
	run, doer, sg := runSendE2E(t, sendHost)

	// the guest's request really went out through the host boundary: signed by the host, sent by the host
	require.NotNil(t, doer.gotReq, "the host sent the guest's request")
	assert.Equal(t, "GET", doer.gotReq.Method)
	assert.Equal(t, sendHost, doer.gotReq.URL.Host)
	assert.Contains(t, doer.gotReq.Header.Get("authorization"), `signature="RAW-SIGNATURE-b64"`)
	assert.Contains(t, string(sg.gotData), "(request-target): get /20160918/vcns/"+sendRes)

	in := run.load(t)
	st := run.art.Steps[0]
	assert.Equal(t, 1, st.References.HostInteractions.Count, "the step's list holds the guest's send")
	recs := in.interactions[st.References.HostInteractions.Digest]
	require.Len(t, recs, 1)
	assert.Equal(t, "allowed", recs[0]["decision"])
	assert.Equal(t, sendHost, recs[0]["host"])

	res := in.verify()
	require.Empty(t, res.Problems)
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict)
	assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
	assert.Equal(t, o1verify.EvidencePersisted, res.Dimensions.Evidence)

	t.Run("the list is the referenced one: a dropped interaction does not verify", func(t *testing.T) {
		in := run.load(t)
		in.interactions[st.References.HostInteractions.Digest] = []map[string]any{}
		assert.NotEmpty(t, in.verify().Problems)
	})
	t.Run("the list is the referenced one: a forged interaction does not verify", func(t *testing.T) {
		in := run.load(t)
		forged := map[string]any{}
		for k, v := range in.interactions[st.References.HostInteractions.Digest][0] {
			forged[k] = v
		}
		forged["host"] = "evil.example.com"
		in.interactions[st.References.HostInteractions.Digest] = []map[string]any{forged}
		assert.Contains(t, problems(in.verify()), "HOST_INTERACTIONS_DIGEST_MISMATCH")
	})
}

// the realization context is enforced at the host boundary inside the integrated run: the guest addresses a host the operator's
// context does not name, nothing is signed or sent, and the DENIED interaction is part of the verified evidence
func TestO1E2E_AGuestRequestOutsideTheRealizationContextIsDeniedAndRecorded(t *testing.T) {
	run, doer, sg := runSendE2E(t, "iaas.eu-amsterdam-1.oraclecloud.com")
	assert.Nil(t, doer.gotReq, "nothing was sent")
	assert.Nil(t, sg.gotData, "nothing was signed")

	in := run.load(t)
	st := run.art.Steps[0]
	recs := in.interactions[st.References.HostInteractions.Digest]
	require.Len(t, recs, 1, "the denied call is recorded")
	assert.Equal(t, "denied", recs[0]["decision"])
	assert.Equal(t, "REALIZATION_MISMATCH", recs[0]["code"])
	res := in.verify()
	assert.Empty(t, res.Problems, "a denied interaction is evidence, and it verifies")
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict)

	// the artifact files really are on disk (the run is persisted)
	_, err := os.Stat(filepath.Join(run.dir, strings.TrimPrefix(run.chain, "sha256:")+".persistence.json"))
	assert.NoError(t, err)
}

// reactorGuestWasm is callingGuestWasm with an "_initialize" export. hostModule.hostFn is imported; it is called by the
// initialization if inInit, else never. Call answers with the fixed response.
func reactorGuestWasm(hostModule, hostFn, response string, inInit bool) []byte {
	code := func(body ...byte) []byte { return append(uleb(len(body)), body...) }
	initBody := []byte{0x00}
	if inInit {
		for _, v := range []int{0, 2, 8192, 4096} {
			initBody = append(initBody, 0x41)
			initBody = append(initBody, sleb(v)...)
		}
		initBody = append(initBody, 0x10, 0x00, 0x1a)
	}
	initBody = append(initBody, 0x0b)
	callBody := append([]byte{0x00, 0x42}, sleb(len(response)<<32|4096)...)
	callBody = append(callBody, 0x0b)
	imp := append(append(name(hostModule), name(hostFn)...), 0x00, 3)
	m := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	m = append(m, section(1, vec(
		[]byte{0x60, 1, 0x7e, 1, 0x7e}, []byte{0x60, 2, 0x7e, 0x7e, 0},
		[]byte{0x60, 6, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 1, 0x7e}, []byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f}, []byte{0x60, 0, 0}))...)
	m = append(m, section(2, vec(imp))...)
	m = append(m, section(3, []byte{4, 0, 1, 2, 4})...)
	m = append(m, section(5, []byte{1, 0x00, 0x01})...)
	m = append(m, section(7, vec(append(name("memory"), 0x02, 0), append(name("allocate"), 0x00, 1), append(name("deallocate"), 0x00, 2),
		append(name("Call"), 0x00, 3), append(name("_initialize"), 0x00, 4)))...)
	m = append(m, section(10, vec(code(append(append([]byte{0x00, 0x42}, sleb(16384)...), 0x0b)...), code(0x00, 0x0b), code(callBody...), code(initBody...)))...)
	seg := func(off int, data string) []byte {
		return append(append(append([]byte{0x00, 0x41}, sleb(off)...), 0x0b), append(uleb(len(data)), data...)...)
	}
	return append(m, section(11, vec(seg(0, "{}"), seg(4096, response)))...)
}
