// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

// The real Oracle module through the real send boundary: the module's committed wasm in the representation the relay
// compiles, its own project.yaml as the grant, the pinned provider schema bodies, the operator's send policy that retains
// the provider's answer, and the independent verifier. The provider is a stub; no key and no network are used. The test
// runs in the cross-repository gate (scripts/o1_int04_acceptance.sh), which fails if it is skipped.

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
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/wasmcanon"
)

const oracleModuleEnv = "CIC_ORACLE_MODULE"

const oracleAnswer = `{"id":"` + sendRes + `","compartmentId":"ocid1.compartment.oc1..aaaa","displayName":"prod-vcn",` +
	`"dnsLabel":"prod","cidrBlocks":["10.0.0.0/16"],"lifecycleState":"AVAILABLE"}`

// observeOracle runs one observe step of the real module, asking for the resource.
func observeOracle(t *testing.T, resource string) (*e2eRun, *stubDoer, *stubSigner, *cabinet.SetResponse, error) {
	t.Helper()
	sg := &stubSigner{sig: "RAW-SIGNATURE-b64"}
	run, doer, resp, err := observeOracleWith(t, resource, func(string) (signer, error) { return sg, nil }, false)
	return run, doer, sg, resp, err
}

// observeOracleWith runs the same step with the given signer, optionally under an observation-only send policy.
func observeOracleWith(t *testing.T, resource string, keys keyResolver, observationOnly bool) (*e2eRun, *stubDoer, *cabinet.SetResponse, error) {
	t.Helper()
	root := os.Getenv(oracleModuleEnv)
	if root == "" {
		t.Skip("SKIPPED: " + oracleModuleEnv + " is not set")
	}
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join(root, "module", "module.wasm"))
	require.NoError(t, err)
	manifest, err := os.ReadFile(filepath.Join(root, "project.yaml"))
	require.NoError(t, err)
	executed, err := wasmcanon.Canonicalize(raw)
	require.NoError(t, err)
	t.Logf("module raw %s executed %s", wasmcanon.Digest(raw), wasmcanon.Digest(executed))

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

	policy := hostsign.Policy{
		Hosts:      []string{sendHost},
		Operations: map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}},
		Bindings:   map[string]string{sendRes: sendBind},
		Limits:     hostsign.Limits{TimeoutMS: 5000, MaxRequestBytes: 4096, MaxResponseBytes: 65536},
	}
	policy.ObservationOnly = observationOnly
	sendCfg, err := loadSendConfigForTest(policy)
	require.NoError(t, err)
	doer := &stubDoer{resp: okResponse(200, oracleAnswer, map[string]string{"etag": "e1", "opc-request-id": "r1"})}
	admitRealization(t, sendHost, "/20160918")
	reg := newCICFlowRegistry(keys, doer)
	reg.configureSend(sendCfg)

	profileDoc := profileJSON(t, func(p map[string]any) {
		ref := func(id, d string) map[string]any { return map[string]any{"id": id, "digest": d} }
		ops := p["operations"].([]any)
		ops[0].(map[string]any)["request_schema"] = ref("cic:provider:describe-request", digests["describe-request"])
		ops[0].(map[string]any)["response_schema"] = ref("cic:provider:module-manifest", digests["module-manifest"])
		ops[1].(map[string]any)["request_schema"] = ref("cic:provider:observe-request", digests["observe-request"])
		ops[1].(map[string]any)["response_schema"] = ref("cic:provider:observation", digests["observation"])
	})
	profile, err := cabinet.ParseProfile(profileDoc)
	require.NoError(t, err)
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "oracle-cloud", Version: "0.1.0"}, "wasm", nil, nil, executed)
	require.NoError(t, err)
	envDigest := d64("12")
	require.NoError(t, reg.stageVerified(mod.ID(), manifest, mod.Checksum(), envDigest))
	reg.commitGrant(mod.ID(), mod.Checksum())
	binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(profileDoc), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(profileDoc)}, []string{"observe"})
	require.NoError(t, err)

	ids := newIdentityRegistry()
	ids.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, manifest, envDigest, binding))
	src := newTraceSource(ids, "prod", nil)
	run := &e2eRun{dir: t.TempDir(), rec: newE2EKey(t)}
	sink := src.traceSink(run.dir, &recorderKey{priv: run.rec.priv, spki: run.rec.spki, id: run.rec.id}, logrus.New())
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 60, HostSetupFn: makeCICFlowHostSetupFn(reg), InstanceBinding: reg.bindingFor},
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest),
		cabinet.WithTraceV2(src, func(c context.Context, a *cabinet.ProofArtifactV2) error { run.art = a; return sink(c, a) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	}).SetModuleProfile(mod.ID(), binding)

	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.oracle", Steps: []string{mod.ID() + ".observe(input) -> observed"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	input := observeInput(t)
	input["kind"] = "cic:network:vcn"
	b := input["binding"].(map[string]any)
	b["host"], b["base_path"], b["resource_id"], b["binding_digest"] = sendHost, "/20160918", resource, sendBind
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	resp, runErr := svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: input})
	require.NotNil(t, run.art, "the run is recorded: %v", runErr)
	run.chain = run.art.ChainHash
	return run, doer, resp, runErr
}

func TestRealOracleModule_ObserveThroughTheSendBoundary(t *testing.T) {
	run, doer, sg, resp, err := observeOracle(t, sendRes)
	require.NoError(t, err)
	require.NotNil(t, doer.gotReq, "the host sent the module's request")
	assert.Equal(t, "GET", doer.gotReq.Method)
	assert.Equal(t, sendHost, doer.gotReq.URL.Host)
	assert.Equal(t, "/20160918/vcns/"+sendRes, doer.gotReq.URL.Path)
	assert.Contains(t, doer.gotReq.Header.Get("authorization"), `signature="RAW-SIGNATURE-b64"`)
	assert.Contains(t, string(sg.gotData), "(request-target): get /20160918/vcns/"+sendRes)

	// the module answers with a providerResult: the observation is its result member, the provider's document the state
	answer := providerResultOf(t, resp)
	assert.Equal(t, "ok", answer.Status)
	assert.JSONEq(t, oracleAnswer, string(answer.Result.State))

	// the host's record names the request, and the exact answer is retained under its digest
	in := run.load(t)
	st := run.art.Steps[0]
	recs := in.interactions[st.References.HostInteractions.Digest]
	require.Len(t, recs, 1)
	assert.Equal(t, "allowed", recs[0]["decision"])
	assert.Equal(t, "GET", recs[0]["method"])
	digest, _ := recs[0]["response_body_sha256"].(string)
	assert.Equal(t, evidencestore.Digest([]byte(oracleAnswer)), digest)
	store, err := evidencestore.Open(filepath.Join(run.dir, evidenceObjectsDir))
	require.NoError(t, err)
	kept, err := store.Get(digest)
	require.NoError(t, err)
	assert.Equal(t, oracleAnswer, string(kept))

	res := in.verify()
	assert.Empty(t, res.Problems)
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict)
	assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
}

// providerResultOf is the module's answer to the step.
func providerResultOf(t *testing.T, resp *cabinet.SetResponse) (r struct {
	Status string `json:"status"`
	Result struct {
		State json.RawMessage `json:"state"`
	} `json:"result"`
	Error struct {
		Class   string `json:"class"`
		Message string `json:"message"`
	} `json:"error"`
}) {
	t.Helper()
	require.NotNil(t, resp)
	out, err := json.Marshal(resp.Results["observed"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(out, &r))
	return r
}

// A resource the operator did not bind is not read: the host denies the module's request before anything is signed. The
// module reports that as a domain error inside a successful step: the step's outcome does not say that a read happened,
// the answer's status and the host's record do.
func TestRealOracleModule_AnUnboundResourceIsNotRead(t *testing.T) {
	run, doer, sg, resp, err := observeOracle(t, "ocid1.vcn.oc1.eu-frankfurt-1.bbbb")
	require.NoError(t, err)
	assert.Nil(t, doer.gotReq, "nothing was sent")
	assert.Nil(t, sg.gotData, "nothing was signed")
	answer := providerResultOf(t, resp)
	assert.Equal(t, "error", answer.Status)
	assert.Equal(t, "send denied: POLICY_TARGET", answer.Error.Message)
	st := run.art.Steps[0]
	assert.Equal(t, cabinet.ExecutionSucceeded, st.Outcome.Execution)
	in := run.load(t)
	recs := in.interactions[st.References.HostInteractions.Digest]
	require.Len(t, recs, 1)
	assert.Equal(t, "denied", recs[0]["decision"])
	assert.Equal(t, "POLICY_TARGET", recs[0]["code"])
	assert.Empty(t, in.verify().Problems, "the refusal is evidence, and it verifies")
	_, err = os.Stat(filepath.Join(run.dir, evidenceObjectsDir))
	assert.True(t, os.IsNotExist(err), "there is no answer to retain")
}
