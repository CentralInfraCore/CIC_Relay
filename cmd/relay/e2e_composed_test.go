package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/wasmcanon"
)

// The composed step input with the real parts: the pinned Oracle module reads the object through the host's send
// boundary, the real binding module and the real evaluator decide on an input the host composed from that answer and the
// workflow input, and the verifier composes it again. The provider is a stub; no key, no cloud and no network are used.
// The step that reads the workflow input whole runs the reference module: neither of the other two accepts the whole
// input. It runs where both CIC_ENGINE_BIN and CIC_ORACLE_MODULE are given, and is skipped elsewhere.

// eitherValidator judges a payload by the operator's real schemas, and by the test fixtures for the stand-in profiles.
type eitherValidator struct{ real, fixture *profileOperatorConfig }

func (v eitherValidator) ValidatePayload(id, digest string, payload []byte) error {
	for _, c := range []*profileOperatorConfig{v.real, v.fixture} {
		if s, ok := c.Bodies[[2]string{id, digest}]; ok {
			return s.Validate(payload)
		}
	}
	return errors.Join(cabinet.ErrSchemaUnavailable, errors.New(id))
}

// buildReferenceModule compiles the reference module as its documentation says.
func buildReferenceModule(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "reference.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, "../cic-reference-module")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	log, err := cmd.CombinedOutput()
	require.NoError(t, err, string(log))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	if root := os.Getenv(wp4ExportEnv); root != "" {
		require.NoError(t, os.MkdirAll(root, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "reference-module.sha256"), []byte(boundrecord.Digest(raw)), 0o644))
	}
	return raw
}

// composedProvider is what the stub provider answers for the bound object.
func composedProvider(displayName string) string {
	return `{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","displayName":"` + displayName + `","dnsLabel":"prod","cidrBlocks":["10.0.0.0/16"],"lifecycleState":"AVAILABLE"}`
}

const (
	composedObserve = "oracle-cloud@0.1.0.observe({binding=input.binding, kind=input.observed_kind}) -> observed"
	composedBind    = "e2e.bind@1.0.bind({evidence_b64=input.evidence_b64, object_projection_b64=input.object_projection_b64, observation_b64=observed.result#b64, observed_kind=input.observed_kind, receipt_b64=input.receipt_b64, registry_commit=input.registry_commit, requested_resource_id=input.requested_resource_id, schema_b64=input.schema_b64, scope_id=input.scope_id, verifiers=input.verifiers})"
	composedRead    = "cic.reference@1.0.accept(input) -> accepted"
)

// bindingRelease is the signed synthetic registry release of the binding schema, with the policy that admits it, from the
// independent reference vectors. Its keys no longer exist and it admits nothing real.
func bindingRelease(t *testing.T) (file, policy []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/registryrelease/testdata/vectors.json")
	require.NoError(t, err)
	var d struct {
		Vectors []struct{ Name, File, Policy string }
	}
	require.NoError(t, json.Unmarshal(raw, &d))
	for _, v := range d.Vectors {
		if v.Name == "an accepted release of the binding schema" {
			return []byte(v.File), []byte(v.Policy)
		}
	}
	t.Fatal("no release vector of the binding schema")
	return nil, nil
}

// e2eMaterial is the signed materialisation inputs of the binding, and the operator's bundle that authorises the signer.
type e2eMaterial struct {
	supplied o1verify.Materialization
	bundle   []byte
	forms    materialization.Implementation
	products map[string]string
}

// bindingMaterial is the independent reference case of the binding release: the object, the receipt and the evidence the
// run is bound with were written without Forms, and the verifier recomputes them with Forms.
func bindingMaterial(t *testing.T) *e2eMaterial {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms   materialization.Implementation
		Bundle  string
		Binding struct{ Manifest, Signature, Document, Projection, Receipt, Evidence string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	c := v.Binding
	return &e2eMaterial{supplied: o1verify.Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)},
		bundle: []byte(v.Bundle), forms: v.Forms,
		products: map[string]string{"object_projection_b64": c.Projection, "receipt_b64": c.Receipt, "evidence_b64": c.Evidence}}
}

// mappedBind is the binding step of a run whose object reaches the provider through a correspondence.
var mappedBind = strings.Replace(composedBind, "bind({", "bind({correspondence_b64=input.correspondence_b64, ", 1)

// networkMaterial is the mapped reference case: a network object in the schema's own names, with the signed manifest that
// names the correspondence it is observed through.
func networkMaterial(t *testing.T) (m *e2eMaterial, schema, correspondence []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms   materialization.Implementation
		Bundle  string
		Network struct{ Schema, Correspondence, Manifest, Signature, Document, Projection, Receipt, Evidence string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	c := v.Network
	return &e2eMaterial{supplied: o1verify.Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)},
		bundle: []byte(v.Bundle), forms: v.Forms,
		products: map[string]string{"object_projection_b64": c.Projection, "receipt_b64": c.Receipt, "evidence_b64": c.Evidence}}, []byte(c.Schema), []byte(c.Correspondence)
}

// mappedInput is the workflow input of the mapped case.
func mappedInput(t *testing.T) map[string]any {
	t.Helper()
	m, schema, correspondence := networkMaterial(t)
	input := composedInput(t, schema)
	for member, text := range m.products {
		input[member] = base64.StdEncoding.EncodeToString([]byte(text))
	}
	input["correspondence_b64"] = base64.StdEncoding.EncodeToString(correspondence)
	return input
}

// approvedMaterial is the binding case under a version 2 manifest: the same object, with the whole workflow input of the
// composed run approved, written without this package, and no correspondence.
func approvedMaterial(t *testing.T) *e2eMaterial {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Approved struct{ Manifest, Signature, Document string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	m := bindingMaterial(t)
	m.supplied = o1verify.Materialization{Manifest: []byte(v.Approved.Manifest), Signature: []byte(v.Approved.Signature), Document: []byte(v.Approved.Document)}
	return m
}

// composedInput is the workflow input: everything the binding needs except the observation, with schema as the schema.
func composedInput(t *testing.T, schema []byte) map[string]any {
	t.Helper()
	input := bindInput("prod-vcn")
	input["schema_b64"] = base64.StdEncoding.EncodeToString(schema)
	for member, text := range bindingMaterial(t).products {
		input[member] = base64.StdEncoding.EncodeToString([]byte(text))
	}
	delete(input, "observation_b64")
	b := observeInput(t)["binding"].(map[string]any)
	b["host"], b["base_path"], b["resource_id"], b["binding_digest"] = sendHost, "/20160918", bindVCN, sendBind
	input["binding"] = b
	return input
}

// runComposed runs the three steps over the binding schema; the provider answers with body.
func runComposed(t *testing.T, root string, host *evalhost.Host, pin string, wasm []byte, body string, schema []byte) (*e2eRun, *cabinet.SetResponse, error) {
	t.Helper()
	return runSteps(t, root, host, pin, wasm, body, composedBind, composedInput(t, schema))
}

// runSteps runs the whole-input reading, the observation and the binding step bind over payload.
func runSteps(t *testing.T, root string, host *evalhost.Host, pin string, wasm []byte, body, bind string, payload map[string]any) (*e2eRun, *cabinet.SetResponse, error) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join(root, "module", "module.wasm"))
	require.NoError(t, err)
	manifest, err := os.ReadFile(filepath.Join(root, "project.yaml"))
	require.NoError(t, err)
	executed, err := wasmcanon.Canonicalize(raw)
	require.NoError(t, err)
	t.Logf("oracle module raw %s executed %s", wasmcanon.Digest(raw), wasmcanon.Digest(executed))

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
	real, err := parseProfileOperatorConfig(cfgDoc, providerSchemaDir)
	require.NoError(t, err)
	fixture := profileFixtureOperator()
	profileOperator = real
	a, err := realization.Admit([]byte(bindContext), realization.Digest([]byte(bindContext)))
	require.NoError(t, err)
	admittedRealization = a
	t.Cleanup(func() { profileOperator, admittedRealization = nil, nil })

	policy := hostsign.Policy{
		Hosts:      []string{sendHost},
		Operations: map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}},
		Bindings:   map[string]string{bindVCN: sendBind},
		Limits:     hostsign.Limits{TimeoutMS: 5000, MaxRequestBytes: 4096, MaxResponseBytes: 65536},
	}
	sendCfg, err := loadSendConfigForTest(policy)
	require.NoError(t, err)
	doer := &stubDoer{resp: okResponse(200, body, map[string]string{"etag": "e1", "opc-request-id": "r1"})}
	reg := newCICFlowRegistry(func(string) (signer, error) { return &stubSigner{sig: "RAW-SIGNATURE-b64"}, nil }, doer)
	reg.configureSend(sendCfg)

	ids := newIdentityRegistry()
	mods := cabinet.NewMemModuleStore()
	bindings := map[string]*cabinet.ModuleProfileBinding{}
	load := func(name, version, operation, envDigest string, guest, man []byte, mutate func(map[string]any)) (*cabinet.ModuleDescriptor, string) {
		doc := profileJSON(t, mutate)
		profile, err := cabinet.ParseProfile(doc)
		require.NoError(t, err)
		mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: name, Version: version}, "wasm", nil, nil, guest)
		require.NoError(t, err)
		binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(doc), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(doc)}, []string{operation})
		require.NoError(t, err)
		ids.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, man, envDigest, binding))
		mods.Put(mod)
		bindings[mod.ID()] = binding
		return mod, cabinet.ProfileDigest(doc)
	}
	load("cic.reference", "1.0", "accept", d64("56"), buildReferenceModule(t), []byte("manifest"), func(p map[string]any) {
		describe := p["operations"].([]any)[0].(map[string]any)
		describe["name"] = "accept"
		p["operations"], p["required_host_capabilities"] = []any{describe}, []any{}
		reactorProfile(p)
	})
	oracle, _ := load("oracle-cloud", "0.1.0", "observe", d64("12"), executed, manifest, func(p map[string]any) {
		ref := func(id, d string) map[string]any { return map[string]any{"id": id, "digest": d} }
		observe := p["operations"].([]any)[1].(map[string]any)
		observe["request_schema"] = ref("cic:provider:observe-request", digests["observe-request"])
		observe["response_schema"] = ref("cic:provider:observation", digests["observation"])
		p["operations"] = []any{observe}
	})
	require.NoError(t, reg.stageVerified(oracle.ID(), manifest, oracle.Checksum(), d64("12")))
	reg.commitGrant(oracle.ID(), oracle.Checksum())
	_, binderProfile := load("e2e.bind", "1.0", "bind", d64("34"), wasm, []byte("manifest"), func(p map[string]any) {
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
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 60, HostSetupFn: productionHostSetup(&stubGitOps{}, reg, host), InstanceBinding: reg.bindingFor},
		cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead), cabinet.WithPayloadValidator(eitherValidator{real, fixture}),
		cabinet.WithRealizationContext(realizationDigest), cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(nopRecorder{}),
		cabinet.WithTraceV2(src, func(c context.Context, art *cabinet.ProofArtifactV2) error { run.art = art; return sink(c, art) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	for id, b := range bindings {
		svc.(interface {
			SetModuleProfile(string, *cabinet.ModuleProfileBinding)
		}).SetModuleProfile(id, b)
	}
	_, err = installEvaluatorPolicy(svc, []string{evalpolicy.Digest(policyDoc)})
	require.NoError(t, err)
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.composed",
		Steps: []string{composedRead, composedObserve, bind}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	resp, runErr := svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: payload})
	if run.art != nil {
		run.chain = run.art.ChainHash
	}
	return run, resp, runErr
}

func TestComposedE2E_RealEngineAndOracleModule(t *testing.T) {
	root := os.Getenv(oracleModuleEnv)
	if root == "" || os.Getenv("CIC_ENGINE_BIN") == "" {
		t.Skip("SKIPPED: " + oracleModuleEnv + " and CIC_ENGINE_BIN are needed")
	}
	host, pin := realEvaluator(t)
	wasm := buildBindModule(t)
	pins := []string{}
	for _, s := range []string{composedRead, composedObserve, composedBind} {
		pins = append(pins, evidencestore.Digest([]byte(s)))
	}
	release, releasePolicy := bindingRelease(t)
	for _, verdict := range []struct{ name, want string }{{"prod-vcn", "CONFORMANT"}, {"drifted", "DRIFT"}} {
		t.Run(verdict.want, func(t *testing.T) {
			run, resp, err := runComposed(t, root, host, pin, wasm, composedProvider(verdict.name), release)
			require.NoError(t, err)
			out, err := json.Marshal(resp.Results["result"])
			require.NoError(t, err)
			assert.Contains(t, string(out), verdict.want)

			in := run.load(t)
			in.stepTexts, in.releasePolicy, in.authored = pins, releasePolicy, approvedMaterial(t)
			res := in.verify()
			for _, id := range []string{o1verify.ClaimIntentOrigin, o1verify.ClaimMaterialization, o1verify.ClaimExpectedSchema, o1verify.ClaimCorrespondence} {
				c := claimOf(t, res, id)
				assert.Equal(t, o1verify.ClaimEstablished, c.Status, "%s %s", id, c.Reason)
			}
			approval := claimOf(t, res, o1verify.ClaimWorkflowInput)
			assert.Equal(t, o1verify.ClaimEstablished, approval.Status, approval.Reason)
			assert.Equal(t, o1verify.ReasonNoPrimitiveRelease, claimOf(t, res, o1verify.ClaimGrammarRelease).Reason)
			admission := claimOf(t, res, o1verify.ClaimSchemaAdmission)
			require.Equal(t, o1verify.ClaimEstablished, admission.Status, "%s %v", admission.Reason, admission.Releases)
			require.Len(t, admission.Releases, 1)
			assert.Equal(t, 2, admission.Releases[0].Step)
			assert.Equal(t, sha256Of(release), admission.Releases[0].SchemaDigest, "the admitted bytes are the ones the step was bound with")
			require.Empty(t, res.Problems, problems(res))
			require.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, res.UnresolvedReferences)
			assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
			composition := claimOf(t, res, o1verify.ClaimInputComposition)
			require.Equal(t, o1verify.ClaimEstablished, composition.Status, composition.Reason)
			run.stepTexts, run.releasePolicy, run.authored = pins, releasePolicy, approvedMaterial(t)
			exportRun(t, "composed-"+strings.ToLower(verdict.want), run, o1verify.AcceptanceAccepted)
			assert.Equal(t, []int{1, 2}, composition.Steps)
			observation := claimOf(t, res, o1verify.ClaimObservationResponse)
			assert.Equal(t, o1verify.ClaimEstablished, observation.Status, observation.Reason)
			assert.Equal(t, o1verify.AcceptanceNotAccepted, res.FullAcceptance, "no primitive release is supplied to these runs, so the grammar claim stays open")
			// a version 1 manifest authenticates the object and approves no workflow input
			in = run.load(t)
			in.stepTexts, in.releasePolicy, in.authored = pins, releasePolicy, bindingMaterial(t)
			older := in.verify()
			assert.Equal(t, materialization.CodeNoWorkflowInput, claimOf(t, older, o1verify.ClaimWorkflowInput).Reason)
			assert.Equal(t, o1verify.ClaimEstablished, claimOf(t, older, o1verify.ClaimMaterialization).Status)

			// what the evaluating step read holds exactly the observation the real module returned
			composed, err := storeOf(t, run).Get(run.art.Steps[2].InputDigest)
			require.NoError(t, err)
			var read map[string]any
			require.NoError(t, json.Unmarshal(composed, &read))
			observed, err := base64.StdEncoding.DecodeString(read["observation_b64"].(string))
			require.NoError(t, err)
			assert.Contains(t, string(observed), `"displayName":"`+verdict.name+`"`)

			in = run.load(t)
			assert.Equal(t, o1verify.ReasonStepTextNotPinned, claimOf(t, in.verify(), o1verify.ClaimInputComposition).Reason)
			for _, without := range [][]string{{pins[0], pins[2]}, {pins[0], pins[1]}} { // neither the producer nor the composer may be unpinned
				in = run.load(t)
				in.stepTexts = without
				assert.Equal(t, o1verify.ReasonStepTextNotPinned, claimOf(t, in.verify(), o1verify.ClaimInputComposition).Reason)
			}
			// the step that only read the workflow input whole feeds no composition: its input digest binds the caller members
			in = run.load(t)
			in.stepTexts = pins[1:]
			assert.Equal(t, o1verify.ClaimEstablished, claimOf(t, in.verify(), o1verify.ClaimInputComposition).Status)
		})
	}
	// the network object keeps the schema's names; the provider's cidrBlocks and dnsLabel are reached through the signed
	// correspondence, whose release the same registry policy admits
	material, network, correspondence := networkMaterial(t)
	mappedPins := []string{pins[0], pins[1], evidencestore.Digest([]byte(mappedBind))}
	for _, verdict := range []struct{ name, cidr, want string }{{"conformant", "10.0.0.0/16", "CONFORMANT"}, {"drifted", "10.9.0.0/16", "DRIFT"}} {
		t.Run("mapped "+verdict.want, func(t *testing.T) {
			body := strings.Replace(composedProvider("prod-vcn"), "10.0.0.0/16", verdict.cidr, 1)
			run, resp, err := runSteps(t, root, host, pin, wasm, body, mappedBind, mappedInput(t))
			require.NoError(t, err)
			out, err := json.Marshal(resp.Results["result"])
			require.NoError(t, err)
			assert.Contains(t, string(out), verdict.want)

			in := run.load(t)
			in.stepTexts, in.releasePolicy, in.authored = mappedPins, releasePolicy, material
			res := in.verify()
			require.Empty(t, res.Problems, problems(res))
			require.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, res.UnresolvedReferences)
			for _, id := range []string{o1verify.ClaimIntentOrigin, o1verify.ClaimMaterialization, o1verify.ClaimExpectedSchema,
				o1verify.ClaimCorrespondence, o1verify.ClaimSchemaAdmission, o1verify.ClaimInputComposition, o1verify.ClaimWorkflowInput} {
				c := claimOf(t, res, id)
				assert.Equal(t, o1verify.ClaimEstablished, c.Status, "%s %s", id, c.Reason)
			}
			assert.Contains(t, claimOf(t, res, o1verify.ClaimCorrespondence).Basis, sha256Of(correspondence))
			assert.Equal(t, sha256Of(network), claimOf(t, res, o1verify.ClaimSchemaAdmission).Releases[0].SchemaDigest)
			assert.Equal(t, o1verify.AcceptanceNotAccepted, res.FullAcceptance)
			run.stepTexts, run.releasePolicy, run.authored = mappedPins, releasePolicy, material
			exportRun(t, "mapped-"+strings.ToLower(verdict.want), run, res.Acceptance)

			// under the manifest of the unmapped case nothing of the mapped run is established
			in = run.load(t)
			in.stepTexts, in.releasePolicy, in.authored = mappedPins, releasePolicy, approvedMaterial(t)
			foreign := in.verify()
			assert.Equal(t, materialization.CodeCorrespondenceNotExpected, claimOf(t, foreign, o1verify.ClaimCorrespondence).Reason)
			assert.Equal(t, materialization.CodeWorkflowInput, claimOf(t, foreign, o1verify.ClaimWorkflowInput).Reason)
		})
	}
	t.Run("a member the author did not approve is composed in, and only the input approval stays open", func(t *testing.T) {
		payload := composedInput(t, release)
		payload["registry_commit"] = "0000000"
		run, _, err := runSteps(t, root, host, pin, wasm, composedProvider("prod-vcn"), composedBind, payload)
		require.NoError(t, err)
		in := run.load(t)
		in.stepTexts, in.releasePolicy, in.authored = pins, releasePolicy, approvedMaterial(t)
		res := in.verify()
		require.Empty(t, res.Problems, problems(res))
		assert.Equal(t, materialization.CodeWorkflowInput, claimOf(t, res, o1verify.ClaimWorkflowInput).Reason)
		assert.Equal(t, o1verify.ClaimEstablished, claimOf(t, res, o1verify.ClaimMaterialization).Status)
		assert.Equal(t, o1verify.ClaimEstablished, claimOf(t, res, o1verify.ClaimInputComposition).Status)
	})
	t.Run("a schema altered after signing is bound with, and not admitted", func(t *testing.T) {
		altered := append([]byte("# altered after signing\n"), release...)
		run, _, err := runComposed(t, root, host, pin, wasm, composedProvider("prod-vcn"), altered)
		require.NoError(t, err)
		in := run.load(t)
		in.stepTexts, in.releasePolicy, in.authored = pins, releasePolicy, approvedMaterial(t)
		res := in.verify()
		require.Empty(t, res.Problems, problems(res))
		admission := claimOf(t, res, o1verify.ClaimSchemaAdmission)
		assert.Equal(t, o1verify.ReasonSchemaRefused, admission.Reason)
		assert.Equal(t, materialization.CodeSchemaNotExpected, claimOf(t, res, o1verify.ClaimExpectedSchema).Reason)
		assert.Equal(t, materialization.CodeSchemaNotExpected, claimOf(t, res, o1verify.ClaimMaterialization).Reason)
		assert.Equal(t, materialization.CodeWorkflowInput, claimOf(t, res, o1verify.ClaimWorkflowInput).Reason)
		assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
	})
	t.Run("a number in the provider's answer stops the run before the evaluation", func(t *testing.T) {
		body := strings.Replace(composedProvider("prod-vcn"), `"lifecycleState"`, `"definedTags":{"ns":{"n":9007199254740993}},"lifecycleState"`, 1)
		_, resp, err := runComposed(t, root, host, pin, wasm, body, release)
		assert.Nil(t, resp)
		require.ErrorContains(t, err, "COMPOSE_NUMERIC_PROFILE")
	})
}
