package main

// The real Oracle module proposes the create of a VCN through the real cabinet: the module's wasm built from the current sources
// (CIC_ORACLE_WASM), its own project.yaml as the grant, the pinned provider schema bodies, the profile gate with the operator's
// effect policy, and the host's cic-flow.send in capture mode. The provider is a stub that must never be reached: a proposal sends
// and signs nothing. The test skips without the module; the cross-repository gate fails if it is skipped.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/wasmcanon"
)

const oracleWasmEnv = "CIC_ORACLE_WASM"

// oracleProposer is a cabinet with the real Oracle module under the controlled-write profile, and the stub provider behind it.
type oracleProposer struct {
	svc    cabinet.Cabinet
	mod    *cabinet.ModuleDescriptor
	doer   *stubDoer
	signer *stubSigner
}

// newOracleProposer builds the cabinet; effects is the operator's effect policy.
func newOracleProposer(t *testing.T, effects ...string) *oracleProposer {
	t.Helper()
	return newOracleProposerWithPolicy(t, nil, false, effects...)
}

// newOracleProposerWithPolicy is newOracleProposer with more operations in the send policy of the engine behind the module, to show
// that no send policy can turn a proposal into a send.
// With recordable the cabinet records its runs (ProofTrace V2), which a workflow with a provider step requires.
func newOracleProposerWithPolicy(t *testing.T, extraOps map[string]hostsign.OperationPolicy, recordable bool, effects ...string) *oracleProposer {
	t.Helper()
	root, wasm := os.Getenv(oracleModuleEnv), os.Getenv(oracleWasmEnv)
	if root == "" || wasm == "" {
		t.Skip("SKIPPED: " + oracleModuleEnv + " and " + oracleWasmEnv + " are not both set")
	}
	ctx := context.Background()
	raw, err := os.ReadFile(wasm)
	require.NoError(t, err)
	manifest, err := os.ReadFile(filepath.Join(root, "project.yaml"))
	require.NoError(t, err)
	executed, err := wasmcanon.Canonicalize(raw)
	require.NoError(t, err)

	var digests map[string]string
	require.NoError(t, json.Unmarshal(readProviderFile(t, "digests.json"), &digests))
	schema := func(id, key string) map[string]string {
		return map[string]string{"id": "cic:provider:" + id, "digest": digests[key], "body_file": key + ".json"}
	}
	cfgDoc, err := json.Marshal(map[string]any{"kind": "AbiOperatorConfig", "version": 1,
		"limits": map[string]int{"max_request_bytes": 1048576, "max_response_bytes": 1048576, "timeout_ms": 60000},
		"schemas": []map[string]string{schema("describe-request", "describe-request"), schema("module-manifest", "module-manifest"),
			schema("observe-request", "observe-request"), schema("observation", "observation"),
			schema("create-vcn-request", "create-vcn-request"), schema("proposal", "proposal"),
			schema("plan-request", "plan-request"), schema("plan-response", "plan-response"), schema("update-vcn-request", "update-vcn-request"), schema("delete-vcn-request", "delete-vcn-request"),
			schema("create-subnet-request", "create-subnet-request"), schema("update-subnet-request", "update-subnet-request"), schema("delete-subnet-request", "delete-subnet-request"),
			schema("create-instance-request", "create-instance-request"), schema("update-instance-request", "update-instance-request"), schema("delete-instance-request", "delete-instance-request")}})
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
	for k, v := range extraOps {
		policy.Operations[k] = v
	}
	sendCfg, err := loadSendConfigForTest(policy)
	require.NoError(t, err)
	sg, doer := &stubSigner{sig: "RAW-SIGNATURE-b64"}, &stubDoer{resp: okResponse(200, `{}`, nil)}
	admitRealization(t, sendHost, "/20160918")
	reg := newCICFlowRegistry(func(string) (signer, error) { return sg, nil }, doer)
	reg.configureSend(sendCfg)

	profileDoc := profileJSON(t, func(p map[string]any) {
		ref := func(id, d string) map[string]any { return map[string]any{"id": id, "digest": d} }
		ops := p["operations"].([]any)
		ops[0].(map[string]any)["request_schema"] = ref("cic:provider:describe-request", digests["describe-request"])
		ops[0].(map[string]any)["response_schema"] = ref("cic:provider:module-manifest", digests["module-manifest"])
		ops[1].(map[string]any)["request_schema"] = ref("cic:provider:observe-request", digests["observe-request"])
		ops[1].(map[string]any)["response_schema"] = ref("cic:provider:observation", digests["observation"])
		ops = append(ops, map[string]any{"name": "plan", "host_boundary": "none", "effect": "local",
			"request_schema": ref("cic:provider:plan-request", digests["plan-request"]), "response_schema": ref("cic:provider:plan-response", digests["plan-response"])})
		ops = append(ops, map[string]any{"name": "update_vcn", "host_boundary": "sign+send", "effect": "external-write",
			"request_schema": ref("cic:provider:update-vcn-request", digests["update-vcn-request"]), "response_schema": ref("cic:provider:proposal", digests["proposal"])})
		ops = append(ops, map[string]any{"name": "delete_vcn", "host_boundary": "sign+send", "effect": "external-write",
			"request_schema": ref("cic:provider:delete-vcn-request", digests["delete-vcn-request"]), "response_schema": ref("cic:provider:proposal", digests["proposal"])})
		for _, w := range []string{"create", "update", "delete"} {
			ops = append(ops, map[string]any{"name": w + "_instance", "host_boundary": "sign+send", "effect": "external-write",
				"request_schema": ref("cic:provider:"+w+"-instance-request", digests[w+"-instance-request"]), "response_schema": ref("cic:provider:proposal", digests["proposal"])})
			ops = append(ops, map[string]any{"name": w + "_subnet", "host_boundary": "sign+send", "effect": "external-write",
				"request_schema": ref("cic:provider:"+w+"-subnet-request", digests[w+"-subnet-request"]), "response_schema": ref("cic:provider:proposal", digests["proposal"])})
		}
		for _, r := range []string{"create_instance", "update_instance", "delete_instance", "list_vcns", "list_subnets", "list_instances", "list_vnic_attachments", "list_vcn_subnets", "list_subnet_private_ips", "list_instance_volume_attachments"} { // the host's own reads: declared so the gate grants them; no payload is admitted
			na := ref("cic:provider:not-admitted", "sha256:86c84cf5f310f42d1d02625f91cacbaedd4f430ef8d7052f87690c82ce4a50cf")
			ops = append(ops, map[string]any{"name": r, "host_boundary": "sign+send", "effect": "external-read", "request_schema": na, "response_schema": na})
		}
		p["operations"] = append(ops, map[string]any{"name": "create_vcn", "host_boundary": "sign+send", "effect": "external-write",
			"request_schema": ref("cic:provider:create-vcn-request", digests["create-vcn-request"]), "response_schema": ref("cic:provider:proposal", digests["proposal"])})
	})
	profile, err := cabinet.ParseProfile(profileDoc)
	require.NoError(t, err)
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "oracle-cloud", Version: "0.1.0"}, "wasm", nil, nil, executed)
	require.NoError(t, err)
	envDigest := d64("12")
	require.NoError(t, reg.stageVerified(mod.ID(), manifest, mod.Checksum(), envDigest))
	reg.commitGrant(mod.ID(), mod.Checksum())
	binding, err := cabinet.NewModuleProfileBinding(mod, envDigest, profile, cabinet.ProfileDigest(profileDoc), cabinet.PinnedProfile{ID: profile.ProfileID, Digest: cabinet.ProfileDigest(profileDoc)}, []string{"observe", "plan", "create_vcn", "update_vcn", "delete_vcn", "create_subnet", "update_subnet", "delete_subnet", "create_instance", "update_instance", "delete_instance", "list_vcns", "list_subnets", "list_instances", "list_vnic_attachments", "list_vcn_subnets", "list_subnet_private_ips", "list_instance_volume_attachments"})
	require.NoError(t, err)
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	opts := []cabinet.CabinetOption{cabinet.WithGenericDispatch(true), cabinet.WithEffectPolicy(effects...), cabinet.WithPayloadValidator(operatorValidator{}),
		cabinet.WithRealizationContext(realizationDigest)}
	if recordable {
		ids := newIdentityRegistry()
		ids.set(mod.ID(), mod.Checksum(), executedIdentityOf(strings.Repeat("ab", 32), mod, manifest, envDigest, binding))
		src := newTraceSource(ids, "prod", nil)
		rk := newE2EKey(t)
		opts = append(opts, cabinet.WithTraceV2(src, src.traceSink(t.TempDir(), &recorderKey{priv: rk.priv, spki: rk.spki, id: rk.id}, logrus.New())))
	}
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 60, HostSetupFn: makeCICFlowHostSetupFn(reg), InstanceBinding: reg.bindingFor}, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	svc.(interface {
		SetModuleProfile(string, *cabinet.ModuleProfileBinding)
	}).SetModuleProfile(mod.ID(), binding)
	return &oracleProposer{svc: svc, mod: mod, doer: doer, signer: sg}
}

// proposalInput is the request of the create_vcn operation: a plan, desired state and target the module's own derivation produced.
func proposalInput(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	return proposalInputFrom(t, "testdata/create-vcn-proposal-input.json", mutate)
}

// proposalInputFrom is proposalInput for another fixture.
func proposalInputFrom(t *testing.T, file string, mutate func(map[string]any)) []byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	b := m["binding"].(map[string]any)
	b["host"], b["base_path"], b["binding_digest"] = sendHost, "/20160918", sendBind
	if mutate != nil {
		mutate(m)
	}
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return out
}

func TestTheRealModuleProposesTheCreateThroughTheCabinet(t *testing.T) {
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	in := proposalInput(t, nil)
	p, err := cabinet.ProposeOperation(context.Background(), o.svc, o.mod.ID(), "create_vcn", in)
	require.NoError(t, err)
	assert.Nil(t, o.doer.gotReq, "nothing was sent")
	assert.Nil(t, o.signer.gotData, "nothing was signed")
	assert.Equal(t, "create_vcn", p.Grant.Operation)
	assert.Equal(t, cabinet.EffectExternalWrite, p.Grant.Effect)

	var wire struct {
		Request struct {
			Method string            `json:"method"`
			Host   string            `json:"host"`
			Path   string            `json:"path"`
			Hdrs   map[string]string `json:"headers"`
			Body   struct {
				B64 string `json:"base64"`
			} `json:"body"`
		} `json:"request"`
		Intent struct {
			Operation string `json:"operation"`
		} `json:"intent"`
	}
	require.NoError(t, json.Unmarshal(p.Request.Raw, &wire))
	assert.Equal(t, "POST", wire.Request.Method)
	assert.Equal(t, sendHost, wire.Request.Host)
	assert.Equal(t, "/20160918/vcns", wire.Request.Path)
	assert.Equal(t, "cic.propose", wire.Intent.Operation)
	body, err := base64.StdEncoding.DecodeString(wire.Request.Body.B64)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"displayName":"prod-vcn"`)

	var report struct {
		Status string `json:"status"`
		Result struct {
			BodySHA256 string `json:"body_sha256"`
			Path       string `json:"path"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(p.Response, &report))
	assert.Equal(t, "ok", report.Status)
	assert.Equal(t, fileDigest(body), report.Result.BodySHA256, "the module's report is the request it handed over")
}

func TestAProposalRunsOnlyWhereTheGateAdmitsIt(t *testing.T) {
	ctx := context.Background()
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead) // no external-write in the operator's policy
	_, err := cabinet.ProposeOperation(ctx, o.svc, o.mod.ID(), "create_vcn", proposalInput(t, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), cabinet.CodeEffectNotAuthorized)

	o = newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	for name, c := range map[string]struct {
		module, op string
		mutate     func(map[string]any)
		want       string
	}{
		"another module":                 {"nobody", "create_vcn", nil, cabinet.CodeBindingModuleUnauthorized},
		"an operation that reads":        {"", "observe", nil, cabinet.CodeEffectNotAuthorized},
		"an operation the profile lacks": {"", "destroy", nil, cabinet.CodeBindingModuleUnauthorized},
		"a request outside the schema":   {"", "create_vcn", func(m map[string]any) { m["extra"] = 1 }, cabinet.CodeRequestSchemaInvalid},
		"a resource id on a create": {"", "create_vcn", func(m map[string]any) {
			m["binding"].(map[string]any)["resource_id"] = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaaaaa"
		}, cabinet.CodeRequestSchemaInvalid},
		"a plan the module's checks refuse": {"", "create_vcn", func(m map[string]any) { m["plan"].(map[string]any)["operation"] = "update" }, "exactly one request"},
	} {
		id := c.module
		if id == "" {
			id = o.mod.ID()
		}
		_, err := cabinet.ProposeOperation(ctx, o.svc, id, c.op, proposalInput(t, c.mutate))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.want, name)
		assert.Nil(t, o.doer.gotReq, name)
		assert.Nil(t, o.signer.gotData, name)
	}
}
