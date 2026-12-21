package main

// The real Oracle module's observation of a compute instance through the real send boundary, with the one further read the module makes: the
// VNIC attachments of the instance, from which it realizes the instance's subnet. The binding of an instance is its identity; this is its
// semantic side: where its primary VNIC is attached, as the provider reports it now, proven by a read the host recorded.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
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

const instanceOCID = "ocid1.instance.oc1.eu-frankfurt-1.aaaa"

// instanceBootAnswers are the provider's answers to the boot volume reads of the next observation: the attachment list, the volume and the
// paging header of the list. Empty means the provider has none.
var instanceBootAnswers struct{ attachments, volume, nextPage string }

// instanceAnswer is the provider's answer to the read of the instance.
func instanceAnswer(id string) string {
	return `{"id":"` + id + `","compartmentId":"ocid1.compartment.oc1..aaaa","displayName":"prod-instance","availabilityDomain":"AD-1","shape":"VM.Standard.E4.Flex","lifecycleState":"RUNNING"}`
}

// pathDoer is a provider that answers the instance read and the attachment list each by its path.
type pathDoer struct {
	instance, attachments, nextPage string
	// bootAttachments, boot and bootNextPage are the answers to the boot volume attachment list and to the read of a boot volume (empty: the
	// provider has none, and answers 404)
	bootAttachments, boot, bootNextPage string
	seen                                []string
}

// Do answers by the path of the request and keeps it.
func (d *pathDoer) Do(req *http.Request) (*http.Response, error) {
	d.seen = append(d.seen, req.Method+" "+req.URL.Path+"?"+req.URL.RawQuery)
	if strings.HasSuffix(req.URL.Path, "/bootVolumeAttachments") && d.bootAttachments != "" {
		h := http.Header{}
		if d.bootNextPage != "" {
			h.Set("opc-next-page", d.bootNextPage)
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(d.bootAttachments))}, nil
	}
	if strings.Contains(req.URL.Path, "/bootVolumes/") {
		if d.boot == "" {
			return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(d.boot))}, nil
	}
	if strings.HasSuffix(req.URL.Path, "/vnicAttachments") {
		h := http.Header{}
		if d.nextPage != "" {
			h.Set("opc-next-page", d.nextPage)
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(d.attachments))}, nil
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Etag": {"e1"}}, Body: io.NopCloser(strings.NewReader(d.instance))}, nil
}

// observeInstanceOracle runs one observe step of the real module for a compute instance: the instance read and, below it, the one list read
// of the VNIC attachments that the module makes to realize the instance's subnet. attachments is the provider's answer to that list.
func observeInstanceOracle(t *testing.T, resource string, policyOps map[string]hostsign.OperationPolicy, attachments string, nextPage string) (*e2eRun, *pathDoer, *stubSigner, *cabinet.SetResponse, error) {
	t.Helper()
	root := os.Getenv(oracleModuleEnv)
	if root == "" || os.Getenv(oracleWasmEnv) == "" {
		t.Skip("SKIPPED: " + oracleModuleEnv + " and " + oracleWasmEnv + " are not both set")
	}
	ctx := context.Background()
	raw, err := os.ReadFile(os.Getenv(oracleWasmEnv))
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
		Hosts:                   []string{sendHost},
		Operations:              policyOps,
		Bindings:                map[string]string{sendRes: sendBind, resource: sendBind},
		Limits:                  hostsign.Limits{TimeoutMS: 5000, MaxRequestBytes: 4096, MaxResponseBytes: 65536},
		ResponseHeaderAllowlist: []string{"opc-next-page"},
		RecordVersion:           hostsign.RecordFormHeaders, RecordResponseHeaders: []string{"opc-next-page"},
	}
	sendCfg, err := loadSendConfigForTest(policy)
	require.NoError(t, err)
	sg := &stubSigner{sig: "RAW-SIGNATURE-b64"}
	doer := &pathDoer{instance: instanceAnswer(resource), attachments: attachments, nextPage: nextPage,
		bootAttachments: instanceBootAnswers.attachments, boot: instanceBootAnswers.volume, bootNextPage: instanceBootAnswers.nextPage}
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
	run := &e2eRun{dir: t.TempDir(), rec: newE2EKey(t), sendPolicies: []string{policy.Digest()}, realizations: []string{admittedRealization.Digest}}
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
	input["kind"] = "cic:compute:instance"
	b := input["binding"].(map[string]any)
	b["host"], b["base_path"], b["resource_id"], b["binding_digest"] = sendHost, "/20160918", resource, sendBind
	callCtx := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "observer-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	resp, runErr := svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: input})
	require.NotNil(t, run.art, "the run is recorded: %v", runErr)
	run.chain = run.art.ChainHash
	return run, doer, sg, resp, runErr
}

// attachmentList is a list of VNIC attachments of an instance, one per entry: its state, its NIC index and its subnet.
func attachmentList(entries ...[3]any) string {
	var l []map[string]any
	for _, e := range entries {
		l = append(l, map[string]any{"id": "att-" + e[0].(string), "instanceId": instanceOCID, "lifecycleState": e[0], "nicIndex": e[1], "subnetId": e[2]})
	}
	b, _ := json.Marshal(l)
	return string(b)
}

// instanceReadPolicy is the operator's send policy for the observation of an instance: the read of the instance, and the list read of its
// attachments under its own operation, bound to the instance and the compartment of the read.
func instanceReadPolicy(withAttachments bool) map[string]hostsign.OperationPolicy {
	ops := map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/instances/{resource_id}", RetainResponse: true}}
	if withAttachments {
		ops["observe-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true, RetainResponse: true,
			QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	}
	return ops
}

// subnetOf is the subnetId the module reported in the instance's effective configuration, or "" when it reported none.
func subnetOf(t *testing.T, resp *cabinet.SetResponse) string {
	t.Helper()
	out, err := json.Marshal(resp.Results["observed"])
	require.NoError(t, err)
	var r struct {
		Result struct {
			Effective map[string]any `json:"effective_config"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(out, &r))
	s, _ := r.Result.Effective["subnetId"].(string)
	return s
}

// The instance's subnet is a fact of its VNIC attachment, not of the instance and not of its binding. With a policy that admits the attachment
// read the module reports the primary VNIC's subnet; the host recorded both reads, the list under its own operation; and the independent
// verifier, given the module's pinned correspondence profile, accepts the observation with the relation derived from the recorded list.
func TestTheInstanceObservationReportsTheSubnetOfItsPrimaryVNICFromARecordedRead(t *testing.T) {
	const subnet = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	list := attachmentList([3]any{"ATTACHING", 1, "ocid1.subnet.oc1..new"}, [3]any{"ATTACHED", 0, subnet})
	run, doer, _, resp, err := observeInstanceOracle(t, instanceOCID, instanceReadPolicy(true), list, "")
	require.NoError(t, err)
	assert.Equal(t, "ok", providerResultOf(t, resp).Status)
	assert.Equal(t, subnet, subnetOf(t, resp), "the primary VNIC's live attachment names the subnet")
	require.Len(t, doer.seen, 2)
	assert.Contains(t, doer.seen[1], "/20160918/vnicAttachments?compartmentId=ocid1.compartment.oc1..aaaa&instanceId="+instanceOCID)

	in := run.load(t)
	var ops []string
	for _, recs := range in.interactions {
		for _, r := range recs {
			ops = append(ops, r["intent"].(map[string]any)["operation"].(string))
		}
	}
	// the module also asks for the boot volume attachments of the instance; this policy has no such read, so the host refused it and recorded the refusal
	assert.ElementsMatch(t, []string{"observe", "observe-attachments", "observe-boot-attachments"}, ops, "the reads are the host's records, each under its own operation")
	res := in.verifyWithInstanceProfile(t)
	assert.Empty(t, res.Problems)
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, "%v", res.Problems)
	// the run has no evaluated step, so the verifier does not check the effective configuration here: that claim stays open, and says why
	assert.Equal(t, o1verify.ClaimNotEstablished, effectiveClaim(t, res).Status)
}

// A relation the read does not prove is not reported, and the instance itself is still observed: the answer is ok, subnetId is absent, and the
// verifier agrees that nothing was derived (the module did not leave out a proven subnet). A list that is paged is not shown to be the whole.
func TestTheInstanceObservationDoesNotInventASubnetItDidNotProve(t *testing.T) {
	const subnet = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	for name, c := range map[string]struct {
		list, next string
		policy     bool
	}{
		"the list is paged":                       {attachmentList([3]any{"ATTACHED", 0, subnet}), "page2", true},
		"the only live attachment is not primary": {attachmentList([3]any{"ATTACHED", 1, subnet}), "", true},
		"two live attachments":                    {attachmentList([3]any{"ATTACHED", 0, subnet}, [3]any{"ATTACHED", 0, "ocid1.subnet.oc1..other"}), "", true},
		"no attachment":                           {`[]`, "", true},
		"a policy that does not admit the list":   {attachmentList([3]any{"ATTACHED", 0, subnet}), "", false},
	} {
		run, _, _, resp, err := observeInstanceOracle(t, instanceOCID, instanceReadPolicy(c.policy), c.list, c.next)
		require.NoError(t, err, name)
		assert.Equal(t, "ok", providerResultOf(t, resp).Status, name)
		assert.Equal(t, "", subnetOf(t, resp), name)
		res := run.load(t).verifyWithInstanceProfile(t)
		assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, "%s: %v", name, res.Problems)
	}
}

// verifyWithInstanceProfile verifies the run with the module's own correspondence profile of the compute instance pinned by the operator: the
// document the module embeds, retained in the evidence under its digest.
func (in *inputs) verifyWithInstanceProfile(t *testing.T) o1verify.Result {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(os.Getenv(oracleModuleEnv), "module", "correspondence", "instance.json"))
	require.NoError(t, err)
	store, ok := in.evidence.(*evidencestore.Store)
	require.True(t, ok, "the run retains its evidence in a store")
	d, err := store.Put(raw)
	require.NoError(t, err)
	in.effectiveProfiles = []string{d}
	return in.verify()
}

// The operator's policy cannot hide the paging header of the companion read from the guest: such a policy is refused when it is loaded, so the
// module's "no paging header" is a real absence and a paged list is never taken for a whole one. And the host's record carries the state it
// saw: present for a paged list, absent for a whole one, which is what an offline reader derives the relation from.
func TestAnInstanceSubnetIsNeverDerivedFromAListWhosePagingWasHidden(t *testing.T) {
	hidden := instanceReadPolicy(true)
	p := hostsign.Policy{Hosts: []string{"x"}, Operations: hidden, RecordVersion: hostsign.RecordFormHeaders, RecordResponseHeaders: []string{"opc-next-page"}}
	assert.Error(t, p.Validate(), "a companion read whose paging header the policy does not pass to the guest")
	const subnet = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	list := attachmentList([3]any{"ATTACHED", 0, subnet})
	for _, c := range []struct{ next, state string }{{"page2", hostsign.HeaderPresent}, {"", hostsign.HeaderAbsent}} {
		run, _, _, resp, err := observeInstanceOracle(t, instanceOCID, instanceReadPolicy(true), list, c.next)
		require.NoError(t, err)
		if c.next != "" {
			assert.Empty(t, subnetOf(t, resp), "the module saw the paging header")
		} else {
			assert.Equal(t, subnet, subnetOf(t, resp))
		}
		var rec map[string]any
		for _, recs := range run.load(t).interactions {
			for _, r := range recs {
				if r["intent"].(map[string]any)["operation"] == "observe-attachments" {
					rec = r
				}
			}
		}
		require.NotNil(t, rec)
		body := evidencestore.Digest([]byte(list))
		h := http.Header{}
		if c.next != "" {
			h.Set("opc-next-page", c.next)
		}
		doc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, h, true, &body)
		assert.Equal(t, evidencestore.Digest(doc), rec["response_headers_sha256"], "the record says the header was %s", c.state)
	}
}

// effectiveClaim is the claim about the effective configuration of the observation.
func effectiveClaim(t *testing.T, res o1verify.Result) o1verify.Claim {
	t.Helper()
	for _, c := range res.Claims {
		if c.ID == o1verify.ClaimEffectiveConfig {
			return c
		}
	}
	t.Fatal("the result has no effective-configuration claim")
	return o1verify.Claim{}
}
