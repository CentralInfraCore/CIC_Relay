// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

// The semantic part of the demonstration's release: the same admission and workflow mechanism the M1 rehearsal uses (the bind and the
// reference module, the evaluator policy the trust bundle accepts, the workflow of observe, bind and evaluate, the material of the
// independent verifier), for the VCN the signed material names. The one object is named once, in that material; the adoption's Decision,
// the send policy's binding and the ledger carry the same resource, scope and binding digest.

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/trustbundle"
)

// demoSemantic is what the semantic release adds to the demonstration's configuration.
type demoSemantic struct {
	// resource, scope, binding and keyID are the one VCN of the signed material.
	resource, scope, binding, keyID string
	engineSHA, policyDigest         string
	schemas                         []map[string]any
	// pins is what the verifier is given besides the send policy and the realization context, which are known when the configuration is written.
	pins map[string]any
	// sendPolicy is the digest of the send policy as written.
	sendPolicy string
	// contract is the VCN member contract the demonstration pins (the exported one with the tag member restated), and oldDigest and newDigest
	// the digests of the exported one and of it.
	contract             []byte
	oldDigest, newDigest string
	// hasInstance is whether the vectors carry the instance's material.
	hasInstance bool
	// kinds are the restated contracts of the further kinds.
	kinds []restatedKind
}

const (
	// demoAdoptInstanceEnv and demoAdoptSubnetEnv name the identifier of the instance and of the subnet the operator adopts, when they are not the
	// demonstration's own (a real run: the objects the owner created beforehand). Unset, the demonstration's fixed identifiers apply and the release
	// is byte for byte what it was.
	demoAdoptInstanceEnv = "CIC_DEMO_ADOPT_INSTANCE_ID"
	demoAdoptSubnetEnv   = "CIC_DEMO_ADOPT_SUBNET_ID"
	// demoInstanceID and demoSubnetID are the demonstration's fixed identifiers of the adopted instance and subnet.
	demoInstanceID = "ocid1.instance.oc1.eu-frankfurt-1.demoinstance000001"
	demoSubnetID   = "ocid1.subnet.oc1.eu-frankfurt-1.demosubnet0000001"
)

// adoptedIDShape is one whole identifier of an instance or a subnet: no wildcard, no prefix, no list.
var adoptedIDShape = regexp.MustCompile(`^ocid1\.(instance|subnet)\.oc1\.[a-z0-9-]+\.[a-z0-9]+$`)

// adoptedObjectID is the identifier of the adopted object of a kind: the one the named variable gives, which must be one whole identifier of that
// kind, or the demonstration's fixed one when the variable is unset. An identifier of another shape or kind is refused, never widened.
func adoptedObjectID(env, kind, fixed string) (string, error) {
	v := os.Getenv(env)
	if v == "" {
		return fixed, nil
	}
	if !adoptedIDShape.MatchString(v) || !strings.HasPrefix(v, "ocid1."+kind+".") {
		return "", fmt.Errorf("%s is not one whole %s identifier", env, kind)
	}
	return v, nil
}

// bindAdoptedObjects binds exactly the two identifiers the operator names for adoption, each to the one binding digest of its kind in the
// demonstration. It adds the two keys and nothing else: no prefix, no further identifier.
func bindAdoptedObjects(bindings map[string]string, instanceID, subnetID string) {
	bindings[instanceID] = cwBind
	bindings[subnetID] = cwBind
}

// demoScope is the scope the demonstration's realization context and Decisions name.
func demoScope(s *demoSemantic) string {
	if s == nil {
		return vcnCompartment
	}
	return s.scope
}

// demoEngineSHA is the digest of the evaluator binary, empty without the semantic release.
func demoEngineSHA(s *demoSemantic) string { return demoField(s, "engine") }

// demoField is one identifier of the object, empty without the semantic release.
func demoField(s *demoSemantic, name string) string {
	if s == nil {
		return ""
	}
	return map[string]string{"resource": s.resource, "scope": s.scope, "binding": s.binding, "engine": s.engineSHA, "key": s.keyID}[name]
}

// demoVCNFiles are the configuration files of the VCN kind: their binding digest is the digest of the one object.
var demoVCNFiles = map[string]bool{"create-target.json": true, "delete-target.json": true, "target.json": true, "judge.json": true, "package-policy.json": true}

// adjust makes one exported configuration file name the one object: the scope everywhere, the binding digest in the VCN kind's files, and
// in the send policy the binding of the object and the host's observe read of it.
func (d *demoSemantic) adjust(t *testing.T, name, body string) string {
	t.Helper()
	if name == "contract.json" {
		return string(d.contract)
	}
	for _, k := range d.kinds {
		if name == k.file {
			return string(k.contract)
		}
		body = strings.ReplaceAll(body, k.oldDigest, k.newDigest)
	}
	body = strings.ReplaceAll(body, d.oldDigest, d.newDigest)
	body = strings.ReplaceAll(body, `"`+vcnCompartment+`"`, `"`+d.scope+`"`)
	if demoVCNFiles[name] {
		body = strings.ReplaceAll(body, cwBind, d.binding)
	}
	if name != "hostsign.json" {
		return body
	}
	var pol hostsign.Policy
	require.NoError(t, json.Unmarshal([]byte(body), &pol))
	pol.Bindings[d.resource], pol.Bindings[vcnNameOf()] = d.binding, d.binding
	delete(pol.Bindings, vcnID)
	// the host's read of an object by its identifier, for the three kinds; and, for the objects the controlled write's ledger holds, the
	// binding of their kind (the identifiers a create made cannot be written into the policy beforehand)
	pol.Operations["observe"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true, IDPrefix: "ocid1.vcn.",
		AlsoPaths: []hostsign.AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}, {PathTemplate: "/20160918/instances/{resource_id}", IDPrefix: "ocid1.instance."}}}
	// the instance the operator names for adoption: the host reads its attachments before the ledger holds it (an identifier the operator knows
	// beforehand is bound exactly; one the relay's create makes is bound by the ledger)
	instanceID, err := adoptedObjectID(demoAdoptInstanceEnv, "instance", demoInstanceID)
	require.NoError(t, err)
	subnetID, err := adoptedObjectID(demoAdoptSubnetEnv, "subnet", demoSubnetID)
	require.NoError(t, err)
	bindAdoptedObjects(pol.Bindings, instanceID, subnetID)
	// the same for the subnet the operator names: its observation is the one the independent verifier binds to the pinned policy, and an
	// identifier the operator knows beforehand is bound exactly
	// the second subnet of the relation controls (the same realization, adopted under its own logical name)
	pol.Bindings["ocid1.subnet.oc1.eu-frankfurt-1.demosubnet0000002"], pol.Bindings["prod-subnet-b"] = cwBind, cwBind
	// the companion reads of the instance's observation (the module's own names for them): the VNIC attachments, from which the subnet is derived, and
	// the boot volume attachments and the one volume the attachment names, from which the size of the boot volume is read. Each is an external
	// read for the observation, bound to the instance and its scope; the volume is readable only under the identifier the host derived in this step
	pol.Operations["observe-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	pol.Operations["observe-boot-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumeAttachments", Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "availabilityDomain", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"},
		QueryPin: map[string][]string{"availabilityDomain": {instanceADOf()}}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	pol.Operations["observe-boot-volume"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumes/{related_id}", RetainResponse: true, ReadsFor: "observe",
		RelatedFrom: "observe-boot-attachments", RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "ATTACHED"},
		RelatedPattern: `^ocid1\.bootvolume\.[A-Za-z0-9._-]+$`}
	pol.HeldBindings = map[string]string{"ocid1.vcn.": d.binding, "ocid1.subnet.": cwBind, "ocid1.instance.": cwBind}
	// the revision of a read is recorded with the read, and so is the paging header of a list read (the proof that a list is the whole of it)
	pol.RecordVersion = hostsign.RecordFormHeaders
	for _, header := range []string{"etag", "opc-next-page"} {
		if !slices.Contains(pol.RecordResponseHeaders, header) {
			pol.RecordResponseHeaders = append(pol.RecordResponseHeaders, header)
		}
		if !slices.Contains(pol.ResponseHeaderAllowlist, header) {
			pol.ResponseHeaderAllowlist = append(pol.ResponseHeaderAllowlist, header)
		}
	}
	out, err := json.Marshal(pol)
	require.NoError(t, err)
	d.sendPolicy = pol.Digest()
	return string(out)
}

// environment adds the evaluator and the recorder to the relay's environment and names the object's signing key.
func (d *demoSemantic) environment(env string) string {
	env = strings.ReplaceAll(env, "CIC_OCI_SIGN_KEY_ID=ten/usr/fp", "CIC_OCI_SIGN_KEY_ID="+d.keyID)
	env = strings.ReplaceAll(env, d.oldDigest, d.newDigest)
	return env + strings.Join([]string{"CIC_EVALUATOR_PATH=/engine", "CIC_EVALUATOR_SHA256=" + d.engineSHA, "CIC_EVALUATOR_POLICY=/operator/evaluator-policy.json",
		"CIC_EVIDENCE_REQUIRED=true", referenceResolutionEnv + "=/operator/reference-resolution.json", controlledWriteHostObservedEnv + "=required", "CIC_TRACE_V2_RECORDER_KEY=/operator/recorder.pem", ""}, "\n")
}

// demoSemanticRelease writes the modules, the evaluator policy, the workflow, the request and the verifier's material of the semantic chain.
func demoSemanticRelease(t *testing.T, mods *m1Modules, write func(string, []byte), read func(string) []byte, engine, host, region string) *demoSemantic {
	t.Helper()
	c := loadAcceptance(t, "oracle")
	var input struct {
		Binding struct {
			Host     string `json:"host"`
			BasePath string `json:"base_path"`
			Resource string `json:"resource_id"`
			Digest   string `json:"binding_digest"`
			KeyID    string `json:"key_id"`
		} `json:"binding"`
		Scope string `json:"scope_id"`
	}
	require.NoError(t, json.Unmarshal(c.approved, &input))
	require.Equal(t, host, input.Binding.Host, "the signed host is the demonstration's provider host")
	d := &demoSemantic{resource: input.Binding.Resource, scope: input.Scope, binding: input.Binding.Digest, keyID: input.Binding.KeyID}

	anyObject := []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`)
	write("operator/any-object.json", anyObject)
	mods.anyRef = map[string]any{"id": m1AnyObject, "digest": boundrecord.Digest(anyObject)}
	d.schemas = []map[string]any{{"id": m1AnyObject, "digest": boundrecord.Digest(anyObject), "body_file": "any-object.json"}}
	ref := mods.localProfile("cic:m1-reference@0.1.0", "accept", "none")
	mods.install("reference", "cic.reference", "1.0.0", buildReferenceModule(t), mods.localABI("cic:m1-reference@0.1.0", ref, "accept", nil), ref, "cic:m1-reference@0.1.0")
	bind := mods.localProfile("cic:m1-bind@0.1.0", "bind", cabinet.HostBoundaryEvaluate)
	bindEnv, bindProfile := mods.install("bind", "e2e.bind", "1.0.0", buildBindModule(t), mods.localABI("cic:m1-bind@0.1.0", bind, "bind",
		map[string]any{"imports": []any{map[string]any{"module": "cic-eval", "functions": []any{"evaluate", "keep", "references"}}}}), bind, "cic:m1-bind@0.1.0")

	engineRaw := read(engine)
	d.engineSHA = boundrecord.Digest(engineRaw)
	evalPolicy, err := json.Marshal(map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version,
		"binding_modules": []evalpolicy.Module{{EnvelopeDigest: bindEnv, ProfileID: "cic:m1-bind@0.1.0", ProfileDigest: bindProfile}},
		"contracts": []any{map[string]any{"contract_id": engineProcessContract, "evaluators": []any{map[string]string{"binary_sha256": d.engineSHA, "label": "demo"}}},
			// the contract of an evaluation that closes a reference resolution of the host's ledger: the same evaluator binary
			map[string]any{"contract_id": evalhost.ReferencesContract, "evaluators": []any{map[string]string{"binary_sha256": d.engineSHA, "label": "demo"}}}}})
	require.NoError(t, err)
	write("operator/evaluator-policy.json", evalPolicy)
	// the operator's configuration of the reference resolutions: the scope, and which create operation makes an object of which schema (an
	// adoption binds an object under the operation of its kind, too)
	refs, err := json.Marshal(referenceResolutionConfig{ScopeID: d.scope, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace", "create_subnet": "cic:network:Subnet"}})
	require.NoError(t, err)
	write("operator/reference-resolution.json", refs)
	d.policyDigest = evalpolicy.Digest(evalPolicy)

	rec := newE2EKey(t)
	recDER, err := x509.MarshalPKCS8PrivateKey(rec.priv)
	require.NoError(t, err)
	write("operator/recorder.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: recDER}))

	semver := strings.NewReplacer("cic.reference@1.0.", "cic.reference@1.0.0.", "e2e.bind@1.0.", "e2e.bind@1.0.0.")
	steps := []string{semver.Replace(composedRead), composedObserve, semver.Replace(mappedBind)}
	wf, err := yaml.Marshal(map[string]any{"apiVersion": "relay.cic.com/v1", "kind": "Workflow",
		"identity": map[string]any{"version": "1.0"}, "config": map[string]any{"name": "wf.m1.observe", "steps": steps}})
	require.NoError(t, err)
	write("components/workflow.yaml", wf)
	request, err := json.Marshal(map[string]any{"workflow_id": "wf.m1.observe@1.0", "source_digest": "git:demo-observation", "payload": json.RawMessage(c.approved)})
	require.NoError(t, err)
	write("request.json", request)
	// the other kinds of the demonstration: their own request (the same workflow, the approved input of the kind) and the three files of the
	// verifier's material that are the kind's own (the release policy, the trust and the primitive release are the same for all)
	for _, kind := range []string{"subnet", "instance"} {
		if !acceptanceHas(t, kind) {
			continue
		}
		kc := loadAcceptance(t, kind)
		kindRequest, err := json.Marshal(map[string]any{"workflow_id": "wf.m1.observe@1.0", "source_digest": "git:demo-observation", "payload": json.RawMessage(kc.approved)})
		require.NoError(t, err)
		write("request-"+kind+".json", kindRequest)
		write("verify/kinds/"+kind+"/materialization-manifest.json", kc.material.supplied.Manifest)
		write("verify/kinds/"+kind+"/materialization-signature.json", kc.material.supplied.Signature)
		write("verify/kinds/"+kind+"/authored-document.yaml", kc.material.supplied.Document)
		d.hasInstance = d.hasInstance || kind == "instance"
		require.Equal(t, string(c.policy), string(kc.policy), "the kinds share the one release policy")
		require.Equal(t, string(c.record), string(kc.record), "the kinds share the one primitive release")
	}

	// what the independent verifier is given; the send-policy and realization pins are written by the release writer's caller below
	m := c.material
	write("verify/release-policy.json", c.policy)
	write("verify/materialization-manifest.json", m.supplied.Manifest)
	write("verify/materialization-signature.json", m.supplied.Signature)
	write("verify/authored-document.yaml", m.supplied.Document)
	write("verify/materialization-trust.json", m.bundle)
	write("verify/primitive-release.yaml", c.record)
	write("verify/primitive-release-policy.json", c.policy)
	for path, rawFile := range grammarFiles(t) {
		write("verify/grammar/"+path, rawFile)
	}
	verifyBundle, err := json.Marshal(map[string]any{"kind": "CICTrustBundle", "bundle_version": 3, "issued_at": "2026-12-20T00:00:00Z",
		"authorities": []any{map[string]any{"key_id": rec.id, "roles": []string{"recorder:attest"}}}, "accepted_profiles": []any{},
		"accepted_evaluator_policies": []string{d.policyDigest}})
	require.NoError(t, err)
	write("verify/bundle.json", verifyBundle)
	write("verify/bundle.pin", []byte(trustbundle.Digest(verifyBundle)))
	stepPins := []string{}
	for _, s := range steps {
		stepPins = append(stepPins, evidencestore.Digest([]byte(s)))
	}
	pins, err := json.Marshal(map[string]any{"step_texts": stepPins, "release_policy": sha256Of(c.policy), "materialization_trust": sha256Of(m.bundle), "primitive_release_policy": sha256Of(c.policy)})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(pins, &d.pins))
	return d
}

// finish writes the pins the independent verifier is given, once the send policy and the realization context are written.
func (d *demoSemantic) finish(t *testing.T, write func(string, []byte), realization []byte) {
	t.Helper()
	require.NotEmpty(t, d.sendPolicy, "the send policy was adjusted")
	d.pins["send_policies"] = []string{d.sendPolicy}
	d.pins["realization_contexts"] = []string{boundrecord.Digest(realization)}
	// the operator's pin of how a reference resolution is recomputed from the ledger of the verified write evidence (not read from the evidence)
	refPolicy, err := json.Marshal(map[string]any{"realization_digest": boundrecord.Digest(realization), "scope_id": d.scope,
		"parent_schemas": map[string]string{"create_vcn": "cic:network:NetworkSpace", "create_subnet": "cic:network:Subnet"}})
	require.NoError(t, err)
	write("verify/reference-policy.json", refPolicy)
	d.pins["reference_policy"] = sha256Of(refPolicy)
	// the instance's observation is judged for the relation to its subnet too: the operator's pin of that relation (the member of the answer
	// that names the parent, and the create operation of the parent) is the instance's own, so that the other kinds' runs are not judged for it
	if d.hasInstance {
		withRel, err := json.Marshal(map[string]any{"realization_digest": boundrecord.Digest(realization), "scope_id": d.scope,
			"parent_schemas": map[string]string{"create_vcn": "cic:network:NetworkSpace", "create_subnet": "cic:network:Subnet"},
			"relations":      []map[string]string{{"observed_kind": "cic:compute:instance", "member": "subnetId", "parent_operation": "create_subnet"}}})
		require.NoError(t, err)
		write("verify/kinds/instance/reference-policy.json", withRel)
		instancePins := map[string]any{}
		for k, v := range d.pins {
			instancePins[k] = v
		}
		instancePins["reference_policy"] = sha256Of(withRel)
		raw, err := json.Marshal(instancePins)
		require.NoError(t, err)
		write("verify/kinds/instance/pins.json", raw)
	}
	out, err := json.Marshal(d.pins)
	require.NoError(t, err)
	write("verify/pins.json", out)
}

// restateContract makes the VCN contract the demonstration pins from the exported one. The tag member of the exported contract is
// create-only as a whole, which cannot be restored by an update. Its semantics are those the provider has: an update of the tags REPLACES
// the whole map, so every key is sent again (unchanged: carry). Only the tags the intent holds (env and team) are mutable; the correlation
// marker is carried unchanged, which an update must repeat from the observed state and cannot change, and every other tag is
// not covered by a pattern at all (so an observed tag of another name is refused by the derivation).
func (d *demoSemantic) restateContract(t *testing.T, exported []byte) {
	t.Helper()
	d.contract, d.oldDigest, d.newDigest = restatedTags(t, exported)
}

// restatedKind is the member contract of a further kind as the demonstration pins it, with the digests of the exported one and of it.
type restatedKind struct {
	file                 string
	contract             []byte
	oldDigest, newDigest string
}

// restateKindContract is restateContract for another kind's contract file (the same provider semantics of the tags: the update replaces the
// whole map).
func (d *demoSemantic) restateKindContract(t *testing.T, file string, exported []byte) {
	t.Helper()
	raw, oldDigest, newDigest := restatedTags(t, exported)
	d.kinds = append(d.kinds, restatedKind{file: file, contract: raw, oldDigest: oldDigest, newDigest: newDigest})
}

// restatedTags is the exported contract with its tag member restated, and the digests of both.
func restatedTags(t *testing.T, exported []byte) ([]byte, string, string) {
	t.Helper()
	var c map[string]any
	require.NoError(t, json.Unmarshal(exported, &c))
	var found bool
	for _, m := range c["members"].([]any) {
		mm := m.(map[string]any)
		if mm["body_member"] != "freeformTags" {
			continue
		}
		found = true
		mm["semantics"], mm["unchanged"] = "replace-whole-map", "carry"
		mm["mutable"], mm["create_only"] = []any{"freeformTags.env", "freeformTags.team"}, []any{}
		mm["carried"], mm["reserved"], mm["volatile"] = []any{"freeformTags.cic_approval"}, []any{}, []any{}
	}
	require.True(t, found, "the exported contract has the tag member")
	c["version"] = "0.2.0"
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	oldDigest, err := realizationrel.DigestOf(exported)
	require.NoError(t, err)
	newDigest, err := realizationrel.DigestOf(raw)
	require.NoError(t, err)
	return raw, oldDigest, newDigest
}
