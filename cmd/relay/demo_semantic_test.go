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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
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
	body = strings.ReplaceAll(body, `"`+vcnCompartment+`"`, `"`+d.scope+`"`)
	if demoVCNFiles[name] {
		body = strings.ReplaceAll(body, cwBind, d.binding)
	}
	if name != "hostsign.json" {
		return body
	}
	var pol hostsign.Policy
	require.NoError(t, json.Unmarshal([]byte(body), &pol))
	pol.Bindings[d.resource], pol.Bindings["prod-vcn"] = d.binding, d.binding
	delete(pol.Bindings, vcnID)
	pol.Operations["observe"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}
	out, err := json.Marshal(pol)
	require.NoError(t, err)
	d.sendPolicy = pol.Digest()
	return string(out)
}

// environment adds the evaluator and the recorder to the relay's environment and names the object's signing key.
func (d *demoSemantic) environment(env string) string {
	env = strings.ReplaceAll(env, "CIC_OCI_SIGN_KEY_ID=ten/usr/fp", "CIC_OCI_SIGN_KEY_ID="+d.keyID)
	return env + strings.Join([]string{"CIC_EVALUATOR_PATH=/engine", "CIC_EVALUATOR_SHA256=" + d.engineSHA, "CIC_EVALUATOR_POLICY=/operator/evaluator-policy.json",
		"CIC_EVIDENCE_REQUIRED=true", "CIC_TRACE_V2_RECORDER_KEY=/operator/recorder.pem", ""}, "\n")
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
		map[string]any{"imports": []any{map[string]any{"module": "cic-eval", "functions": []any{"evaluate", "keep"}}}}), bind, "cic:m1-bind@0.1.0")

	engineRaw := read(engine)
	d.engineSHA = boundrecord.Digest(engineRaw)
	evalPolicy, err := json.Marshal(map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version,
		"binding_modules": []evalpolicy.Module{{EnvelopeDigest: bindEnv, ProfileID: "cic:m1-bind@0.1.0", ProfileDigest: bindProfile}},
		"contracts":       []any{map[string]any{"contract_id": engineProcessContract, "evaluators": []any{map[string]string{"binary_sha256": d.engineSHA, "label": "demo"}}}}})
	require.NoError(t, err)
	write("operator/evaluator-policy.json", evalPolicy)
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
	out, err := json.Marshal(d.pins)
	require.NoError(t, err)
	write("verify/pins.json", out)
}
