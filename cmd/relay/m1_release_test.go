// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

// The synthetic module release of the M1 rehearsal: the real Oracle module under the profile its manifest pins, the
// binding and reference modules, their envelopes and profile signatures, the operator's trust inputs and the material the
// independent verifier takes. Every key is generated here and exists only in the output; it admits nothing real.
//
//	CIC_M1_RELEASE_OUT=<new dir> CIC_ORACLE_MODULE=<checkout> CIC_ENGINE_BIN=<binary> go test -run TestM1WriteSyntheticRelease ./cmd/relay/

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/trustbundle"
)

const m1AnyObject = "cic:m1:any-object"

func TestM1WriteSyntheticRelease(t *testing.T) {
	out, module, engine := os.Getenv("CIC_M1_RELEASE_OUT"), os.Getenv(oracleModuleEnv), os.Getenv("CIC_ENGINE_BIN")
	if out == "" {
		t.Skip("SKIPPED: CIC_M1_RELEASE_OUT is not set")
	}
	require.NoError(t, os.Mkdir(out, 0o755), "the output is a new directory")
	write := func(name string, b []byte) {
		p := filepath.Join(out, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, b, 0o644))
	}
	writeJSON := func(name string, v any) []byte {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		write(name, b)
		return b
	}
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		return b
	}

	// the provider object is the one the signed input names: the committed placeholders, or CIC_M1_VECTORS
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
	host, resource, scope := input.Binding.Host, input.Binding.Resource, input.Scope
	region := regexp.MustCompile(`^iaas\.([a-z0-9-]+)\.oraclecloud\.com$`).FindStringSubmatch(host)
	require.NotNil(t, region, "the signed host is a regional core services endpoint")
	realizationDoc, err := json.Marshal(map[string]any{"kind": "CICRealizationContext", "version": 1, "context_id": "oci-m1", "provider": "oci",
		"region": region[1], "host": host, "base_path": input.Binding.BasePath, "scope_id": scope})
	require.NoError(t, err)

	// --- trust: one synthetic root for the module signer, the profile signer and the stub endpoint ---
	signer := testModuleSigner(t)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.root.Raw})
	platform := append([]byte{}, rootPEM...)
	require.NoError(t, fs.WalkDir(os.DirFS("embedded/pki"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".pem" {
			return err
		}
		platform = append(platform, read(filepath.Join("embedded/pki", p))...)
		return nil
	}))
	write("pki/platform-ca.pem", platform)
	write("pki/source-ca.pem", rootPEM)
	profilePub, profileKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	profileSPKI, err := x509.MarshalPKIXPublicKey(profilePub)
	require.NoError(t, err)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := selfSignedTestRoot(t, "M1 stub endpoint CA", caKey)
	stubKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &stubKey.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(stubKey)
	require.NoError(t, err)
	write("stub/ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	write("stub/server.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...))
	for name, blocks := range map[string]string{"conformant": heldBlocks, "drift": `["10.0.0.0/16","10.1.0.0/16","10.2.0.0/16"]`} {
		write("stub/"+name+".json", []byte(strings.NewReplacer(bindVCN, resource, bindScope, scope).Replace(networkState(blocks, heldTags, noDefined))))
	}

	// what GetVcn really answers carries far more members than the compared ones: the documented set, once without and
	// once with the defined tags a tenancy's tag defaults add by themselves
	for name, defined := range map[string]string{"full": `{}`, "tagdefault": `{"Oracle-Tags":{"CreatedBy":"someone","CreatedOn":"2026-12-10T00:00:00.000Z"}}`} {
		var vcn map[string]any
		require.NoError(t, json.Unmarshal([]byte(strings.NewReplacer(bindVCN, resource, bindScope, scope).Replace(networkState(heldBlocks, heldTags, ""))), &vcn))
		for member, value := range map[string]any{"cidrBlock": "10.0.0.0/16", "displayName": "cic-poc-m1", "vcnDomainName": "prod.oraclevcn.com",
			"defaultDhcpOptionsId": "ocid1.dhcpoptions.oc1.x.y", "defaultRouteTableId": "ocid1.routetable.oc1.x.y", "defaultSecurityListId": "ocid1.securitylist.oc1.x.y",
			"timeCreated": "2026-12-10T00:00:00.000Z", "ipv6CidrBlocks": nil, "ipv6PrivateCidrBlocks": nil, "byoipv6CidrBlocks": nil, "securityAttributes": map[string]any{}} {
			vcn[member] = value
		}
		vcn["definedTags"] = json.RawMessage(defined)
		writeJSON("stub/"+name+".json", vcn)
	}

	// --- operator schemas: the module's own profile schemas, and one open object schema for the two local modules ---
	schemas := []map[string]any{}
	seen := map[string]bool{}
	anyObject := []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`)
	write("operator/any-object.json", anyObject)
	anyRef := map[string]any{"id": m1AnyObject, "digest": boundrecord.Digest(anyObject)}
	schemas = append(schemas, map[string]any{"id": m1AnyObject, "digest": boundrecord.Digest(anyObject), "body_file": "any-object.json"})

	// --- modules ---
	mods := &m1Modules{t: t, write: write, signer: signer, profileKey: profileKey, profileSPKI: profileSPKI, anyRef: anyRef}
	install, localProfile, localABI := mods.install, mods.localProfile, mods.localABI

	ref := localProfile("cic:m1-reference@0.1.0", "accept", "none")
	install("reference", "cic.reference", "1.0.0", buildReferenceModule(t), localABI("cic:m1-reference@0.1.0", ref, "accept", nil), ref, "cic:m1-reference@0.1.0")
	bind := localProfile("cic:m1-bind@0.1.0", "bind", cabinet.HostBoundaryEvaluate)
	bindEnv, bindProfile := install("bind", "e2e.bind", "1.0.0", buildBindModule(t), localABI("cic:m1-bind@0.1.0", bind, "bind",
		map[string]any{"imports": []any{map[string]any{"module": "cic-eval", "functions": []any{"evaluate", "keep", "references"}}}}), bind, "cic:m1-bind@0.1.0")

	var project map[string]any
	require.NoError(t, yaml.Unmarshal(read(filepath.Join(module, "project.yaml")), &project))
	oracleProfile := read(filepath.Join(module, "module", "abi-profile", "profile.json"))
	var p struct {
		ProfileID  string `json:"profile_id"`
		Operations []struct {
			Request  struct{ ID, Digest string } `json:"request_schema"`
			Response struct{ ID, Digest string } `json:"response_schema"`
		} `json:"operations"`
	}
	require.NoError(t, json.Unmarshal(oracleProfile, &p))
	for _, op := range p.Operations {
		for _, r := range []struct{ ID, Digest string }{op.Request, op.Response} {
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			file := r.ID[len("cic:provider:"):] + ".json"
			write("operator/"+file, read(filepath.Join(module, "module", "abi-profile", "schemas", file)))
			schemas = append(schemas, map[string]any{"id": r.ID, "digest": r.Digest, "body_file": file})
		}
	}
	install("oracle-cloud", "oracle-cloud", "0.1.0", read(filepath.Join(module, "module", "module.wasm")),
		map[string]any{"abi": project["abi"], "capability_manifest": project["capability_manifest"]}, oracleProfile, p.ProfileID)

	writeJSON("operator/operator.json", map[string]any{"kind": "AbiOperatorConfig", "version": 1,
		"limits": map[string]int{"max_request_bytes": 1048576, "max_response_bytes": 1048576, "timeout_ms": 60000}, "schemas": schemas})

	// --- send policy (observation only), realization context, evaluator policy, recorder key, trust bundle ---
	policy := hostsign.Policy{ObservationOnly: true,
		Hosts:      []string{host},
		Operations: map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: input.Binding.BasePath + "/vcns/{resource_id}", RetainResponse: true}},
		Bindings:   map[string]string{resource: input.Binding.Digest},
		Limits:     hostsign.Limits{TimeoutMS: 5000, MaxRequestBytes: 4096, MaxResponseBytes: 65536},
	}
	writeJSON("operator/send-policy.json", policy)
	write("operator/realization.json", realizationDoc)

	engineRaw := read(engine)
	evalPolicy := writeJSON("operator/evaluator-policy.json", map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version,
		"binding_modules": []evalpolicy.Module{{EnvelopeDigest: bindEnv, ProfileID: "cic:m1-bind@0.1.0", ProfileDigest: bindProfile}},
		"contracts":       []any{map[string]any{"contract_id": engineProcessContract, "evaluators": []any{map[string]string{"binary_sha256": boundrecord.Digest(engineRaw), "label": "m1"}}}}})

	rec := newE2EKey(t)
	recDER, err := x509.MarshalPKCS8PrivateKey(rec.priv)
	require.NoError(t, err)
	write("operator/recorder.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: recDER}))

	issued := time.Now().UTC().Format(time.RFC3339)
	bundle := writeJSON("operator/trust-bundle.json", map[string]any{"kind": "CICTrustBundle", "bundle_version": 1, "issued_at": issued,
		"authorities": []any{
			map[string]any{"key_id": signer.keyID, "roles": []string{"module:sign"}},
			map[string]any{"key_id": sha256Ref(profileSPKI), "roles": []string{"profile:sign"}},
		},
		"accepted_profiles": wirePins(mods.pins), "accepted_evaluator_policies": []string{evalpolicy.Digest(evalPolicy)}})

	// --- the workflow and its input ---
	semver := strings.NewReplacer("cic.reference@1.0.", "cic.reference@1.0.0.", "e2e.bind@1.0.", "e2e.bind@1.0.0.")
	steps := []string{semver.Replace(composedRead), composedObserve, semver.Replace(mappedBind)}
	wf, err := yaml.Marshal(map[string]any{"apiVersion": "relay.cic.com/v1", "kind": "Workflow",
		"identity": map[string]any{"version": "1.0"}, "config": map[string]any{"name": "wf.m1.observe", "steps": steps}})
	require.NoError(t, err)
	write("components/workflow.yaml", wf)
	// the published network schema of the acceptance case, with its correspondence and the primitive release (synthetic signers)
	writeJSON("request.json", map[string]any{"workflow_id": "wf.m1.observe@1.0", "source_digest": "git:m1-observation", "payload": json.RawMessage(c.approved)})

	// --- what the independent verifier is given ---
	m := c.material
	write("verify/release-policy.json", c.policy)
	write("verify/materialization-manifest.json", m.supplied.Manifest)
	write("verify/materialization-signature.json", m.supplied.Signature)
	write("verify/authored-document.yaml", m.supplied.Document)
	write("verify/materialization-trust.json", m.bundle)
	write("verify/primitive-release.yaml", c.record)
	write("verify/primitive-release-policy.json", c.policy)
	for path, raw := range grammarFiles(t) {
		write("verify/grammar/"+path, raw)
	}
	verifyBundle := writeJSON("verify/bundle.json", map[string]any{"kind": "CICTrustBundle", "bundle_version": 3, "issued_at": issued,
		"authorities": []any{map[string]any{"key_id": rec.id, "roles": []string{"recorder:attest"}}}, "accepted_profiles": []any{},
		"accepted_evaluator_policies": []string{evalpolicy.Digest(evalPolicy)}})
	stepPins := []string{}
	for _, s := range steps {
		stepPins = append(stepPins, evidencestore.Digest([]byte(s)))
	}
	writeJSON("verify/pins.json", map[string]any{"send_policies": []string{policy.Digest()}, "realization_contexts": []string{boundrecord.Digest(realizationDoc)},
		"step_texts": stepPins, "release_policy": sha256Of(c.policy), "materialization_trust": sha256Of(m.bundle), "primitive_release_policy": sha256Of(c.policy)})
	write("verify/bundle.pin", []byte(trustbundle.Digest(verifyBundle)))

	writeJSON("env.json", map[string]string{"CIC_TRUST_BUNDLE_PIN": trustbundle.Digest(bundle), "CIC_REALIZATION_CONTEXT_PIN": boundrecord.Digest(realizationDoc),
		"CIC_EVALUATOR_SHA256": boundrecord.Digest(engineRaw), "HOST": host, "KEY_ID": input.Binding.KeyID})
}

// wirePins is the bundle's spelling of the accepted profiles.
func wirePins(pins []trustbundle.Profile) []map[string]string {
	out := []map[string]string{}
	for _, p := range pins {
		out = append(out, map[string]string{"id": p.ID, "digest": p.Digest})
	}
	return out
}

// m1Modules installs modules in the form the relay's component loader reads them: the manifest with its envelope signed by the module
// signer, the wasm, and the ABI profile with its signature by the profile signer. The M1 release and the demonstration's release use it
// alike, so that a module is admitted by one mechanism.
type m1Modules struct {
	t           *testing.T
	write       func(name string, b []byte)
	signer      *envelopeSigner
	profileKey  ed25519.PrivateKey
	profileSPKI []byte
	// anyRef is the open object schema of the local modules.
	anyRef map[string]any
	// pins collects the accepted profile of every installed module, in the order of installation.
	pins []trustbundle.Profile
}

// install writes one module under components/ and records its profile pin; it answers the envelope digest and the profile digest.
func (m *m1Modules) install(base, name, version string, wasm []byte, extra map[string]any, profile []byte, profileID string) (envDigest, profileDigest string) {
	t := m.t
	profileDigest = cabinet.ProfileDigest(profile)
	doc := map[string]any{"apiVersion": "relay.cic.com/v1", "kind": "Module", "type": "wasm",
		"metadata":   map[string]any{"name": name, "version": version, "buildHash": hexSHA(wasm)},
		"wasmDigest": hexSHA(wasm), "wasmSize": len(wasm)}
	for k, v := range extra {
		doc[k] = v
	}
	manifest, err := yaml.Marshal(doc)
	require.NoError(t, err)
	fsys := fstest.MapFS{base + ".yaml": {Data: manifest}, base + ".wasm": {Data: wasm}}
	envDigest = addEnvelope(t, fsys, base+".yaml", m.signer, nil)
	sig := ed25519.Sign(m.profileKey, cabinet.ProfileSignedBytes(profile, sha256Ref(m.profileSPKI), algEd25519))
	fsys[base+profileSuffix] = &fstest.MapFile{Data: profile}
	fsys[base+profileSigSuffix] = &fstest.MapFile{Data: []byte(base64.StdEncoding.EncodeToString(sig) + "\n")}
	fsys[base+profileSPKISuffix] = &fstest.MapFile{Data: m.profileSPKI}
	for file, f := range fsys {
		m.write("components/"+file, f.Data)
	}
	m.pins = append(m.pins, trustbundle.Profile{ID: profileID, Digest: profileDigest})
	return envDigest, profileDigest
}

// localProfile is the ABI profile of a local module with one operation over the open object schema.
func (m *m1Modules) localProfile(id, op, boundary string) []byte {
	b, err := json.Marshal(map[string]any{"kind": "AbiProfile", "profile_version": 1, "profile_id": id,
		"required_host_capabilities": []any{}, "lifecycle": map[string]any{"initialize": cabinet.LifecycleWASIReactor},
		"limits":     map[string]any{"max_request_bytes": 1048576, "max_response_bytes": 262144, "timeout_ms": 30000},
		"operations": []any{map[string]any{"name": op, "host_boundary": boundary, "effect": "local", "request_schema": m.anyRef, "response_schema": m.anyRef}}})
	require.NoError(m.t, err)
	return b
}

// localABI is the abi member of a local module's manifest.
func (m *m1Modules) localABI(id string, profile []byte, op string, extra map[string]any) map[string]any {
	abi := map[string]any{"profile": map[string]any{"id": id, "digest": cabinet.ProfileDigest(profile)}, "operations": []any{op}}
	for k, v := range extra {
		abi[k] = v
	}
	return map[string]any{"abi": abi}
}
