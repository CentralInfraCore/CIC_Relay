package main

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
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/releaseadmission"
	"centralrelay/pkg/trustbundle"
)

// The inputs of the demonstration's release writer. It is skipped unless CIC_DEMO_RELEASE_OUT names a new directory.
const (
	// demoReleaseOutEnv is the new directory the release material is written to.
	demoReleaseOutEnv = "CIC_DEMO_RELEASE_OUT"
	// demoTemplateEnv is the directory TestExportDemoConfiguration wrote (config/, env.template, export-manifest.json).
	demoTemplateEnv = "CIC_DEMO_TEMPLATE_DIR"
	// demoEngineEnv is the evaluator binary of the semantic chain; with it the release also carries the bind and reference modules, the
	// evaluator policy, the workflow and the material of the independent verifier. CIC_M1_VECTORS names the signed material of the object.
	demoEngineEnv = "CIC_DEMO_ENGINE_BIN"
	// demoMountEnv is the directory the relay container sees the configuration under (the value of the @CONFIG@ placeholder).
	demoMountEnv = "CIC_DEMO_MOUNT"
)

// demoRoot is the name every certificate of the demonstration's own PKI carries, so that no reader takes one for a CIC trust anchor.
const demoRoot = "CIC DEMO synthetic root - NOT A CIC TRUST ANCHOR"

// TestDemoWriteRelease writes, for one run of the demonstration, everything the relay binary is started on and nothing that
// decides a result: a PKI of its own (root, module signer, profile signer, a stub endpoint CA), the Oracle module installed under
// its real manifest, ABI profile and the envelope signed by the module signer, the operator inputs of the existing admission
// (schemas, trust bundle, realization context), the keys the demonstration's Approvals are signed with, and the relay's
// environment. Every key is generated here, at run time, and admits nothing outside the run. The modules are admitted by the
// relay's own admission path when it starts; nothing here marks one admitted.
func TestDemoWriteRelease(t *testing.T) {
	out := os.Getenv(demoReleaseOutEnv)
	if out == "" {
		t.Skip(demoReleaseOutEnv + " is not set")
	}
	tmpl, mount := os.Getenv(demoTemplateEnv), os.Getenv(demoMountEnv)
	module, wasmPath := os.Getenv(oracleModuleEnv), os.Getenv(oracleWasmEnv)
	require.NotEmpty(t, tmpl, demoTemplateEnv)
	require.NotEmpty(t, mount, demoMountEnv)
	require.NotEmpty(t, module)
	require.NotEmpty(t, wasmPath)
	require.NoError(t, os.Mkdir(out, 0o700), "the output is a new directory")
	write := func(name string, b []byte) {
		p := filepath.Join(out, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, b, 0o600))
	}
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		return b
	}
	writeJSON := func(name string, v any) []byte {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		write(name, b)
		return b
	}
	var manifestDoc struct {
		Host string `json:"provider_host"`
	}
	require.NoError(t, json.Unmarshal(read(filepath.Join(tmpl, "export-manifest.json")), &manifestDoc))
	host := manifestDoc.Host
	region := regexp.MustCompile(`^iaas\.([a-z0-9-]+)\.oraclecloud\.com$`).FindStringSubmatch(host)
	require.NotNil(t, region)

	// --- the PKI of the run: one synthetic root issues the module signer; it is the platform trust store and the provenance anchor ---
	signer := newECDSATestSigner(t, demoRoot)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.root.Raw})
	write("pki/platform-ca.pem", rootPEM)
	write("pki/source-ca.pem", rootPEM)
	profilePub, profileKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	profileSPKI, err := x509.MarshalPKIXPublicKey(profilePub)
	require.NoError(t, err)

	// the stub endpoint: its own CA, a server certificate for the provider host (the name resolves only on the isolated network)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := selfSignedTestRoot(t, "CIC DEMO stub endpoint CA - NOT A CIC TRUST ANCHOR", caKey)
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

	// --- the keys the run's Decisions and Approvals are signed with, and the host-record log key ---
	newP256 := func(name string) (id string, spki []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		spki, err = x509.MarshalPKIXPublicKey(&k.PublicKey)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		write("runtime/"+name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		return releaseadmission.KeyID(spki), spki
	}
	approverID, approverSPKI := newP256("approver")
	writerID, writerSPKI := newP256("writer")
	writeJSON("runtime/approver-keys.json", map[string]string{approverID: base64.StdEncoding.EncodeToString(approverSPKI), writerID: base64.StdEncoding.EncodeToString(writerSPKI)})
	logKey := make([]byte, 32)
	_, err = rand.Read(logKey)
	require.NoError(t, err)
	write("runtime/log.key", logKey)

	// --- the Oracle module, installed as the relay's component loader reads it ---
	wasm := read(wasmPath)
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
	mods := &m1Modules{t: t, write: write, signer: signer, profileKey: profileKey, profileSPKI: profileSPKI}
	engine := os.Getenv(demoEngineEnv)
	var sem *demoSemantic
	if engine != "" {
		sem = demoSemanticRelease(t, mods, write, read, engine, host, region[1])
	}
	oracleABI := map[string]any{"abi": project["abi"], "capability_manifest": project["capability_manifest"]}
	mods.install("oracle-cloud", "oracle-cloud", "0.1.0", wasm, oracleABI, oracleProfile, p.ProfileID)

	// --- the operator's inputs of the existing admission ---
	schemas := []map[string]any{}
	seen := map[string]bool{}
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
	if sem != nil {
		schemas = append(schemas, sem.schemas...)
	}
	writeJSON("operator/operator.json", map[string]any{"kind": "AbiOperatorConfig", "version": 1,
		"limits": map[string]int{"max_request_bytes": 1048576, "max_response_bytes": 1048576, "timeout_ms": 60000}, "schemas": schemas})
	realization := writeJSON("operator/realization.json", map[string]any{"kind": "CICRealizationContext", "version": 1, "context_id": "oci-demo", "provider": "oci",
		"region": region[1], "host": host, "base_path": "/20160918", "scope_id": demoScope(sem)})
	accepted := []string(nil)
	if sem != nil {
		accepted = []string{sem.policyDigest}
	}
	bundle := writeJSON("runtime/bundle.json", map[string]any{"kind": "CICTrustBundle", "bundle_version": 1, "issued_at": time.Now().UTC().Format(time.RFC3339),
		"accepted_evaluator_policies": accepted,
		"authorities": []any{
			map[string]any{"key_id": signer.keyID, "roles": []string{"module:sign"}},
			map[string]any{"key_id": sha256Ref(profileSPKI), "roles": []string{"profile:sign"}},
			map[string]any{"key_id": approverID, "roles": []string{"change:approve"}},
			map[string]any{"key_id": writerID, "roles": []string{"change:write"}},
		},
		"accepted_profiles": wirePins(mods.pins)})
	pin := trustbundle.Digest(bundle)

	// --- the configuration the tested flow runs on, with the run's own values in the placeholders ---
	fill := strings.NewReplacer(demoConfigDir, mount+"/config", demoWriterKey, writerID, demoBundlePin, pin,
		demoStateDir, "/run-demo/state", demoRuntimeDir, "/runtime")
	if sem != nil {
		sem.restateContract(t, read(filepath.Join(tmpl, "config", "contract.json")))
		sem.restateKindContract(t, "subnet-contract.json", read(filepath.Join(tmpl, "config", "subnet-contract.json")))
		sem.restateKindContract(t, "instance-contract.json", read(filepath.Join(tmpl, "config", "instance-contract.json")))
	}
	entries, err := os.ReadDir(filepath.Join(tmpl, "config"))
	require.NoError(t, err)
	for _, e := range entries {
		body := fill.Replace(string(read(filepath.Join(tmpl, "config", e.Name()))))
		if sem != nil {
			body = sem.adjust(t, e.Name(), body)
		}
		write("config/"+e.Name(), []byte(body))
	}
	envLines := fill.Replace(string(read(filepath.Join(tmpl, "env.template"))))
	envLines += strings.Join([]string{
		"CIC_TRUST_MODE=prod", "CIC_CRL_REQUIRED_ISSUERS=none", "CIC_PLATFORM_CA_BUNDLE=/pki/platform-ca.pem", "CIC_SOURCE_CA_BUNDLE=/pki/source-ca.pem",
		"CIC_TRUST_BUNDLE_PIN_UNUSED=", "CIC_ABI_OPERATOR_CONFIG=/operator/operator.json", "CIC_ABI_GENERIC_DISPATCH=true",
		"CIC_ABI_ALLOWED_EFFECTS=local,external-read,external-write", "CIC_REALIZATION_CONTEXT=/operator/realization.json",
		"CIC_REALIZATION_CONTEXT_PIN=" + boundrecord.Digest(realization), "CIC_OCI_SIGN_MOUNT=transit", "CIC_OCI_SIGN_KEY=oci-controlled-write", ""}, "\n")
	envLines = strings.ReplaceAll(envLines, "CIC_TRUST_BUNDLE_PIN_UNUSED=\n", "")
	if sem != nil {
		envLines = sem.environment(envLines)
	}
	write("relay.env", []byte(envLines))
	if sem != nil {
		sem.finish(t, write, realization)
	}
	writeJSON("release.json", map[string]string{"trust_bundle_pin": pin, "module_signer_key_id": signer.keyID, "profile_signer_key_id": sha256Ref(profileSPKI),
		"approver_key_id": approverID, "writer_key_id": writerID, "wasm_sha256": "sha256:" + hexSHA(wasm), "manifest_sha256": sha256Ref(read(filepath.Join(out, "components", "oracle-cloud.yaml"))),
		"profile_digest": cabinet.ProfileDigest(oracleProfile), "engine_sha256": demoEngineSHA(sem), "vcn_resource_id": demoField(sem, "resource"), "vcn_scope_id": demoField(sem, "scope"), "vcn_binding_digest": demoField(sem, "binding"), "vcn_key_id": demoField(sem, "key"), "realization_pin": boundrecord.Digest(realization), "provider_host": host})
}
