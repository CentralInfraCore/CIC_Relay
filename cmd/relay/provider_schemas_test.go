package main

// The provider operation payload schemas of the observation PoC (describe and observe), in the closed subset pkg/schemalite
// supports. They are checked against what the module REALLY produces (samples dumped from the module's own types) and against
// a negative for every constraint they carry.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/schemalite"
)

const providerSchemaDir = "testdata/provider-schemas"

func readProviderFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(providerSchemaDir, name))
	require.NoError(t, err)
	return b
}

func providerSchema(t *testing.T, id string) *schemalite.Schema {
	t.Helper()
	s, err := schemalite.Compile(readProviderFile(t, id+".json"))
	require.NoError(t, err, "the schema is inside the supported subset")
	return s
}

// the digest recorded for a schema is the sha256 of its file: the address the profile pins
func TestProviderSchemaDigestsAreTheFilesDigests(t *testing.T) {
	var d map[string]string
	require.NoError(t, json.Unmarshal(readProviderFile(t, "digests.json"), &d))
	require.Len(t, d, 16)
	for id, digest := range d {
		assert.Equal(t, sha256Ref(readProviderFile(t, id+".json")), digest, id)
	}
}

func TestRealModuleOutputsConformAndMalformedOnesDoNot(t *testing.T) {
	describeReq := providerSchema(t, "describe-request")
	manifest := providerSchema(t, "module-manifest")
	observeReq := providerSchema(t, "observe-request")
	observation := providerSchema(t, "observation")

	assert.NoError(t, describeReq.Validate([]byte(`{}`)))
	assert.Error(t, describeReq.Validate([]byte(`{"k":"v"}`)), "describe takes no parameters")
	assert.Error(t, describeReq.Validate([]byte(`[]`)))

	assert.NoError(t, manifest.Validate(readProviderFile(t, "sample-describe.json")), "the module's real describe answer")
	assert.NoError(t, manifest.Validate(readProviderFile(t, "sample-error.json")), "a provider error arm is a valid answer")
	assert.NoError(t, observation.Validate(readProviderFile(t, "sample-observation.json")), "the module's real observe answer")
	assert.NoError(t, observation.Validate(readProviderFile(t, "sample-error.json")))
	assert.NoError(t, observeReq.Validate(readProviderFile(t, "sample-observe-request.json")))
	assert.Error(t, observation.Validate(readProviderFile(t, "sample-describe.json")), "a describe answer is not an observation")
	assert.Error(t, manifest.Validate(readProviderFile(t, "sample-observation.json")), "an observation is not a manifest")
}

// mutate decodes a sample, lets f change it and returns the JSON again.
func mutate(t *testing.T, sample string, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(readProviderFile(t, sample), &m))
	f(m)
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return b
}

func TestObserveRequestNegatives(t *testing.T) {
	s := providerSchema(t, "observe-request")
	binding := func(m map[string]any) map[string]any { return m["binding"].(map[string]any) }
	cases := map[string]func(m map[string]any){
		"no kind":                    func(m map[string]any) { delete(m, "kind") },
		"no binding":                 func(m map[string]any) { delete(m, "binding") },
		"kind is not a cic kind":     func(m map[string]any) { m["kind"] = "vcn" },
		"unknown top-level field":    func(m map[string]any) { m["extra"] = 1 },
		"no host":                    func(m map[string]any) { delete(binding(m), "host") },
		"host with a port":           func(m map[string]any) { binding(m)["host"] = "iaas.eu-frankfurt-1.oraclecloud.com:443" },
		"host with a path":           func(m map[string]any) { binding(m)["host"] = "iaas.oraclecloud.com/x" },
		"uppercase host":             func(m map[string]any) { binding(m)["host"] = "IAAS.oraclecloud.com" },
		"base path is not a version": func(m map[string]any) { binding(m)["base_path"] = "/core" },
		"base path with a suffix":    func(m map[string]any) { binding(m)["base_path"] = "/20160918/x" },
		"empty key id":               func(m map[string]any) { binding(m)["key_id"] = "" },
		"key id with whitespace":     func(m map[string]any) { binding(m)["key_id"] = "a b" },
		"no binding digest":          func(m map[string]any) { delete(binding(m), "binding_digest") },
		"short binding digest":       func(m map[string]any) { binding(m)["binding_digest"] = "sha256:ab" },
		"uppercase binding digest": func(m map[string]any) {
			binding(m)["binding_digest"] = "sha256:ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
		},
		"resource id is not an OCID":  func(m map[string]any) { binding(m)["resource_id"] = "vcn-1" },
		"resource id with a path":     func(m map[string]any) { binding(m)["resource_id"] = "ocid1.vcn.oc1..aaaa/../x" },
		"no resource id":              func(m map[string]any) { delete(binding(m), "resource_id") },
		"key material in the binding": func(m map[string]any) { binding(m)["private_key"] = "-----BEGIN" },
		"revision of the wrong type":  func(m map[string]any) { binding(m)["revision"] = 7 },
	}
	require.NoError(t, s.Validate(readProviderFile(t, "sample-observe-request.json")), "positive control")
	for name, f := range cases {
		t.Run(name, func(t *testing.T) { assert.Error(t, s.Validate(mutate(t, "sample-observe-request.json", f))) })
	}
	assert.NoError(t, s.Validate(mutate(t, "sample-observe-request.json", func(m map[string]any) { delete(binding(m), "revision") })), "the revision is optional")
	assert.NoError(t, s.Validate(mutate(t, "sample-observe-request.json", func(m map[string]any) { binding(m)["resource_id"] = "ocid1.compartment.oc1..aaaa" })), "an OCID with an empty region")
}

func TestObservationAndManifestNegatives(t *testing.T) {
	obs, man := providerSchema(t, "observation"), providerSchema(t, "module-manifest")
	result := func(m map[string]any) map[string]any { return m["result"].(map[string]any) }
	for name, f := range map[string]func(m map[string]any){
		"unknown status":                      func(m map[string]any) { m["status"] = "maybe" },
		"no status":                           func(m map[string]any) { delete(m, "status") },
		"unknown top-level field":             func(m map[string]any) { m["extra"] = true },
		"state is not an object":              func(m map[string]any) { result(m)["state"] = "x" },
		"no effective config":                 func(m map[string]any) { delete(result(m), "effective_config") },
		"no provider metadata":                func(m map[string]any) { delete(result(m), "provider_metadata") },
		"metadata resource id is not an OCID": func(m map[string]any) { result(m)["provider_metadata"].(map[string]any)["resource_id"] = "x" },
		"unknown result field":                func(m map[string]any) { result(m)["secret"] = "x" },
	} {
		t.Run("observation: "+name, func(t *testing.T) { assert.Error(t, obs.Validate(mutate(t, "sample-observation.json", f))) })
	}
	for name, f := range map[string]func(m map[string]any){
		"no abi version":                  func(m map[string]any) { delete(result(m), "abi_version") },
		"abi version malformed":           func(m map[string]any) { result(m)["abi_version"] = "v1" },
		"unknown operation":               func(m map[string]any) { result(m)["operations"] = []any{"destroy-everything"} },
		"no operations":                   func(m map[string]any) { result(m)["operations"] = []any{} },
		"resource kind malformed":         func(m map[string]any) { result(m)["resource_kinds"] = []any{"vcn"} },
		"imports entry without functions": func(m map[string]any) { result(m)["imports"] = []any{map[string]any{"module": "cic-flow"}} },
		"no required capabilities":        func(m map[string]any) { delete(result(m), "required_capabilities") },
	} {
		t.Run("manifest: "+name, func(t *testing.T) { assert.Error(t, man.Validate(mutate(t, "sample-describe.json", f))) })
	}
	// the error arm: every field is typed, the class is the module's own vocabulary
	for name, f := range map[string]func(m map[string]any){
		"unknown error class": func(m map[string]any) { m["error"].(map[string]any)["class"] = "weird" },
		"no message":          func(m map[string]any) { delete(m["error"].(map[string]any), "message") },
		"no retryable flag":   func(m map[string]any) { delete(m["error"].(map[string]any), "retryable") },
		"retryable as string": func(m map[string]any) { m["error"].(map[string]any)["retryable"] = "no" },
	} {
		t.Run("error arm: "+name, func(t *testing.T) { assert.Error(t, obs.Validate(mutate(t, "sample-error.json", f))) })
	}
}

// The status-arm condition (owner's six cases, and the counterexample that used to pass): status ok needs a conforming result,
// status error needs a conforming error, an unknown status or a wrongly typed arm is refused, and an arm that contradicts its
// status is refused. Both response schemas (describe and observe) carry it.
func TestProviderResultArmsAreEnforced(t *testing.T) {
	for _, c := range []struct {
		schema, okSample string
	}{{"module-manifest", "sample-describe.json"}, {"observation", "sample-observation.json"}} {
		s := providerSchema(t, c.schema)
		check := func(name, doc string, wantOK bool) {
			err := s.Validate([]byte(doc))
			if wantOK {
				assert.NoError(t, err, c.schema+": "+name)
			} else {
				assert.Error(t, err, c.schema+": "+name)
			}
		}
		okDoc := string(readProviderFile(t, c.okSample))
		errDoc := string(readProviderFile(t, "sample-error.json"))
		check("status ok, a valid result", okDoc, true)
		check("status ok, no result (the old counterexample)", `{"status":"ok"}`, false)
		check("status error, a valid error", errDoc, true)
		check("status error, no error", `{"status":"error"}`, false)
		check("unknown status", `{"status":"maybe"}`, false)
		check("no status", `{}`, false)
		check("status ok, a result of the wrong type", `{"status":"ok","result":"x"}`, false)
		check("status ok, a null result", `{"status":"ok","result":null}`, false)
		check("status error, an error of the wrong type", `{"status":"error","error":"boom"}`, false)
		check("status error, an error missing its message", `{"status":"error","error":{"class":"internal","retryable":false}}`, false)
		check("status ok that also carries an error", `{"status":"ok","result":`+resultOf(t, okDoc)+`,"error":{"class":"internal","retryable":false,"message":"m"}}`, false)
		check("status error that also carries a result", `{"status":"error","error":{"class":"internal","retryable":false,"message":"m"},"result":`+resultOf(t, okDoc)+`}`, false)
	}
}

// resultOf extracts the result member of an ok document as JSON.
func resultOf(t *testing.T, doc string) string {
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(doc), &m))
	return string(m["result"])
}
