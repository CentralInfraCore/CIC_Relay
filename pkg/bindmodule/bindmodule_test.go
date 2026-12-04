// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package bindmodule

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
)

const (
	vcnID    = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexample"
	vcnScope = "ocid1.compartment.oc1..bbbbbbbbexample"
	verdict  = `{"object":"CONFORMANT","conformance_plan_digest":"sha256:aaaa","observation_digest":"sha256:bbbb"}`
	pin      = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
)

func input(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	object := "sha256:" + strings.Repeat("1", 64)
	receipt := `{"materialization":{"input_digest":"sha256:2222","output_digest":"` + object + `"}}`
	verifiers := map[string]any{}
	for _, link := range []string{"schema", "object", "receipt", "evidence", "map", "request", "observation"} {
		verifiers[link] = map[string]any{"id": "test", "version": "1", "source_pin": "test@1"}
	}
	m := map[string]any{
		"schema_b64":            b64("spec:\n  config_surface:\n    nodes:\n      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n        mandatory: true\n"),
		"object_projection_b64": b64(`{"fields":[{"key":"displayName","provenance":"authored","value":"prod-vcn"}]}`),
		"receipt_b64":           b64(receipt),
		"evidence_b64":          b64(`{"element_evidence":{"applied_defaults":[],"evidence_schema_version":1,"output_digest":"` + object + `","receipt_digest":"` + boundrecord.Digest([]byte(receipt)) + `"}}`),
		"observation_b64":       b64(`{"state":{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","displayName":"prod-vcn"},"effective_config":{},"provider_metadata":{"resource_id":"` + vcnID + `"}}`),
		"scope_id":              vcnScope, "observed_kind": "cic:network:vcn", "requested_resource_id": vcnID, "registry_commit": "6db77d4", "verifiers": verifiers,
	}
	if change != nil {
		change(m)
	}
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	return raw
}

// honest answers a call as the host does; change corrupts the answer.
func honest(t *testing.T, calls *[]map[string]string, change func(a *evalhost.Answer)) Evaluate {
	return func(call []byte) ([]byte, error) {
		var c map[string]string
		require.NoError(t, json.Unmarshal(call, &c))
		*calls = append(*calls, c)
		request, err := base64.StdEncoding.DecodeString(c["request_b64"])
		require.NoError(t, err)
		a := evalhost.Answer{OK: true, Response: []byte("answer"), Verdict: []byte(verdict), RequestSHA256: boundrecord.Digest(request),
			ResponseSHA256: boundrecord.Digest([]byte("answer")), VerdictDigest: boundrecord.Digest([]byte(verdict)), BinarySHA256: pin, EngineName: "e"}
		if change != nil {
			change(&a)
		}
		return json.Marshal(a)
	}
}

func TestABindingAsksOnceAndGivesTheSealedRecord(t *testing.T) {
	var calls []map[string]string
	bound, err := Bind(input(t, nil), honest(t, &calls, nil))
	require.Nil(t, err)
	require.Len(t, calls, 1)
	assert.Equal(t, ContractID, calls[0]["contract_id"])
	recordBytes := bound.Objects[len(bound.Objects)-1]
	var record boundrecord.Record
	require.NoError(t, json.Unmarshal(recordBytes, &record))
	assert.Equal(t, string(record.Bytes()), string(recordBytes))
	assert.Equal(t, Output{Kind: OutputKind, Version: OutputVersion, BindingDigest: record.BindingDigest,
		RecordDigest: boundrecord.Digest(recordBytes), VerdictObject: "CONFORMANT"}, bound.Output)
	sent, derr := base64.StdEncoding.DecodeString(calls[0]["input_binding_b64"])
	require.NoError(t, derr)
	assert.Equal(t, string(record.Input.Bytes()), string(sent), "the record closes the binding the host was given")
	assert.Equal(t, pin, record.Result.BinaryDigest)

	// every locator of the record names bytes the module hands on; the object's link is Forms' digest over the projection
	held := map[string]bool{}
	for _, o := range bound.Objects {
		held["cas:"+boundrecord.Digest(o)] = true
	}
	in := record.Input
	for _, l := range []string{in.Schema.Locator, in.Object.Locator, in.Receipt.Locator, in.Evidence.Locator, in.Map.Locator,
		in.Observation.Locator, in.Request.Locator, record.Result.VerdictLocator} {
		assert.True(t, held[l], l)
	}

	// the same input gives the same bytes
	again, err := Bind(input(t, nil), honest(t, &calls, nil))
	require.Nil(t, err)
	assert.Equal(t, bound.Output, again.Output)
}

func TestAnInputOfAnotherFormIsRefusedBeforeAnyCall(t *testing.T) {
	for name, c := range map[string]struct {
		raw  []byte
		code string
	}{
		"not JSON":             {[]byte("x"), CodeInputInvalid},
		"an unknown member":    {input(t, func(m map[string]any) { m["extra"] = 1 }), CodeInputInvalid},
		"a member missing":     {input(t, func(m map[string]any) { delete(m, "scope_id") }), CodeInputInvalid},
		"a wrong type":         {input(t, func(m map[string]any) { m["scope_id"] = 1 }), CodeInputInvalid},
		"not base64":           {input(t, func(m map[string]any) { m["schema_b64"] = "!" }), CodeInputInvalid},
		"empty bytes":          {input(t, func(m map[string]any) { m["receipt_b64"] = "" }), CodeInputInvalid},
		"an unmappable object": {input(t, func(m map[string]any) { m["object_projection_b64"] = "e30=" }), boundrecord.CodeMap},
		"another scope":        {input(t, func(m map[string]any) { m["scope_id"] = "other" }), boundrecord.CodeObservation},
		"a verifier missing":   {input(t, func(m map[string]any) { delete(m["verifiers"].(map[string]any), "schema") }), boundrecord.CodeIncomplete},
	} {
		var calls []map[string]string
		bound, err := Bind(c.raw, honest(t, &calls, nil))
		require.NotNil(t, err, name)
		assert.Nil(t, bound, name)
		assert.Equal(t, c.code, err.Code, "%s: %s", name, err)
		assert.Empty(t, calls, name)
	}
}

func TestOnlyAnAnswerToThisRequestIsBound(t *testing.T) {
	for name, c := range map[string]struct {
		change func(a *evalhost.Answer)
		code   string
	}{
		"refused with a code":    {func(a *evalhost.Answer) { *a = evalhost.Answer{Code: evalhost.CodeUnauthorized} }, evalhost.CodeUnauthorized},
		"refused without a code": {func(a *evalhost.Answer) { *a = evalhost.Answer{} }, CodeHost},
		"another request":        {func(a *evalhost.Answer) { a.RequestSHA256 = pin }, CodeHost},
		"another verdict":        {func(a *evalhost.Answer) { a.Verdict = []byte(`{"object":"DRIFT"}`) }, CodeHost},
		"another response":       {func(a *evalhost.Answer) { a.Response = []byte("other") }, CodeHost},
		"no binary":              {func(a *evalhost.Answer) { a.BinarySHA256 = "" }, CodeHost},
		"an unreadable verdict": {func(a *evalhost.Answer) {
			a.Verdict, a.VerdictDigest = []byte("x"), boundrecord.Digest([]byte("x"))
		}, boundrecord.CodeVerdict},
		"a verdict without its facts": {func(a *evalhost.Answer) {
			a.Verdict, a.VerdictDigest = []byte("{}"), boundrecord.Digest([]byte("{}"))
		}, boundrecord.CodeIncomplete},
	} {
		var calls []map[string]string
		bound, err := Bind(input(t, nil), honest(t, &calls, c.change))
		require.NotNil(t, err, name)
		assert.Nil(t, bound, name)
		assert.Equal(t, c.code, err.Code, "%s: %s", name, err)
		assert.Len(t, calls, 1, name)
		assert.Contains(t, err.Error(), c.code)
	}
	for name, e := range map[string]Evaluate{
		"no answer": func([]byte) ([]byte, error) { return nil, errors.New("gone") },
		"not JSON":  func([]byte) ([]byte, error) { return []byte("x"), nil },
	} {
		_, err := Bind(input(t, nil), e)
		require.NotNil(t, err, name)
		assert.Equal(t, CodeHost, err.Code, name)
	}
}

// The module's rules are the ones the observation derivation is tested with.
func TestTheEmbeddedRulesAreThePinnedOnes(t *testing.T) {
	raw, err := os.ReadFile("../observation/testdata/coverage-rules.json")
	require.NoError(t, err)
	assert.Equal(t, string(raw), string(rulesFile))
	assert.Equal(t, RulesDigest, boundrecord.Digest(rulesFile))
}
