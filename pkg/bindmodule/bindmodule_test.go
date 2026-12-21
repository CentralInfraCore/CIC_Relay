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
	"centralrelay/pkg/refresolve"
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
	bound, err := Bind(input(t, nil), honest(t, &calls, nil), holding(nil), nil)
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
	again, err := Bind(input(t, nil), honest(t, &calls, nil), holding(nil), nil)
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
		bound, err := Bind(c.raw, honest(t, &calls, nil), holding(nil), nil)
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
		bound, err := Bind(input(t, nil), honest(t, &calls, c.change), holding(nil), nil)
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
		_, err := Bind(input(t, nil), e, holding(nil), nil)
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

// holding collects what it is handed, as the host does; into may be nil.
func holding(into *[][]byte) Keep {
	return func(o []byte) ([]byte, error) {
		if into != nil {
			*into = append(*into, append([]byte{}, o...))
		}
		return json.Marshal(map[string]any{"ok": true, "digest": boundrecord.Digest(o)})
	}
}

func TestNoOutputUntilTheHostHoldsEveryObject(t *testing.T) {
	var calls []map[string]string
	var held [][]byte
	bound, err := Bind(input(t, nil), honest(t, &calls, nil), holding(&held), nil)
	require.Nil(t, err)
	assert.Equal(t, bound.Objects, held)

	for name, answer := range map[string]func(o []byte) ([]byte, error){
		"gone":     func([]byte) ([]byte, error) { return nil, errors.New("gone") },
		"not JSON": func([]byte) ([]byte, error) { return []byte("x"), nil },
		"refused": func(o []byte) ([]byte, error) {
			return []byte(`{"ok":false,"code":"EVIDENCE_NOT_STORED","digest":"` + boundrecord.Digest(o) + `"}`), nil
		},
		"another object": func([]byte) ([]byte, error) { return []byte(`{"ok":true,"digest":"` + pin + `"}`), nil },
	} {
		// the last object is the one refused: nothing short of all is enough
		n := 0
		bound, err := Bind(input(t, nil), honest(t, &calls, nil), func(o []byte) ([]byte, error) {
			if n++; n < len(held) {
				return holding(nil)(o)
			}
			return answer(o)
		}, nil)
		require.NotNil(t, err, name)
		assert.Nil(t, bound, name)
		assert.Equal(t, CodeNotKept, err.Code, name)
	}
}

// networkInput is the mapped case of the reference vectors as a step input.
func networkInput(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct{ Network map[string]string }
	require.NoError(t, json.Unmarshal(raw, &v))
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	n := v.Network
	state := `{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `",` + strings.TrimPrefix(n["state"], "{")
	return input(t, func(m map[string]any) {
		m["schema_b64"], m["object_projection_b64"] = b64(n["schema"]), b64(n["projection"])
		m["receipt_b64"], m["evidence_b64"] = b64(n["receipt"]), b64(n["evidence"])
		m["observation_b64"] = b64(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + vcnID + `"}}`)
		m["correspondence_b64"] = b64(n["correspondence"])
		if change != nil {
			change(m)
		}
	})
}

func TestAMappedBindingHandsTheCorrespondenceOn(t *testing.T) {
	var calls []map[string]string
	bound, err := Bind(networkInput(t, nil), honest(t, &calls, nil), holding(nil), nil)
	require.Nil(t, err)
	var record boundrecord.Record
	require.NoError(t, json.Unmarshal(bound.Objects[len(bound.Objects)-1], &record))
	assert.Equal(t, "cic-object-request-map/2", record.Input.Map.Verifier.ID)
	held := map[string][]byte{}
	for _, o := range bound.Objects {
		held[boundrecord.Digest(o)] = o
	}
	var doc struct {
		Correspondence string `json:"correspondence_digest"`
	}
	require.NoError(t, json.Unmarshal(held[record.Input.Map.Digest], &doc))
	assert.Contains(t, string(held[doc.Correspondence]), "cic-provider-correspondence/1")

	for name, value := range map[string]string{"empty": "", "not base64": "!"} {
		n := len(calls)
		_, err := Bind(networkInput(t, func(m map[string]any) { m["correspondence_b64"] = value }), honest(t, &calls, nil), holding(nil), nil)
		require.NotNil(t, err, name)
		assert.Equal(t, CodeInputInvalid, err.Code, name)
		assert.Len(t, calls, n, name)
	}
	// without it the network object's own names are nowhere in the answer
	_, err = Bind(networkInput(t, func(m map[string]any) { delete(m, "correspondence_b64") }), honest(t, &calls, nil), holding(nil), nil)
	require.NotNil(t, err)
	assert.Equal(t, boundrecord.CodeCoverage, err.Code)
}

const (
	subnetID  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexample"
	parentVCN = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaparent"
	subnetSch = "spec:\n  identity: {namespace: \"cic:network\", kind: SubnetOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: network_space_ref, shape_type: scalar, scalar_type: string, semantic_type: cic-reference, reference_target: \"cic:network:NetworkSpace\"}\n" +
		"      - {name: cidr_block, shape_type: scalar, scalar_type: string}\n" +
		"      - {name: public_access, shape_type: scalar, scalar_type: boolean}\n"
	subnetCorr = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/3\n  source: {schema: \"cic:network:SubnetOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Subnet\", observed_kind: \"cic:network:subnet\"}\n  fields:\n" +
		"    - {source: network_space_ref, target: vcnId, operation: reference, parent: \"cic:network:NetworkSpace\"}\n" +
		"    - {source: cidr_block, target: cidrBlock, operation: direct}\n" +
		"    - {source: public_access, target: prohibitPublicIpOnVnic, operation: invert}\n"
	subnetProj = `{"fields":[{"key":"network_space_ref","provenance":"authored","value":"prod-vcn"},{"key":"cidr_block","provenance":"authored","value":"10.0.1.0/24"},` +
		`{"key":"public_access","provenance":"authored","value":false}]}`
)

// subnetInput is a subnet whose parent is a semantic reference: its correspondence maps the reference through the host's resolution.
func subnetInput(t *testing.T) []byte {
	t.Helper()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return input(t, func(m map[string]any) {
		m["schema_b64"], m["object_projection_b64"], m["correspondence_b64"] = b64(subnetSch), b64(subnetProj), b64(subnetCorr)
		m["observed_kind"], m["requested_resource_id"] = "cic:network:subnet", subnetID
		m["verifiers"].(map[string]any)["references"] = map[string]any{"id": "test", "version": "1", "source_pin": "test@1"}
		m["observation_b64"] = b64(`{"state":{"id":"` + subnetID + `","compartmentId":"` + vcnScope + `","vcnId":"` + parentVCN + `","cidrBlock":"10.0.1.0/24",` +
			`"prohibitPublicIpOnVnic":true},"effective_config":{},"provider_metadata":{"resource_id":"` + subnetID + `"}}`)
	})
}

// hostReferences answers as the host does: the resolution the ledger makes, with the digest the answer names it by.
func hostReferences(doc []byte) References {
	return func() ([]byte, error) {
		return json.Marshal(map[string]any{"ok": true, "references_b64": doc, "references_sha256": boundrecord.Digest(doc)})
	}
}

// heldParent is a reference resolution that holds the parent network under the name the subnet's projection gives it.
func heldParent(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"kind": refresolve.Kind, "contract": refresolve.Contract, "scope_id": vcnScope, "ledger_seq": 3,
		"ledger_head": "sha256:" + strings.Repeat("a", 64), "entries": []refresolve.Entry{{ProviderID: parentVCN, ParentSchema: "cic:network:NetworkSpace",
			SemanticRef: "cic-ref:" + vcnScope + ":prod-vcn", BindingDigest: pin, BindingOrigin: refresolve.OriginAdopted, BindingState: refresolve.StateHeld,
			EvidenceDigest: pin}}})
	require.NoError(t, err)
	return raw
}

// A map that reads a reference closes the host's resolution into the input as one more link: the contract is the references one, the link is
// the resolution's own bytes, and the mapped input without it is never asked.
func TestAReferenceReadingBindingTakesTheHostsResolution(t *testing.T) {
	doc := heldParent(t)
	var calls []map[string]string
	bound, err := Bind(subnetInput(t), honest(t, &calls, nil), holding(nil), hostReferences(doc))
	require.Nil(t, err)
	require.Len(t, calls, 1)
	assert.Equal(t, ReferencesContractID, calls[0]["contract_id"])
	var record boundrecord.Record
	require.NoError(t, json.Unmarshal(bound.Objects[len(bound.Objects)-1], &record))
	assert.Equal(t, boundrecord.Digest(doc), record.Input.References.Digest, "the link is the resolution the host gave")

	// a map that does not read a reference asks under the plain contract and carries no such link
	calls = nil
	plain, err := Bind(input(t, nil), honest(t, &calls, nil), holding(nil), hostReferences(doc))
	require.Nil(t, err)
	assert.Equal(t, ContractID, calls[0]["contract_id"])
	var plainRecord boundrecord.Record
	require.NoError(t, json.Unmarshal(plain.Objects[len(plain.Objects)-1], &plainRecord))
	assert.Nil(t, plainRecord.Input.References, "no reference is read, no resolution is closed in")

	// the resolution the host does not give, or gives wrongly, is never bound
	calls = nil
	for name, host := range map[string]References{
		"no resolution function": nil,
		"the host fails":         func() ([]byte, error) { return nil, errors.New("gone") },
		"not JSON":               func() ([]byte, error) { return []byte("x"), nil },
		"refused":                func() ([]byte, error) { return []byte(`{"ok":false,"code":"NOT_AVAILABLE"}`), nil },
		"empty": func() ([]byte, error) {
			return []byte(`{"ok":true,"references_b64":"","references_sha256":"` + boundrecord.Digest(nil) + `"}`), nil
		},
		"another digest": func() ([]byte, error) {
			return []byte(`{"ok":true,"references_b64":"` + base64.StdEncoding.EncodeToString(doc) + `","references_sha256":"` + pin + `"}`), nil
		},
	} {
		_, err := Bind(subnetInput(t), honest(t, &calls, nil), holding(nil), host)
		require.NotNil(t, err, name)
		assert.Equal(t, CodeHost, err.Code, name)
	}
	assert.Empty(t, calls, "nothing is asked of the engine without the resolution")
}
