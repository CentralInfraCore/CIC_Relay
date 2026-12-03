// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
)

const (
	vcnKind  = "cic:network:vcn"
	vcnID    = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexample"
	vcnScope = "ocid1.compartment.oc1..bbbbbbbbexample"
	schema   = `spec:
  config_surface:
    nodes:
      - name: displayName
        shape_type: scalar
        scalar_type: string
        mandatory: true
      - name: dnsLabel
        shape_type: scalar
        scalar_type: string
        optional: true
`
	projection = `{"fields":[{"key":"dnsLabel","provenance":"authored","value":"prod"},{"key":"displayName","provenance":"authored","value":"prod-vcn"}]}`
	objDigest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	pin        = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
	verdict    = `{"object":"CONFORMANT","conformance_plan_digest":"sha256:aaaa","observation_digest":"sha256:bbbb"}`
)

func rules(t *testing.T) *observation.Rules {
	t.Helper()
	raw, err := os.ReadFile("../observation/testdata/coverage-rules.json")
	require.NoError(t, err)
	r, err := observation.ParseRules(raw, Digest(raw))
	require.NoError(t, err)
	return r
}

func answer(state string) []byte {
	return []byte(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + vcnID + `"}}`)
}

func goodState() string {
	return `{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","displayName":"prod-vcn","dnsLabel":"prod"}`
}

func receiptFor(object string) []byte {
	return []byte(`{"materialization":{"input_digest":"sha256:2222","output_digest":"` + object + `"}}`)
}

func evidenceFor(object, receipt string) []byte {
	return []byte(`{"element_evidence":{"applied_defaults":[],"evidence_schema_version":1,"output_digest":"` + object + `","receipt_digest":"` + receipt + `"}}`)
}

var meta = Meta{
	Locators: map[string]string{"schema": "registry://s", "object": "store://o", "receipt": "store://r", "evidence": "store://e", "map": "builtin://m", "request": "store://q", "observation": "store://a"},
	Verifiers: map[string]Verifier{
		"schema": {"sha256", "1", "go"}, "object": {"forms-verify", "1", "forms@abc"}, "receipt": {"forms-verify", "1", "forms@abc"},
		"evidence": {"forms-verify", "1", "forms@abc"}, "map": {objreqmap.MapID, "1", "relay@abc"}, "request": {"sha256", "1", "go"}, "observation": {"observation.Accept", "1", "relay@abc"},
	},
	RegistryCommit: "6db77d4", ObservedKind: vcnKind, RequestedResourceID: vcnID,
}

// fixture is a consistent record and every byte it is recomputed from.
type fixture struct {
	in   InputMaterial
	res  ResultMaterial
	rec  Record
	meta Meta
}

// requestFor builds the request of a projection and an answer, the way the Relay does: intent and plan from the map, coverage from the derivation.
func requestFor(t *testing.T, proj string, ans []byte, mutate func(cov map[string]string)) []byte {
	t.Helper()
	m, err := objreqmap.Map([]byte(schema), []byte(proj))
	require.NoError(t, err)
	acc, err := observation.Accept(rules(t), vcnKind, vcnID, realization.Context{ScopeID: vcnScope}, observation.Outcome{Result: ans})
	require.NoError(t, err)
	cov := map[string]string{}
	for _, p := range m.PlanPaths {
		cov[p] = string(acc.Coverage()["/"+strings.TrimPrefix(p, "$.")])
	}
	if mutate != nil {
		mutate(cov)
	}
	var list []objreqmap.Coverage
	for _, p := range m.PlanPaths {
		list = append(list, objreqmap.Coverage{Path: p, Coverage: cov[p]})
	}
	req, err := objreqmap.BuildRequest(m, []byte(`{"displayName":"prod-vcn","dnsLabel":"prod"}`), list)
	require.NoError(t, err)
	return req
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ans := answer(goodState())
	receipt := receiptFor(objDigest)
	in := InputMaterial{SchemaYAML: []byte(schema), ObjectProjection: []byte(projection), Receipt: receipt, Evidence: evidenceFor(objDigest, Digest(receipt)),
		OracleResponse: ans, Request: requestFor(t, projection, ans, nil), Rules: rules(t), Scope: realization.Context{ScopeID: vcnScope}}
	input, err := NewInput(in, meta)
	require.NoError(t, err)
	er := &enginecli.Result{Verdict: []byte(verdict), VerdictDigest: Digest([]byte(verdict)), RequestDigest: Digest(in.Request), BinaryDigest: pin,
		Engine: enginecli.Identity{Name: "cic-primitive-eval", Version: "1", Source: "109d3e2"}, Protocol: 2}
	result, err := ResultFrom(input, er, "store://v")
	require.NoError(t, err)
	return fixture{in: in, res: ResultMaterial{Verdict: []byte(verdict), PinnedBinaryDigest: pin}, rec: Seal(input, result), meta: meta}
}

func code(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	return e
}

func TestAConsistentRecordVerifiesAsAWholeAndInItsTwoParts(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, Verify(f.rec, f.in, f.res))
	assert.Equal(t, Version, f.rec.Version)
	// the parts are separately verifiable: the input without any result material, the result with only the input binding
	require.NoError(t, VerifyInput(f.rec.Input, f.in))
	require.NoError(t, VerifyResult(f.rec.Result, f.rec.Input, f.res))
	var back Record
	raw, err := json.Marshal(f.rec)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &back))
	require.NoError(t, Verify(back, f.in, f.res))
}

// tamper is one swap: what is changed, and the code and cause it must give. The change is made on a fresh fixture, on the record or on the material.
type tamper struct {
	name, code, cause string
	do                func(t *testing.T, f *fixture)
}

// reseal keeps a record consistent after a record-side change so that only the intended link is wrong.
func reseal(f *fixture) { f.rec = Seal(f.rec.Input, f.rec.Result) }

func other(b []byte, from, to string) []byte { return []byte(strings.Replace(string(b), from, to, 1)) }

func TestEverySwappedLinkIsRefusedWithItsOwnCode(t *testing.T) {
	cases := []tamper{
		{"schema bytes of another schema", CodeSchema, "", func(t *testing.T, f *fixture) { f.in.SchemaYAML = other(f.in.SchemaYAML, "dnsLabel", "dnsLabeX") }},
		{"schema digest in the record", CodeSchema, "", func(t *testing.T, f *fixture) { f.rec.Input.Schema.Digest = Digest([]byte("x")); reseal(f) }},
		{"object projection of another object", CodeObject, "", func(t *testing.T, f *fixture) {
			f.in.ObjectProjection = other(f.in.ObjectProjection, `"prod"`, `"dev"`)
		}},
		{"projection digest in the record", CodeObject, "", func(t *testing.T, f *fixture) { f.rec.Input.Object.ProjectionDigest = Digest([]byte("x")); reseal(f) }},
		{"object digest in the record (receipt is of another object)", CodeReceipt, "", func(t *testing.T, f *fixture) { f.rec.Input.Object.Digest = Digest([]byte("other")); reseal(f) }},
		{"receipt of another object", CodeReceipt, "", func(t *testing.T, f *fixture) { f.in.Receipt = receiptFor(Digest([]byte("other"))) }},
		{"receipt digest in the record", CodeReceipt, "", func(t *testing.T, f *fixture) { f.rec.Input.Receipt.Digest = Digest([]byte("x")); reseal(f) }},
		{"evidence of another object", CodeEvidence, "", func(t *testing.T, f *fixture) {
			f.in.Evidence = evidenceFor(Digest([]byte("other")), Digest(f.in.Receipt))
			f.rec.Input.Evidence.Digest = Digest(f.in.Evidence)
			reseal(f)
		}},
		{"evidence of another receipt", CodeEvidence, "", func(t *testing.T, f *fixture) {
			f.in.Evidence = evidenceFor(objDigest, Digest([]byte("another receipt")))
			f.rec.Input.Evidence.Digest = Digest(f.in.Evidence)
			reseal(f)
		}},
		{"evidence bytes altered, digest kept", CodeEvidence, "", func(t *testing.T, f *fixture) { f.in.Evidence = append(f.in.Evidence, ' ') }},
		{"another map identifier", CodeMap, "", func(t *testing.T, f *fixture) { f.rec.Input.Map.Verifier.ID = "cic-object-request-map/2"; reseal(f) }},
		{"map digest in the record", CodeMap, "", func(t *testing.T, f *fixture) { f.rec.Input.Map.Digest = Digest([]byte("x")); reseal(f) }},
		{"request built from another object", CodeMap, "", func(t *testing.T, f *fixture) {
			f.in.Request = requestFor(t, string(other([]byte(projection), `"prod"`, `"dev"`)), answer(goodState()), nil)
			f.rec.Input.Request.Digest = Digest(f.in.Request)
			reseal(f)
		}},
		{"request bytes altered, digest kept", CodeRequest, "", func(t *testing.T, f *fixture) { f.in.Request = append(f.in.Request, ' ') }},
		{"oracle answer bytes altered, digest kept", CodeObservation, "", func(t *testing.T, f *fixture) { f.in.OracleResponse = append(f.in.OracleResponse, ' ') }},
		{"oracle answer of another object", CodeObservation, realization.CodeObservationResourceMismatch, func(t *testing.T, f *fixture) {
			f.in.OracleResponse = answer(strings.Replace(goodState(), "aaaaaaaaexample", "other", 1))
			f.rec.Input.Observation.Digest = Digest(f.in.OracleResponse)
			reseal(f)
		}},
		{"oracle answer of another scope", CodeObservation, realization.CodeObservationScopeMismatch, func(t *testing.T, f *fixture) {
			f.in.OracleResponse = answer(strings.Replace(goodState(), "bbbbbbbbexample", "other", 1))
			f.rec.Input.Observation.Digest = Digest(f.in.OracleResponse)
			reseal(f)
		}},
		{"oracle answer without identity", CodeObservation, realization.CodeObservationIdentityMissing, func(t *testing.T, f *fixture) {
			f.in.OracleResponse = answer(`{"displayName":"prod-vcn"}`)
			f.rec.Input.Observation.Digest = Digest(f.in.OracleResponse)
			reseal(f)
		}},
		{"reported identity in the record", CodeObservation, "", func(t *testing.T, f *fixture) { f.rec.Input.Observation.ReportedID = "ocid1.vcn.oc1..other"; reseal(f) }},
		{"requested scope in the record", CodeObservation, "", func(t *testing.T, f *fixture) {
			f.rec.Input.Observation.RequestedScope = "ocid1.compartment.oc1..other"
			reseal(f)
		}},
		{"rules digest in the record", CodeObservation, "", func(t *testing.T, f *fixture) { f.rec.Input.Observation.RulesDigest = Digest([]byte("x")); reseal(f) }},
		{"derivation digest in the record", CodeObservation, "", func(t *testing.T, f *fixture) {
			f.rec.Input.Observation.DerivationDigest = Digest([]byte("x"))
			reseal(f)
		}},
		{"request says observed where the answer gives another coverage", CodeCoverage, "", func(t *testing.T, f *fixture) {
			f.in.Request = requestFor(t, projection, f.in.OracleResponse, func(cov map[string]string) { cov["$.dnsLabel"] = "absent" })
			f.rec.Input.Request.Digest = Digest(f.in.Request)
			reseal(f)
		}},
		{"result answers another input binding", CodeInputOfResult, "", func(t *testing.T, f *fixture) { f.rec.Result.InputBindingDigest = Digest([]byte("x")); reseal(f) }},
		{"result bound to another request", CodeRequestDigest, "", func(t *testing.T, f *fixture) { f.rec.Result.RequestDigest = Digest([]byte("x")); reseal(f) }},
		{"another binary than the pin", CodeEngine, "", func(t *testing.T, f *fixture) { f.rec.Result.BinaryDigest = Digest([]byte("rogue")); reseal(f) }},
		{"no pin given", CodeEngine, "", func(t *testing.T, f *fixture) { f.res.PinnedBinaryDigest = "" }},
		{"verdict bytes altered, digest kept", CodeVerdict, "", func(t *testing.T, f *fixture) { f.res.Verdict = other(f.res.Verdict, "CONFORMANT", "DRIFT") }},
		{"verdict digest in the record", CodeVerdict, "", func(t *testing.T, f *fixture) { f.rec.Result.VerdictDigest = Digest([]byte("x")); reseal(f) }},
		{"verdict outcome in the record", CodeVerdict, "", func(t *testing.T, f *fixture) { f.rec.Result.Object = "DRIFT"; reseal(f) }},
		{"engine plan digest in the record", CodeVerdict, "", func(t *testing.T, f *fixture) { f.rec.Result.ConformancePlanDigest = "sha256:cccc"; reseal(f) }},
		{"engine observation digest in the record", CodeVerdict, "", func(t *testing.T, f *fixture) { f.rec.Result.ObservationDigest = "sha256:cccc"; reseal(f) }},
		{"binding digest", CodeRecordDigest, "", func(t *testing.T, f *fixture) { f.rec.BindingDigest = Digest([]byte("x")) }},
		{"input part altered after the result was closed", CodeInputOfResult, "", func(t *testing.T, f *fixture) {
			f.rec.Input.Schema.RegistryCommit = "other"
		}},
		{"result part swapped in without sealing", CodeRecordDigest, "", func(t *testing.T, f *fixture) { f.rec.Result.EngineSource = "rogue" }},
		{"another record version", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Version = "cic-bound-request-record/2" }},
		{"a link digest is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Receipt.Digest = ""; reseal(f) }},
		{"a verifier version is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Evidence.Verifier.Version = ""; reseal(f) }},
		{"a verifier source pin is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Evidence.Verifier.SourcePin = ""; reseal(f) }},
		{"the projection digest is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Object.ProjectionDigest = ""; reseal(f) }},
		{"request names an observation path the answer does not give", CodeCoverage, "", func(t *testing.T, f *fixture) {
			f.in.Request = other(f.in.Request, `{"coverage":"observed","path":"$.dnsLabel"}`, `{"coverage":"observed","path":"$.ghost"}`)
			f.rec.Input.Request.Digest = Digest(f.in.Request)
			reseal(f)
		}},
		{"request names a ghost path with an empty coverage", CodeCoverage, "", func(t *testing.T, f *fixture) {
			f.in.Request = other(f.in.Request, `{"coverage":"observed","path":"$.dnsLabel"}`, `{"coverage":"","path":"$.ghost"}`)
			f.rec.Input.Request.Digest = Digest(f.in.Request)
			reseal(f)
		}},
		{"request carries another plan with the same intent", CodeMap, "", func(t *testing.T, f *fixture) {
			f.in.Request = other(f.in.Request, `{"compare":"exact","path":"$.dnsLabel"}`, `{"compare":"exact","path":"$.dnsLabex"}`)
			f.rec.Input.Request.Digest = Digest(f.in.Request)
			reseal(f)
		}},
		{"a locator is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Receipt.Locator = ""; reseal(f) }},
		{"a verifier is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Evidence.Verifier = Verifier{}; reseal(f) }},
		{"an outcome is not verified", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Schema.Outcome = "claimed"; reseal(f) }},
		{"a link has another kind", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Receipt.Kind = "evidence"; reseal(f) }},
		{"the registry commit is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Schema.RegistryCommit = ""; reseal(f) }},
		{"an observation identity field is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Input.Observation.ReportedScope = ""; reseal(f) }},
		{"the result verdict locator is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.Result.VerdictLocator = ""; reseal(f) }},
		{"the binding digest is missing", CodeIncomplete, "", func(t *testing.T, f *fixture) { f.rec.BindingDigest = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.do(t, &f)
			e := code(t, Verify(f.rec, f.in, f.res))
			assert.Equal(t, c.code, e.Code, e.Detail)
			assert.Equal(t, c.cause, e.Cause, e.Detail)
		})
	}
}

func TestAResultOfAnotherRecordIsNotAcceptedForThisInput(t *testing.T) {
	a := newFixture(t)
	other := newFixture(t)
	other.rec.Input.Schema.RegistryCommit = "another"
	err := VerifyResult(a.rec.Result, other.rec.Input, a.res)
	assert.Equal(t, CodeInputOfResult, code(t, err).Code)
}

func TestTheInputBindingDigestCoversEveryLink(t *testing.T) {
	f := newFixture(t)
	base := f.rec.Input.Digest()
	for name, mut := range map[string]func(b *InputBinding){
		"schema":      func(b *InputBinding) { b.Schema.Locator = "x" },
		"object":      func(b *InputBinding) { b.Object.Locator = "x" },
		"receipt":     func(b *InputBinding) { b.Receipt.Locator = "x" },
		"evidence":    func(b *InputBinding) { b.Evidence.Locator = "x" },
		"map":         func(b *InputBinding) { b.Map.Locator = "x" },
		"request":     func(b *InputBinding) { b.Request.Locator = "x" },
		"observation": func(b *InputBinding) { b.Observation.Locator = "x" },
		"identity":    func(b *InputBinding) { b.Observation.ReportedID = "x" },
	} {
		b := f.rec.Input
		mut(&b)
		assert.NotEqual(t, base, b.Digest(), name)
	}
}

func TestTheBuilderRefusesWhatDoesNotVerify(t *testing.T) {
	f := newFixture(t)
	f.in.OracleResponse = answer(strings.Replace(goodState(), "aaaaaaaaexample", "other", 1))
	_, err := NewInput(f.in, meta)
	e := code(t, err)
	assert.Equal(t, CodeObservation, e.Code)
	assert.Equal(t, realization.CodeObservationResourceMismatch, e.Cause)

	f = newFixture(t)
	f.in.Receipt = []byte(`{}`)
	_, err = NewInput(f.in, meta)
	assert.Equal(t, CodeReceipt, code(t, err).Code)

	f = newFixture(t)
	f.in.SchemaYAML = []byte(`spec: {}`)
	_, err = NewInput(f.in, meta)
	assert.Equal(t, CodeMap, code(t, err).Code)

	f = newFixture(t)
	f.in.Request = requestFor(t, projection, f.in.OracleResponse, func(cov map[string]string) { cov["$.displayName"] = "unobserved" })
	_, err = NewInput(f.in, meta)
	assert.Equal(t, CodeCoverage, code(t, err).Code)
}

func TestTheResultBuilderRefusesAnUnreadableVerdict(t *testing.T) {
	f := newFixture(t)
	_, err := ResultFrom(f.rec.Input, &enginecli.Result{Verdict: []byte(`{`)}, "x")
	assert.Equal(t, CodeVerdict, code(t, err).Code)
}

func TestTheRelayPathBridgeCoversOnlyTopLevelScalars(t *testing.T) {
	for in, want := range map[string]string{"$.displayName": "/displayName"} {
		got, ok := relayPath(in)
		assert.True(t, ok)
		assert.Equal(t, want, got)
	}
	for _, in := range []string{"$.routes[{to=\"a\"}].via", "/displayName", "$.", "$.a.b", "displayName"} {
		_, ok := relayPath(in)
		assert.False(t, ok, in)
	}
}
