package observation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/realization"
)

const (
	vcnKind  = "cic:network:vcn"
	vcnID    = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexample"
	vcnScope = "ocid1.compartment.oc1..bbbbbbbbexample"
)

func sha(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

func loadRules(t *testing.T) *Rules {
	t.Helper()
	raw, err := os.ReadFile("testdata/coverage-rules.json")
	require.NoError(t, err)
	r, err := ParseRules(raw, sha(raw))
	require.NoError(t, err)
	return r
}

func scope() realization.Context { return realization.Context{ScopeID: vcnScope} }

// resultOf wraps a raw provider answer the way the module's observe returns it.
func resultOf(state string) []byte {
	return []byte(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + vcnID + `"}}`)
}

// The shared VCN fixture (the primitive engine's `vcn-v1`): for every case, the coverage this derivation gives for the paths
// the fixture lists equals what the OCI module's own normalizeObserved produced (expected.observed.oci.json).
func TestTheSharedVCNFixtureReproducesTheModulesCoverage(t *testing.T) {
	rules := loadRules(t)
	dirs, err := filepath.Glob("testdata/vcn-v1/*")
	require.NoError(t, err)
	require.Len(t, dirs, 9)
	for _, dir := range dirs {
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			var want struct {
				Coverage map[string]string `json:"coverage"`
			}
			raw, err := os.ReadFile(filepath.Join(dir, "expected.observed.oci.json"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &want))
			require.NotEmpty(t, want.Coverage)

			var o Outcome
			if body, err := os.ReadFile(filepath.Join(dir, "response.json")); err == nil {
				o = Outcome{Result: resultOf(string(body))}
			} else {
				var e struct{ Kind string }
				eb, err := os.ReadFile(filepath.Join(dir, "error.json"))
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(eb, &e))
				o = Outcome{ErrorClass: map[string]string{"transport": "transport", "http": "not-found"}[e.Kind]}
				require.NotEmpty(t, o.ErrorClass)
			}
			acc, err := Accept(rules, vcnKind, vcnID, scope(), o)
			require.NoError(t, err)
			got := acc.Coverage()
			for path, w := range want.Coverage {
				assert.Equal(t, w, string(got[path]), "%s: %s", name, path)
			}
			for path, c := range got {
				assert.Contains(t, []Coverage{Observed, Absent, Unobserved, Unknown}, c, path)
			}
			require.NoError(t, Rederive(rules, vcnKind, o, acc), "an independent re-derivation reproduces it")
			assert.Equal(t, o.Result != nil, acc.HasState)
		})
	}
}

func TestAnAbsentFieldIsNotAnObservedAbsence(t *testing.T) {
	rules := loadRules(t)
	// dnsLabel: omission means "not set" (declared); freeformTags: omission is NOT declared to mean that
	acc, err := Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","cidrBlocks":["10.0.0.0/16"]}`)})
	require.NoError(t, err)
	cov := acc.Coverage()
	assert.Equal(t, Absent, cov["/dnsLabel"], "declared: omission means not set")
	assert.Equal(t, Unknown, cov["/freeformTags"], "omission of a field the provider does not declare as unset-when-omitted is unknown, not absent")
	assert.Equal(t, Observed, cov["/cidrBlocks"])
	assert.Equal(t, Unobserved, cov["/isIpv6Enabled"], "a derived value without its source is unobserved, never false")
	// null counts as omitted
	acc, _ = Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","dnsLabel":null,"freeformTags":null}`)})
	assert.Equal(t, Absent, acc.Coverage()["/dnsLabel"])
	assert.Equal(t, Unknown, acc.Coverage()["/freeformTags"])
	// a derived value with its source present is observed
	acc, _ = Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","ipv6CidrBlocks":[]}`)})
	assert.Equal(t, Observed, acc.Coverage()["/isIpv6Enabled"])
	// a value of the wrong type cannot be trusted
	acc, _ = Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","cidrBlocks":"10.0.0.0/16","dnsLabel":7,"freeformTags":[]}`)})
	assert.Equal(t, Unknown, acc.Coverage()["/cidrBlocks"])
	assert.Equal(t, Unknown, acc.Coverage()["/dnsLabel"])
	assert.Equal(t, Unknown, acc.Coverage()["/freeformTags"])
	for _, p := range acc.Paths {
		assert.NotEmpty(t, p.Basis, "every path says why: %s", p.Path)
	}
}

func TestAFailedReadIsNotAuthoritativeAboutAnyField(t *testing.T) {
	rules := loadRules(t)
	for class, want := range map[string]Coverage{"transport": Unobserved, "not-found": Unknown, "provider": Unknown, "permission": Unknown, "internal": Unknown, "": Unknown} {
		acc, err := Accept(rules, vcnKind, vcnID, scope(), Outcome{ErrorClass: class})
		require.NoError(t, err, class)
		assert.False(t, acc.HasState, class)
		assert.Empty(t, acc.ObservationDigest)
		assert.NotEmpty(t, acc.Paths)
		for _, p := range acc.Paths {
			assert.Equal(t, want, p.Coverage, "%s %s", class, p.Path)
			assert.NotEqual(t, Absent, p.Coverage, "an error answer never proves absence")
		}
	}
}

// the identity check comes first: an observation of another object, or of another scope, is refused and produces no coverage
func TestAnObservationOfTheWrongObjectOrScopeIsRefused(t *testing.T) {
	rules := loadRules(t)
	for name, c := range map[string]struct {
		state, requested, want string
	}{
		"another object":      {`{"id":"ocid1.vcn.oc1.eu-frankfurt-1.other","compartmentId":"` + vcnScope + `"}`, vcnID, "OBSERVATION_RESOURCE_MISMATCH"},
		"another compartment": {`{"id":"` + vcnID + `","compartmentId":"ocid1.compartment.oc1..other"}`, vcnID, "OBSERVATION_SCOPE_MISMATCH"},
		"no compartment":      {`{"id":"` + vcnID + `"}`, vcnID, "OBSERVATION_IDENTITY_MISSING"},
		"no id":               {`{"compartmentId":"` + vcnScope + `"}`, vcnID, "OBSERVATION_IDENTITY_MISSING"},
		"nothing requested":   {`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `"}`, "", "OBSERVATION_IDENTITY_MISSING"},
	} {
		t.Run(name, func(t *testing.T) {
			acc, err := Accept(rules, vcnKind, c.requested, scope(), Outcome{Result: resultOf(c.state)})
			require.Error(t, err)
			assert.Nil(t, acc)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

func TestRefusalsOfTheInputs(t *testing.T) {
	rules := loadRules(t)
	_, err := Accept(rules, "cic:network:unknown", vcnID, scope(), Outcome{Result: resultOf(`{}`)})
	assert.ErrorContains(t, err, CodeKindUnknown)
	_, err = Accept(rules, "cic:network:unknown", vcnID, scope(), Outcome{})
	assert.ErrorContains(t, err, CodeKindUnknown, "even a failed read needs rules for its kind")
	// a result whose state is not an object has no coverage to claim: identity needs a state, so it is refused
	_, err = Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: []byte(`{"state":"x","provider_metadata":{"resource_id":"` + vcnID + `"}}`)})
	assert.Error(t, err)
	_, err = Accept(rules, vcnKind, vcnID, scope(), Outcome{Result: []byte(`nope`)})
	assert.Error(t, err)
}

func TestRulesAreStrictAndPinned(t *testing.T) {
	raw, err := os.ReadFile("testdata/coverage-rules.json")
	require.NoError(t, err)
	_, err = ParseRules(raw, "")
	assert.ErrorContains(t, err, "RULES_NOT_PINNED")
	_, err = ParseRules(raw, "sha256:"+strings.Repeat("0", 64))
	assert.ErrorContains(t, err, "RULES_NOT_PINNED")
	r, err := ParseRules(raw, sha(raw))
	require.NoError(t, err)
	assert.Equal(t, sha(raw), r.Digest())

	base := `{"kind":"CICCoverageRules","version":1,"kinds":[{"kind":"k","fields":[{"name":"a","json_type":"string","input_only":false}]}]}`
	_, err = ParseRules([]byte(base), sha([]byte(base)))
	require.NoError(t, err)
	for name, bad := range map[string]string{
		"duplicate key":        strings.Replace(base, `"version":1,`, `"version":1,"version":1,`, 1),
		"unknown key":          strings.Replace(base, `"kind":"CICCoverageRules"`, `"kind":"CICCoverageRules","x":1`, 1),
		"wrong kind":           strings.Replace(base, "CICCoverageRules", "Other", 1),
		"wrong version":        strings.Replace(base, `"version":1`, `"version":2`, 1),
		"unknown json type":    strings.Replace(base, `"string"`, `"date"`, 1),
		"repeated field":       strings.Replace(base, `"input_only":false}`, `"input_only":false},{"name":"a","json_type":"string","input_only":false}`, 1),
		"repeated kind":        strings.Replace(base, `}]}]}`, `}]},{"kind":"k","fields":[]}]}`, 1),
		"empty kind":           strings.Replace(base, `"kind":"k"`, `"kind":""`, 1),
		"derived and unset":    strings.Replace(base, `"input_only":false}`, `"input_only":false,"derived_from":"b","unset_when_omitted":true}`, 1),
		"missing required key": strings.Replace(base, `"input_only":false`, `"x":1`, 1),
		"trailing data":        base + ` {}`,
	} {
		_, err := ParseRules([]byte(bad), sha([]byte(bad)))
		assert.Error(t, err, name)
	}
}

func TestRederiveCatchesAClaimThatTheEvidenceDoesNotGive(t *testing.T) {
	rules := loadRules(t)
	o := Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","cidrBlocks":["10.0.0.0/16"]}`)}
	acc, err := Accept(rules, vcnKind, vcnID, scope(), o)
	require.NoError(t, err)
	require.NoError(t, Rederive(rules, vcnKind, o, acc))

	forged := *acc
	forged.Paths = append([]PathCoverage(nil), acc.Paths...)
	for i := range forged.Paths {
		if forged.Paths[i].Path == "/freeformTags" {
			forged.Paths[i].Coverage = Absent // claim a proven absence the evidence does not give
		}
	}
	assert.ErrorContains(t, Rederive(rules, vcnKind, o, &forged), "DERIVATION_MISMATCH")

	badDigest := *acc
	badDigest.DerivationDigest = "sha256:" + strings.Repeat("0", 64)
	assert.ErrorContains(t, Rederive(rules, vcnKind, o, &badDigest), "DERIVATION_DIGEST_MISMATCH")

	otherRules := *acc
	otherRules.RulesDigest = "sha256:" + strings.Repeat("1", 64)
	assert.ErrorContains(t, Rederive(rules, vcnKind, o, &otherRules), "RULES_DIGEST_MISMATCH")

	// the same claim against another answer
	other := Outcome{Result: resultOf(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","cidrBlocks":"wrong"}`)}
	assert.ErrorContains(t, Rederive(rules, vcnKind, other, acc), "DERIVATION_MISMATCH")
	assert.ErrorContains(t, Rederive(rules, "cic:network:unknown", o, acc), CodeKindUnknown)
}

func TestTypeMatching(t *testing.T) {
	cases := []struct {
		want, raw string
		ok        bool
	}{
		{"string", `"x"`, true}, {"string", `1`, false}, {"array", `[]`, true}, {"array", `{}`, false}, {"object", `{}`, true}, {"object", `[]`, false},
		{"boolean", `true`, true}, {"boolean", `false`, true}, {"boolean", `"true"`, false}, {"integer", `-3`, true}, {"integer", `7`, true},
		{"integer", `"7"`, false}, {"number", `1.5`, true}, {"", `anything`, true}, {"string", ``, false}, {"string", `  "x" `, true},
		{"integer", `0`, true}, {"integer", `9`, true}, {"integer", `/`, false}, {"integer", `:`, false}, {"number", `-`, true}, {"number", `a`, false},
	}
	for _, c := range cases {
		assert.Equal(t, c.ok, typeMatches(c.want, json.RawMessage(c.raw)), "%s %q", c.want, c.raw)
	}
}

// every derivation lists its paths in one order (name order), whatever order the rules were written in
func TestPathsAreListedInNameOrder(t *testing.T) {
	raw := []byte(`{"kind":"CICCoverageRules","version":1,"kinds":[{"kind":"k","fields":[` +
		`{"name":"b","json_type":"","input_only":false},{"name":"c","json_type":"","input_only":false},{"name":"a","json_type":"","input_only":false}]}]}`)
	r, err := ParseRules(raw, sha(raw))
	require.NoError(t, err)
	acc, err := Accept(r, "k", vcnID, scope(), Outcome{ErrorClass: "transport"})
	require.NoError(t, err)
	var order []string
	for _, p := range acc.Paths {
		order = append(order, p.Path)
	}
	assert.Equal(t, []string{"/a", "/b", "/c"}, order)
	assert.Equal(t, []Coverage{Unobserved, Unobserved, Unobserved}, []Coverage{acc.Paths[0].Coverage, acc.Paths[1].Coverage, acc.Paths[2].Coverage})
	// the claim is compared as listed: a reordering is a different claim
	reordered := *acc
	reordered.Paths = []PathCoverage{acc.Paths[2], acc.Paths[1], acc.Paths[0]}
	assert.Error(t, Rederive(r, "k", Outcome{ErrorClass: "transport"}, &reordered))
}
