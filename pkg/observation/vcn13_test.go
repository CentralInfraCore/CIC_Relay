package observation

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// All 13 fields of the VCN kind, twice over:
//  1. DIFFERENTIAL: twelve synthetic provider answers go through the OCI module's own normalizeObserved
//     (testdata/vcn13/module-coverage.json, produced by a throw-away module test) and through this derivation; every one of the 13
//     paths must agree. The shared Engine fixture lists only 4 of the 13 paths, so it proves nothing about the other nine.
//  2. EXPLICIT: a hand-written expectation per field and per situation, from the contract in words (input-only is never observable;
//     a derived field follows its source; only dnsLabel means "not set" when omitted; a wrong type is unknown), independent of
//     both implementations.

var vcn13Fields = []string{"byoipv6CidrDetails", "cidrBlock", "cidrBlocks", "compartmentId", "definedTags", "displayName", "dnsLabel", "freeformTags",
	"ipv6PrivateCidrBlocks", "isIpv6Enabled", "isOracleGuaAllocationEnabled", "isZprOnly", "securityAttributes"}

type moduleCase struct {
	Case      string              `json:"case"`
	Status    int                 `json:"status"`
	Transport bool                `json:"transport"`
	Body      string              `json:"body"`
	Coverage  map[string]Coverage `json:"coverage"`
}

// deriveOf runs this derivation on an answer the way Accept does after the identity check.
func deriveOf(t *testing.T, rules *Rules, c moduleCase) map[string]Coverage {
	t.Helper()
	k, ok := rules.forKind(vcnKind)
	require.True(t, ok)
	var o Outcome
	var state map[string]json.RawMessage
	stateOK := false
	switch {
	case c.Transport:
		o = Outcome{ErrorClass: "transport"}
	case c.Status < 200 || c.Status > 299:
		o = Outcome{ErrorClass: "provider"}
	default:
		o = Outcome{Result: []byte(`{}`)}
		if err := json.Unmarshal([]byte(c.Body), &state); err == nil && state != nil {
			stateOK = true
		}
	}
	out := map[string]Coverage{}
	for _, p := range derive(k, o, state, stateOK) {
		out[p.Path] = p.Coverage
	}
	return out
}

func TestAllThirteenVCNFieldsAgreeWithTheModuleOnTwelveAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/vcn13/module-coverage.json")
	require.NoError(t, err)
	var doc struct{ Cases []moduleCase }
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Cases, 12)
	rules := loadRules(t)
	for _, c := range doc.Cases {
		got := deriveOf(t, rules, c)
		require.Len(t, c.Coverage, 13, c.Case)
		for _, f := range vcn13Fields {
			assert.Equal(t, c.Coverage["/"+f], got["/"+f], "%s %s", c.Case, f)
		}
	}
}

func TestAllThirteenVCNFieldsExplicitly(t *testing.T) {
	raw, err := os.ReadFile("testdata/vcn13/module-coverage.json")
	require.NoError(t, err)
	var doc struct{ Cases []moduleCase }
	require.NoError(t, json.Unmarshal(raw, &doc))
	rules := loadRules(t)
	byCase := map[string]map[string]Coverage{}
	for _, c := range doc.Cases {
		byCase[c.Case] = deriveOf(t, rules, c)
	}
	inputOnly := []string{"byoipv6CidrDetails", "isOracleGuaAllocationEnabled"} // never returned by a read
	readable := []string{"cidrBlock", "cidrBlocks", "compartmentId", "definedTags", "displayName", "dnsLabel", "freeformTags", "ipv6PrivateCidrBlocks", "isZprOnly", "securityAttributes"}
	expect := func(name string, want func(f string) Coverage) {
		for _, f := range vcn13Fields {
			assert.Equal(t, want(f), byCase[name]["/"+f], "%s / %s", name, f)
		}
	}
	isIn := func(f string, l []string) bool {
		for _, x := range l {
			if x == f {
				return true
			}
		}
		return false
	}
	// every field present with its type; the derivation source ipv6CidrBlocks present
	expect("full-typed", func(f string) Coverage {
		if isIn(f, inputOnly) {
			return Unobserved
		}
		return Observed // the ten readable fields and the derived isIpv6Enabled
	})
	// nothing but the identity: input-only unobservable, the derived field has no source, only dnsLabel is declared "not set"
	expect("minimal", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly), f == "isIpv6Enabled":
			return Unobserved
		case f == "dnsLabel":
			return Absent
		case f == "compartmentId":
			return Observed // identity member present
		}
		return Unknown
	})
	// every readable field null: null counts as omitted. NOTE the one subtle point: the derivation source ipv6CidrBlocks is present
	// as a key (with null), so the derived isIpv6Enabled counts as observed; this is the module's behaviour, pinned here.
	expect("nulls", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly):
			return Unobserved
		case f == "dnsLabel":
			return Absent
		case f == "compartmentId", f == "isIpv6Enabled":
			return Observed
		}
		return Unknown
	})
	expect("ipv6-source-null", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly):
			return Unobserved
		case f == "dnsLabel":
			return Absent
		case f == "compartmentId", f == "isIpv6Enabled":
			return Observed
		}
		return Unknown
	})
	// a wrong JSON type is never trusted, field by field
	// FINDING (B4, legacy-differs candidate): the derived isIpv6Enabled counts as OBSERVED when its source ipv6CidrBlocks is present
	// with a WRONG type (here a string). The module does the same, so the differential agrees; the normative contract would say
	// unknown. Pinned deliberately so that fixing it is a visible, reviewed change; the rules carry no source type yet.
	expect("wrong-types", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly):
			return Unobserved
		case f == "isIpv6Enabled":
			return Observed
		}
		return Unknown
	})
	// an input-only member in the answer does not make it observable, and the derived field still needs ipv6CidrBlocks
	expect("input-only-present", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly), f == "isIpv6Enabled":
			return Unobserved
		case f == "dnsLabel":
			return Absent
		case f == "compartmentId":
			return Observed
		}
		return Unknown
	})
	// the derivation source present, even empty, makes the derived field observed; null source counts as present only if the key exists
	expect("ipv6-source-empty", func(f string) Coverage {
		switch {
		case isIn(f, inputOnly):
			return Unobserved
		case f == "isIpv6Enabled", f == "compartmentId":
			return Observed
		case f == "dnsLabel":
			return Absent
		}
		return Unknown
	})
	// no answer or an untrustworthy one says nothing authoritative about ANY field
	for _, name := range []string{"body-array", "body-garbage", "http-404", "http-500"} {
		for _, f := range vcn13Fields {
			assert.Equal(t, Unknown, byCase[name]["/"+f], "%s / %s", name, f)
		}
	}
	for _, f := range vcn13Fields {
		assert.Equal(t, Unobserved, byCase["transport"]["/"+f], "transport / %s", f)
	}
	// a 404 is NOT a proven absence of the object: no field is absent
	for _, f := range readable {
		assert.NotEqual(t, Absent, byCase["http-404"]["/"+f])
	}
}
