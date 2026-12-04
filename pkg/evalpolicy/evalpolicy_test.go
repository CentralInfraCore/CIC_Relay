package evalpolicy

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func d(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func valid() string {
	return `{"kind":"CICEvaluatorPolicy","version":1,` +
		`"binding_modules":[{"envelope_digest":"` + d("1") + `","profile_id":"cic:bind@0.1.0","profile_digest":"` + d("2") + `"}],` +
		`"contracts":[{"contract_id":"cic-eval/engine-process@2","evaluators":[{"binary_sha256":"` + d("3") + `","label":"a"},` +
		`{"binary_sha256":"` + d("4") + `","label":"another implementation"}]},` +
		`{"contract_id":"cic-eval/other@1","evaluators":[{"binary_sha256":"` + d("5") + `","label":"b"}]}]}`
}

func admit(raw string) (*Policy, error) { return Admit([]byte(raw), []string{Digest([]byte(raw))}) }

func TestAdmittedPolicyAnswersExactly(t *testing.T) {
	p, err := admit(valid())
	require.NoError(t, err)
	assert.Equal(t, Digest([]byte(valid())), p.Digest())

	m := Module{EnvelopeDigest: d("1"), ProfileID: "cic:bind@0.1.0", ProfileDigest: d("2")}
	assert.True(t, p.MayEvaluate(m))
	for _, other := range []Module{
		{EnvelopeDigest: d("9"), ProfileID: m.ProfileID, ProfileDigest: m.ProfileDigest},
		{EnvelopeDigest: m.EnvelopeDigest, ProfileID: "cic:bind2@0.1.0", ProfileDigest: m.ProfileDigest},
		{EnvelopeDigest: m.EnvelopeDigest, ProfileID: m.ProfileID, ProfileDigest: d("9")},
	} {
		assert.False(t, p.MayEvaluate(other), "%+v", other)
	}
	// two implementations of one contract, and no leaking between contracts
	assert.True(t, p.MayAnswer("cic-eval/engine-process@2", d("3")))
	assert.True(t, p.MayAnswer("cic-eval/engine-process@2", d("4")))
	assert.False(t, p.MayAnswer("cic-eval/engine-process@2", d("5")))
	assert.False(t, p.MayAnswer("cic-eval/unknown@1", d("3")))

	var none *Policy
	assert.False(t, none.MayEvaluate(m))
	assert.False(t, none.MayAnswer("cic-eval/engine-process@2", d("3")))
}

func TestPolicyIsAcceptedOnlyThroughThePinnedList(t *testing.T) {
	raw := []byte(valid())
	for _, list := range [][]string{nil, {d("0")}, {Digest(append(raw, '\n'))}} {
		_, err := Admit(raw, list)
		var e *Error
		require.ErrorAs(t, err, &e)
		assert.Equal(t, CodeUnaccepted, e.Code)
	}
}

func TestMalformedPoliciesAreRefused(t *testing.T) {
	module := `{"envelope_digest":"` + d("1") + `","profile_id":"cic:bind@0.1.0","profile_digest":"` + d("2") + `"}`
	cases := map[string]string{
		"unknown key":         strings.Replace(valid(), `"version":1,`, `"version":1,"extra":true,`, 1),
		"repeated key":        strings.Replace(valid(), `"version":1,`, `"version":1,"version":1,`, 1),
		"wrong kind":          strings.Replace(valid(), Kind, "Other", 1),
		"wrong version":       strings.Replace(valid(), `"version":1`, `"version":2`, 1),
		"missing contracts":   `{"kind":"CICEvaluatorPolicy","version":1,"binding_modules":[]}`,
		"bad module digest":   strings.Replace(valid(), d("1"), "sha256:12", 1),
		"duplicate module":    strings.Replace(valid(), module, module+","+module, 1),
		"bad contract id":     strings.Replace(valid(), "cic-eval/engine-process@2", "engine", 1),
		"duplicate contract":  strings.Replace(valid(), "cic-eval/other@1", "cic-eval/engine-process@2", 1),
		"bad binary digest":   strings.Replace(valid(), d("3"), strings.ToUpper(d("a")), 1),
		"duplicate evaluator": strings.Replace(valid(), d("4"), d("3"), 1),
		"missing label":       strings.Replace(valid(), `,"label":"b"`, ``, 1),
	}
	for name, raw := range cases {
		require.NotEqual(t, valid(), raw, name)
		_, err := admit(raw)
		var e *Error
		require.ErrorAs(t, err, &e, name)
		assert.Equal(t, CodeInvalid, e.Code, name)
	}
}

func TestARefusalRendersItsCodeAndDetail(t *testing.T) {
	assert.Equal(t, "C: detail", (&Error{Code: "C", Detail: "detail"}).Error())
}
