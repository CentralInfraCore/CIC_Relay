package o1verify

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// effBody is a response with a declared field, a number, a list read back for a flag, a flag to invert and a field to rename.
const effBody = `{"id":"` + originRes + `","compartmentId":"` + originScope + `","displayName":"prod","mtu":9000,"ipv6CidrBlocks":["fd00::/56"],"insecure":false}`

const effProfile = `{"kind":"CICEffectiveConfigProfileV1","operations":["observe"],"projection":["displayName","mtu"],"derivations":[` +
	`{"field":"isIpv6Enabled","from":"ipv6CidrBlocks","rule":"bool-from-nonempty"},` +
	`{"field":"secure","from":"insecure","rule":"bool-invert"},` +
	`{"field":"label","from":"displayName","rule":"rename"}]}`

const effGood = `{"displayName":"prod","mtu":9000,"isIpv6Enabled":true,"secure":true,"label":"prod"}`

func effCase(profile, body, effective string) *originCase {
	c := goodOrigin()
	c.body = body
	c.result = `{"state":` + body + `,"effective_config":` + effective + `,"provider_metadata":{"resource_id":"x"}}`
	if profile != "" {
		c.profiles = [][]byte{[]byte(profile)}
	}
	return c
}

func TestEffectiveConfigFollowsFromTheResponseByThePinnedProfile(t *testing.T) {
	got := effCase(effProfile, effBody, effGood).run()
	assert.Empty(t, got.reason)
	assert.True(t, got.effective.checked)
	assert.Empty(t, got.effective.reason)
	assert.Equal(t, []string{"effective_config_profile=" + sha([]byte(effProfile))}, got.effective.basis)
	// the member order and the spacing the module wrote are not the response's: the same document
	assert.Empty(t, effCase(effProfile, effBody, `{ "label":"prod", "secure":true, "isIpv6Enabled": true, "mtu":9000,"displayName":"prod" }`).run().effective.reason)
}

func TestNothingPinnedMeansNothingChecked(t *testing.T) {
	got := effCase("", effBody, `{"anything":1}`).run()
	assert.Empty(t, got.reason)
	assert.False(t, got.effective.checked, "no profile: the claim stays open, as before")
}

func TestEffectiveConfigRefusals(t *testing.T) {
	cases := map[string]struct {
		profile, body, eff string
		want               string
	}{
		"a key the profile does not account for":          {effProfile, effBody, strings.Replace(effGood, `"label":"prod"`, `"label":"prod","subnetId":"ocid1.subnet.oc1..x"`, 1), ReasonEffectiveConfigMismatch},
		"a missing key":                                   {effProfile, effBody, `{"displayName":"prod","mtu":9000,"isIpv6Enabled":true,"secure":true}`, ReasonEffectiveConfigMismatch},
		"a copied value that is not the response's":       {effProfile, effBody, strings.Replace(effGood, "9000", "1500", 1), ReasonEffectiveConfigMismatch},
		"a number written another way":                    {effProfile, effBody, strings.Replace(effGood, "9000", "9e3", 1), ReasonEffectiveConfigMismatch},
		"a derived flag the wrong way round":              {effProfile, effBody, strings.Replace(effGood, `"secure":true`, `"secure":false`, 1), ReasonEffectiveConfigMismatch},
		"a flag derived from nothing":                     {effProfile, effBody, strings.Replace(effGood, `"isIpv6Enabled":true`, `"isIpv6Enabled":false`, 1), ReasonEffectiveConfigMismatch},
		"a renamed value that is not the source's":        {effProfile, effBody, strings.Replace(effGood, `"label":"prod"`, `"label":"test"`, 1), ReasonEffectiveConfigMismatch},
		"a derived key whose source the response lacks":   {effProfile, strings.Replace(effBody, `,"insecure":false`, "", 1), effGood, ReasonEffectiveConfigMismatch},
		"no effective configuration":                      {effProfile, effBody, `null`, ReasonEffectiveConfigMismatch},
		"an effective configuration that is no object":    {effProfile, effBody, `[]`, ReasonEffectiveConfigMismatch},
		"a profile for another operation":                 {strings.Replace(effProfile, `["observe"]`, `["other"]`, 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
		"a profile that names a rule that does not exist": {strings.Replace(effProfile, "bool-invert", "shell-out", 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
		"a profile of another kind":                       {strings.Replace(effProfile, "V1", "V2", 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
		"a profile with a key the form does not have":     {strings.Replace(effProfile, `"projection"`, `"note":"x","projection"`, 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
		"a profile that derives one field twice":          {strings.Replace(effProfile, `"field":"secure"`, `"field":"label"`, 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
		"a profile that lists a field twice":              {strings.Replace(effProfile, `"displayName","mtu"`, `"mtu","mtu"`, 1), effBody, effGood, ReasonEffectiveProfileNotPinned},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := effCase(c.profile, c.body, c.eff).run()
			assert.Empty(t, got.reason, "the observation itself is bound; only its effective configuration is judged")
			assert.True(t, got.effective.checked)
			assert.Equal(t, c.want, got.effective.reason)
		})
	}
	t.Run("two pinned profiles name the operation", func(t *testing.T) {
		c := effCase(effProfile, effBody, effGood)
		c.profiles = append(c.profiles, []byte(strings.Replace(effProfile, `"projection":["displayName","mtu"]`, `"projection":["displayName"]`, 1)))
		assert.Equal(t, ReasonEffectiveProfileNotPinned, c.run().effective.reason)
	})
	t.Run("the pinned profile is not retained", func(t *testing.T) {
		c := effCase(effProfile, effBody, effGood)
		c.after = func(c *originCase, ev originEvidence) { delete(ev, sha([]byte(effProfile))) }
		assert.Equal(t, ReasonEvidenceNotRetained, c.run().effective.reason)
	})
	t.Run("the bytes under the profile's digest are not its", func(t *testing.T) {
		c := effCase(effProfile, effBody, effGood)
		c.after = func(c *originCase, ev originEvidence) { ev[sha([]byte(effProfile))] = []byte(effProfile + " ") }
		assert.Equal(t, ReasonEvidenceAltered, c.run().effective.reason)
	})
	t.Run("a key twice is refused before the effective configuration is judged", func(t *testing.T) {
		got := effCase(effProfile, effBody, `{"displayName":"x","displayName":"prod","mtu":9000,"isIpv6Enabled":true,"secure":true,"label":"prod"}`).run()
		assert.Equal(t, ReasonDuplicateKey, got.reason)
	})
	t.Run("positive control", func(t *testing.T) {
		assert.Empty(t, effCase(effProfile, effBody, effGood).run().effective.reason)
	})
}

// the rules are the ones the module applies, on the same bytes.
func TestTheDerivationRulesOnTheResponsesOwnBytes(t *testing.T) {
	p, ok := parseProfile([]byte(effProfile))
	require.True(t, ok)
	state := func(doc string) map[string]string {
		m, ok := members([]byte(doc))
		require.True(t, ok)
		out := map[string]string{}
		for k, v := range p.expected(m, nil) {
			out[k] = string(v)
		}
		return out
	}
	for _, empty := range []string{`[]`, `""`, `{}`, `0`, `false`, `null`} {
		assert.Equal(t, "false", state(`{"ipv6CidrBlocks":` + empty + `}`)["isIpv6Enabled"], empty)
	}
	assert.Equal(t, "true", state(`{"ipv6CidrBlocks":[ ]}`)["isIpv6Enabled"], "an empty list written with inner whitespace counts as present")
	assert.Equal(t, "true", state(`{"ipv6CidrBlocks":["a"]}`)["isIpv6Enabled"])
	assert.Equal(t, "false", state(`{"insecure":true}`)["secure"])
	assert.Equal(t, "true", state(`{"insecure":false}`)["secure"])
	assert.Equal(t, "true", state(`{"insecure":null}`)["secure"], "anything but the literal true inverts to true")
	assert.NotContains(t, state(`{}`), "secure", "no source, no value")
	assert.Equal(t, `"prod"`, state(`{"displayName":"prod"}`)["label"])
}

func TestTheEffectiveClaim(t *testing.T) {
	find := func(list []Claim) Claim {
		for _, c := range list {
			if c.ID == ClaimEffectiveConfig {
				return c
			}
		}
		t.Fatal("no effective configuration claim")
		return Claim{}
	}
	bound := func(e effectiveOutcome) []Claim {
		return claims(VerdictVerified, []int{1}, observationOrigin{basis: []string{"b"}, effective: e}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, writeOutcome{}, writeOutcome{}, false)
	}
	open := find(bound(effectiveOutcome{}))
	assert.Equal(t, ClaimNotEstablished, open.Status)
	assert.Equal(t, ReasonNoCheck, open.Reason)
	ok := find(bound(effectiveOutcome{checked: true, basis: []string{"effective_config_profile=x"}}))
	assert.Equal(t, ClaimEstablished, ok.Status)
	assert.Equal(t, []string{"effective_config_profile=x"}, ok.Basis)
	assert.False(t, ok.Mandatory)
	bad := find(bound(effectiveOutcome{checked: true, reason: ReasonEffectiveConfigMismatch}))
	assert.Equal(t, ClaimNotEstablished, bad.Status)
	assert.Equal(t, ReasonEffectiveConfigMismatch, bad.Reason)
	// an observation that is not bound has no effective configuration to judge
	unbound := find(claims(VerdictVerified, []int{1}, observationOrigin{reason: ReasonStateMismatch, effective: effectiveOutcome{checked: true}}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, writeOutcome{}, writeOutcome{}, false))
	assert.Equal(t, ClaimNotEstablished, unbound.Status)
	assert.Equal(t, ReasonNoCheck, unbound.Reason)
	// required: not checked, mismatched and not-bound are mandatory claims that are open; an established one is mandatory too
	req := func(o observationOrigin) Claim {
		for _, c := range claims(VerdictVerified, []int{1}, o, inputComposition{}, schemaAdmission{}, materialOutcome{}, true, writeOutcome{}, writeOutcome{}, false) {
			if c.ID == ClaimEffectiveConfig {
				return c
			}
		}
		t.Fatal("no effective configuration claim")
		return Claim{}
	}
	for name, o := range map[string]observationOrigin{
		"no profile pinned":                 {basis: []string{"b"}},
		"a value the profile does not give": {basis: []string{"b"}, effective: effectiveOutcome{checked: true, reason: ReasonEffectiveConfigMismatch}},
		"an observation not bound":          {reason: ReasonStateMismatch, effective: effectiveOutcome{checked: true}},
	} {
		c := req(o)
		assert.True(t, c.Mandatory, name)
		assert.Equal(t, ClaimNotEstablished, c.Status, name)
	}
	est := req(observationOrigin{basis: []string{"b"}, effective: effectiveOutcome{checked: true, basis: []string{"p"}}})
	assert.True(t, est.Mandatory)
	assert.Equal(t, ClaimEstablished, est.Status)
}
