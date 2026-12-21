// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heldPolicy admits the read of a VCN by identifier and binds the VCNs the ledger holds.
func heldPolicy(c *Config) {
	delete(c.Policy.Bindings, resA)
	c.Policy.HeldBindings = map[string]string{"ocid1.vcn.": digD}
	c.Held = func(id string) bool { return id == resA }
}

// An identifier a create made cannot be written into the policy beforehand: the policy binds it by the prefix of its kind, and only while the
// operator's ledger holds the identifier. The prefix alone allows nothing, another kind's prefix binds nothing, and an identifier the policy
// binds exactly keeps its own binding.
func TestAHeldIdentifierIsBoundByItsKindAndNothingElseIs(t *testing.T) {
	for name, c := range map[string]struct {
		id, ledgerHolds string
		code            string
	}{
		"an identifier the ledger holds":            {resA, resA, ""},
		"an identifier the ledger does not hold":    {resA, "", CodePolicyTarget},
		"another identifier of the kind not held":   {"ocid1.vcn.oc1.eu-frankfurt-1.other", resA, CodePolicyTarget},
		"an identifier of a kind the prefix is not": {subA, subA, CodePolicyTarget},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(cfg *Config) {
				heldPolicy(cfg)
				cfg.Held = func(id string) bool { return c.ledgerHolds != "" && id == c.ledgerHolds }
			})
			req := baseReq()
			sub(req, "intent")["resource_id"] = c.id
			sub(req, "request")["path"] = "/20160918/vcns/" + c.id
			resp, _ := r.do(t, req)
			if c.code == "" {
				assert.Equal(t, "completed", resp.Outcome)
				return
			}
			assert.Equal(t, "denied", resp.Outcome)
			require.NotNil(t, resp.Denial)
			assert.Equal(t, c.code, resp.Denial.Code)
			r.assertNothingLeft(t)
		})
	}
	exact := Policy{Bindings: map[string]string{resA: digD}, HeldBindings: map[string]string{"ocid1.vcn.": "sha256:" + string(make([]byte, 0)) + "00"}}
	assert.Equal(t, exact.Bindings, exact.withHeld(resA, func(string) bool { return true }).Bindings, "an exact binding is kept")
	assert.Nil(t, Policy{}.withHeld(resA, func(string) bool { return true }).Bindings, "no prefix binds nothing")
}

// A held binding is an identifier prefix of a kind with a digest; anything else is refused when the policy is admitted.
func TestAHeldBindingIsAKindPrefixWithADigest(t *testing.T) {
	p := refPolicy()
	p.HeldBindings = map[string]string{"ocid1.vcn.": digD}
	require.NoError(t, p.Validate())
	for name, h := range map[string]map[string]string{
		"not an identifier":    {"vcn.": digD},
		"no kind boundary":     {"ocid1.vcn": digD},
		"a digest that is not": {"ocid1.vcn.": "x"},
		"an empty prefix":      {"": digD},
	} {
		q := refPolicy()
		q.HeldBindings = h
		assert.Error(t, q.Validate(), name)
	}
	assert.Equal(t, refPolicy().Digest(), func() string { q := refPolicy(); q.HeldBindings = nil; return q.Digest() }(), "a policy without the member keeps its digest")
}
