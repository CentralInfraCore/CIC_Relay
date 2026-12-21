// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	subA  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	instB = "ocid1.instance.oc1.eu-frankfurt-1.bbbb"
)

// multiKind is the reference policy whose observe reads a VCN or a subnet, each at its own exact path, the kind decided by the resource id.
func multiKind(c *Config) {
	op := c.Policy.Operations["observe"]
	op.IDPrefix = "ocid1.vcn."
	op.AlsoPaths = []AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}}
	c.Policy.Operations["observe"] = op
	c.Policy.Bindings[subA] = digD
	c.Policy.Bindings[instB] = digD
}

// One operation name can admit the read of several kinds of object: each is as exact as a single template, the kind of the resource id
// decides which template applies, so that the binding of one kind is never used on the path of another, and nothing else is admitted.
func TestAnOperationAdmitsEachKindOnlyAtItsOwnExactPath(t *testing.T) {
	for name, c := range map[string]struct {
		id, path, code string
	}{
		"a vcn at the vcn path":               {resA, "/20160918/vcns/" + resA, ""},
		"a subnet at the subnet path":         {subA, "/20160918/subnets/" + subA, ""},
		"a vcn's binding at the subnet path":  {resA, "/20160918/subnets/" + resA, CodePolicyPath},
		"a subnet's binding at the vcn path":  {subA, "/20160918/vcns/" + subA, CodePolicyPath},
		"a kind the operation does not admit": {instB, "/20160918/instances/" + instB, CodePolicyPath},
		"a kind not admitted at another path": {instB, "/20160918/vcns/" + instB, CodePolicyPath},
		"traversal":                           {subA, "/20160918/subnets/../vcns/" + resA, CodePolicyPath},
		"a suffix":                            {subA, "/20160918/subnets/" + subA + "/x", CodePolicyPath},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, multiKind)
			req := baseReq()
			sub(req, "request")["path"] = c.path
			sub(req, "intent")["resource_id"] = c.id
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
}

// The policy that lists further paths names the kind of every one of them, none is the prefix of another, a template needs its
// placeholder, a collection operation has none, and a policy without the members keeps its digest.
func TestThePolicyOfSeveralKindsIsClosed(t *testing.T) {
	p := refPolicy()
	digest := p.Digest()
	set := func(f func(*OperationPolicy)) Policy {
		q := refPolicy()
		op := q.Operations["observe"]
		op.IDPrefix = "ocid1.vcn."
		op.AlsoPaths = []AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}}
		f(&op)
		q.Operations["observe"] = op
		return q
	}
	good := set(func(*OperationPolicy) {})
	require.NoError(t, good.Validate())
	assert.NotEqual(t, digest, good.Digest(), "the paths are part of what the policy's digest pins")
	assert.Equal(t, digest, refPolicy().Digest(), "a policy without them is what it was")
	for name, f := range map[string]func(*OperationPolicy){
		"a template without the placeholder": func(o *OperationPolicy) { o.AlsoPaths[0].PathTemplate = "/20160918/subnets/x" },
		"a template with a traversal":        func(o *OperationPolicy) { o.AlsoPaths[0].PathTemplate = "/20160918/../subnets/{resource_id}" },
		"no prefix for the first template":   func(o *OperationPolicy) { o.IDPrefix = "" },
		"no prefix for the further one":      func(o *OperationPolicy) { o.AlsoPaths[0].IDPrefix = "" },
		"the same prefix twice":              func(o *OperationPolicy) { o.AlsoPaths[0].IDPrefix = "ocid1.vcn." },
		"a prefix of the other":              func(o *OperationPolicy) { o.AlsoPaths[0].IDPrefix = "ocid1.vcn.oc1." },
	} {
		assert.Error(t, set(f).Validate(), name)
	}
	coll := collectionPolicy()
	c := coll.Operations["create"]
	c.AlsoPaths = []AlsoPath{{PathTemplate: "/20160918/x/{resource_id}", IDPrefix: "ocid1.x."}}
	coll.Operations["create"] = c
	assert.Error(t, coll.Validate(), "a collection operation has no further paths")
}
