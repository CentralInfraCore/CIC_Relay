// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One operation name can admit the read of several kinds of object: each further template is as exact as the first, the binding of the
// resource id still decides which object it is, and nothing outside the listed templates is admitted.
func TestAnOperationMayAdmitAFewExactTemplatesForTheSameBoundObject(t *testing.T) {
	also := func(c *Config) {
		op := c.Policy.Operations["observe"]
		op.AlsoPathTemplates = []string{"/20160918/subnets/{resource_id}"}
		c.Policy.Operations["observe"] = op
	}
	for name, c := range map[string]struct {
		path string
		code string
	}{
		"the first template":       {"/20160918/vcns/" + resA, ""},
		"the further template":     {"/20160918/subnets/" + resA, ""},
		"a template not listed":    {"/20160918/instances/" + resA, CodePolicyPath},
		"a further one, traversal": {"/20160918/subnets/../vcns/" + resA, CodePolicyPath},
		"a further one, a prefix":  {"/20160918/subnets/" + resA + "/x", CodePolicyPath},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, also)
			req := baseReq()
			sub(req, "request")["path"] = c.path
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
	t.Run("the policy refuses a template without the placeholder, one on a collection, and keeps its digest without the field", func(t *testing.T) {
		p := refPolicy()
		digest := p.Digest()
		op := p.Operations["observe"]
		op.AlsoPathTemplates = []string{"/20160918/subnets/x"}
		p.Operations["observe"] = op
		assert.Error(t, p.Validate())
		op.AlsoPathTemplates = []string{"/20160918/subnets/{resource_id}"}
		p.Operations["observe"] = op
		require.NoError(t, p.Validate())
		assert.NotEqual(t, digest, p.Digest(), "the templates are part of what the policy's digest pins")
		coll := collectionPolicy()
		c := coll.Operations["create"]
		c.AlsoPathTemplates = []string{"/20160918/x"}
		coll.Operations["create"] = c
		assert.Error(t, coll.Validate())
	})
}
