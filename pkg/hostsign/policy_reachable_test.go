// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package hostsign

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func eqE_setOp(p Policy, name string, f func(*OperationPolicy)) Policy {
	op := p.Operations[name]
	f(&op)
	p.Operations[name] = op
	return p
}

// 00009f7d79: Bytes of a policy with no operations map encodes an empty object, never null.
func TestBytesOfNoOperationsIsAnEmptyObject(t *testing.T) {
	assert.Contains(t, string(Policy{}.Bytes()), `"operations":{}`)
}

// 460214b741, c0382b0f43, 8071b00b8a, 776e004897, 4c132972d1: the digest does not depend on the order of the list fields.
func TestDigestIgnoresListOrder(t *testing.T) {
	a, b := refPolicy(), refPolicy()
	b.Hosts = []string{"b.example.com", "a.example.com"}
	a.Hosts = []string{"a.example.com", "b.example.com"}
	assert.Equal(t, a.Digest(), b.Digest(), "hosts")
	a, b = refPolicy(), refPolicy()
	b.ResponseHeaderAllowlist = []string{"set-cookie", "etag"}
	a.ResponseHeaderAllowlist = []string{"etag", "set-cookie"}
	assert.Equal(t, a.Digest(), b.Digest(), "allowlist")
	a, b = refPolicy(), refPolicy()
	b = eqE_setOp(b, "observe", func(o *OperationPolicy) { o.Methods = []string{"HEAD", "GET"} })
	assert.Equal(t, a.Digest(), b.Digest(), "methods")
	a = eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.QueryKeys = []string{"a", "b"} })
	b = eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.QueryKeys = []string{"b", "a"} })
	assert.Equal(t, a.Digest(), b.Digest(), "query keys")
}

// Validate mutants: each policy below is refused by the original and admitted by the mutant.
func TestValidateRefuses(t *testing.T) {
	cases := map[string]func() Policy{
		// 17947ee946
		"related template without leading slash": func() Policy {
			return eqE_setOp(relatedPolicy(), "observe-boot-volume", func(o *OperationPolicy) { o.PathTemplate = "x/{related_id}" })
		},
		// 1b196e0bd3
		"companion with GET and HEAD": func() Policy {
			return eqE_setOp(companionPolicy(), "observe-attachments", func(o *OperationPolicy) { o.Methods = []string{"GET", "HEAD"} })
		},
		// 2909d54752
		"related_require on a plain op": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.RelatedRequire = map[string]string{"a": "b"} })
		},
		// 82f9a9cf23
		"related_where on a plain op": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.RelatedWhere = map[string]string{"a": "b"} })
		},
		// 378b32b11e
		"a dot-dot resource id": func() Policy { p := refPolicy(); p.Bindings[".."] = digD; return p },
		// 3db9f0a209
		"no hosts": func() Policy { p := refPolicy(); p.Hosts = nil; return p },
		// 41bac2538d (deterministic): a bad binding after the related op
		"a related policy with a bad binding": func() Policy { p := relatedPolicy(); p.Bindings["a b"] = digD; return p },
		// 4d866ef101
		"paging header not among recorded headers under v3": func() Policy {
			p := companionPolicy()
			p.RecordResponseHeaders = []string{"etag"}
			return p
		},
		// 6595f539c8
		"unknown method": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.Methods = []string{"FOO"} })
		},
		// 79c2fee159
		"collection template without leading slash": func() Policy {
			return eqE_setOp(collectionPolicy(), "create", func(o *OperationPolicy) { o.PathTemplate = "20160918/vcns" })
		},
		// 894acf8cf8
		"an upper-case host": func() Policy { p := refPolicy(); p.Hosts = []string{"Iaas.example.com"}; return p },
		// 8c14b5482c
		"an id prefix that is no identifier prefix": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.IDPrefix = "vcn." })
		},
		// 92d202fd51
		"a binding digest that is not sha256": func() Policy { p := refPolicy(); p.Bindings[resA] = "x"; return p },
		// a00fb5f314
		"an upper-case allowed response header": func() Policy {
			p := refPolicy()
			p.ResponseHeaderAllowlist = []string{"ETag"}
			return p
		},
		// b0289b5fe1
		"a companion that is not a collection": func() Policy {
			p := companionPolicy()
			p.Operations["observe-one"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/x/{resource_id}", ReadsFor: "observe", PagingHeader: "opc-next-page"}
			return p
		},
		// c9d25a0ade
		"a POST companion": func() Policy {
			return eqE_setOp(companionPolicy(), "create", func(o *OperationPolicy) { o.ReadsFor, o.PagingHeader = "observe", "opc-next-page" })
		},
		// bb68dd3b23
		"an operation without methods": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.Methods = nil })
		},
		// dbee4a7175
		"an operation without a name": func() Policy {
			p := refPolicy()
			p.Operations[""] = p.Operations["observe"]
			return p
		},
		// cc1ae837f4
		"a plain template without leading slash": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.PathTemplate = "x/{resource_id}" })
		},
		// d07b8eac58
		"a related pattern anchored only at the start": func() Policy {
			return eqE_setOp(relatedPolicy(), "observe-boot-volume", func(o *OperationPolicy) { o.RelatedPattern = `^ocid1\.bootvolume\.` })
		},
		// d33fa69c9b
		"two further paths of the same kind": func() Policy {
			return eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) {
				o.IDPrefix = "ocid1.vcn."
				o.AlsoPaths = []AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}, {PathTemplate: "/20160918/subnets2/{resource_id}", IDPrefix: "ocid1.subnet."}}
			})
		},
		// f4b7d22e0e
		"no operations": func() Policy { p := refPolicy(); p.Operations = nil; return p },
	}
	for name, mk := range cases {
		assert.Error(t, mk().Validate(), name)
	}
	// c2c7148e90: an id prefix of an identifier kind is admitted
	ok := eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.IDPrefix = "ocid1.vcn." })
	assert.NoError(t, ok.Validate())
}

// 7716a91022, ce6c55a5e0, ea378fcbaf: the template of a resource id is decided by its kind.
func TestTemplateFor(t *testing.T) {
	op := OperationPolicy{PathTemplate: "/v/{resource_id}", IDPrefix: "ocid1.vcn.", AlsoPaths: []AlsoPath{
		{PathTemplate: "/s/{resource_id}", IDPrefix: "ocid1.subnet."}, {PathTemplate: "/i/{resource_id}", IDPrefix: "ocid1.instance."}}}
	_, ok := op.TemplateFor("ocid1.bucket.x")
	assert.False(t, ok, "a kind no template is for")
	tmpl, ok := op.TemplateFor(instB)
	assert.True(t, ok)
	assert.Equal(t, "/i/{resource_id}", tmpl, "the second further path")
	single := OperationPolicy{PathTemplate: "/v/{resource_id}", IDPrefix: "ocid1.vcn."}
	tmpl, ok = single.TemplateFor(subA)
	assert.True(t, ok, "without further paths the one template, whatever the id")
	assert.Equal(t, "/v/{resource_id}", tmpl)
}

// 6dcd8fcb71, 877009f5c6: an undetermined query has no digest.
func TestUndeterminedQueryHasNoDigest(t *testing.T) {
	free := OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}", QueryKeys: []string{"limit"}}
	d, ok := free.ExpectedQueryDigest(resA, compA)
	assert.False(t, ok)
	assert.Equal(t, "", d)
}

// 0eb1137dae, 2e60edf5ba, e1dee1da45, 259f130458: nil exactly when not determined, an empty map for no query.
func TestExpectedQueryNilness(t *testing.T) {
	coll := OperationPolicy{Collection: true, QueryKeys: []string{"a", "b"}, QueryBind: map[string]string{"a": "scope"}, QueryPin: map[string][]string{"b": {"x", "y"}}}
	q, ok := coll.ExpectedQuery(resA, "")
	assert.False(t, ok)
	assert.Nil(t, q, "a bound key with nothing to bind")
	q, ok = coll.ExpectedQuery(resA, compA)
	assert.False(t, ok)
	assert.Nil(t, q, "two pinned values")
	q, ok = OperationPolicy{QueryKeys: []string{"a"}}.ExpectedQuery(resA, compA)
	assert.False(t, ok)
	assert.Nil(t, q, "not a collection")
	q, ok = OperationPolicy{}.ExpectedQuery(resA, compA)
	assert.True(t, ok)
	assert.NotNil(t, q)
	assert.Equal(t, map[string]string{}, q)
}

// 6d7b50b079: a non-collection operation's query is never determined, even if (unvalidated) it pins its key.
func TestExpectedQueryOfAPlainOpWithAPin(t *testing.T) {
	op := OperationPolicy{QueryKeys: []string{"a"}, QueryPin: map[string][]string{"a": {"x"}}}
	_, ok := op.ExpectedQuery(resA, compA)
	assert.False(t, ok)
}

// 3523010422: the presence rule for bound keys belongs to a collection operation (unvalidated policy).
func TestPresenceRuleOnlyForCollections(t *testing.T) {
	p := refPolicy()
	p = eqE_setOp(p, "observe", func(o *OperationPolicy) { o.QueryBind = map[string]string{"a": "resource_id"} })
	ti := TargetIntent{Operation: "observe", ResourceID: resA, BindingDigest: digD}
	assert.Equal(t, "", p.ValidateTarget(ti, "GET", testHost, "/20160918/vcns/"+resA, nil))
}

// b58c802002: a query key of a plain operation carries any value.
func TestPlainQueryKeyIsFree(t *testing.T) {
	p := eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.QueryKeys = []string{"limit"} })
	require.NoError(t, p.Validate())
	ti := TargetIntent{Operation: "observe", ResourceID: resA, BindingDigest: digD}
	assert.Equal(t, "", p.ValidateTarget(ti, "GET", testHost, "/20160918/vcns/"+resA, map[string]string{"limit": "5"}))
}

// f4d0127cda: an escape assembled from the template and the id is refused (validated policy).
func TestAssembledEscapeIsRefused(t *testing.T) {
	p := eqE_setOp(refPolicy(), "observe", func(o *OperationPolicy) { o.PathTemplate = "/20160918/a%2{resource_id}" })
	p.Bindings["eabc"] = digD
	require.NoError(t, p.Validate())
	ti := TargetIntent{Operation: "observe", ResourceID: "eabc", BindingDigest: digD}
	assert.Equal(t, CodePolicyPath, p.ValidateTarget(ti, "GET", testHost, "/20160918/a%2eabc", nil))
}

// ad02e8b3de, b7f931ce1d: the identifier of a related path with a suffix; none when empty.
func TestRelatedIDWithSuffix(t *testing.T) {
	op := OperationPolicy{PathTemplate: "/a/{related_id}/b", RelatedPattern: `^.*$`}
	id, ok := op.RelatedPathID("/a/x/b")
	assert.True(t, ok)
	assert.Equal(t, "x", id)
	_, ok = op.RelatedPathID("/a//b")
	assert.False(t, ok, "an empty identifier")
}

// 1b090b6fd1: held bindings with no Held function bind nothing (and do not panic).
func TestHeldBindingsWithoutHeld(t *testing.T) {
	p := refPolicy()
	p.HeldBindings = map[string]string{"ocid1.vcn.": digD}
	assert.NotPanics(t, func() { p.withHeld("ocid1.vcn.oc1.x", nil) })
	r := newRig(t, func(c *Config) {
		delete(c.Policy.Bindings, resA)
		c.Policy.HeldBindings = map[string]string{"ocid1.vcn.": digD}
		c.Held = nil
	})
	resp, _ := r.do(t, baseReq())
	assert.Equal(t, "denied", resp.Outcome)
}

// 077e22c54b: a held binding when the policy binds nothing exactly.
func TestHeldBindingWithNoExactBindings(t *testing.T) {
	r := newRig(t, func(c *Config) { heldPolicy(c) })
	require.Empty(t, r.e.cfg.Policy.Bindings)
	resp, _ := r.do(t, baseReq())
	assert.Equal(t, "completed", resp.Outcome)
}

var _ = strings.Contains
