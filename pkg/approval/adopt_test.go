package approval

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func adoptDoc(mut func(m map[string]string)) []byte {
	g := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	m := map[string]string{"kind": KindAdoptDecision, "operation": "create-vcn", "binding_digest": g("1"), "scope_id": "scope-a", "logical_target": "vcn-ext",
		"resource_id": "ocid1.vcn.x", "evidence_digest": g("3"), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z"}
	if mut != nil {
		mut(m)
	}
	out := "{"
	for k, v := range m {
		out += `"` + k + `":"` + v + `",`
	}
	return []byte(out + `"bundle_version":5}`)
}

// An adoption is a Decision of its own: strict, and identified by the logical target and the object it binds; its logical key is the one
// a create of the same logical target reserves.
func TestAnAdoptDecisionIsStrictAndNamesTheBindingItMakes(t *testing.T) {
	d, err := ParseAdopt(adoptDoc(nil))
	require.NoError(t, err)
	assert.Equal(t, "create-vcn|adopt@scope-a/vcn-ext/ocid1.vcn.x", d.TargetString())
	assert.Equal(t, "create-vcn|create@scope-a/vcn-ext", d.LogicalKey())
	assert.Equal(t, uint64(5), d.bundleVersion())
	nb, na := d.window()
	assert.True(t, na.After(nb))
	dg, err := d.Digest()
	require.NoError(t, err)
	for name, mut := range map[string]func(map[string]string){
		"another object":   func(m map[string]string) { m["resource_id"] = "ocid1.vcn.y" },
		"another name":     func(m map[string]string) { m["logical_target"] = "vcn-y" },
		"another evidence": func(m map[string]string) { m["evidence_digest"] = "sha256:" + strings.Repeat("4", 64) },
	} {
		o, err := ParseAdopt(adoptDoc(mut))
		require.NoError(t, err, name)
		odg, _ := o.Digest()
		assert.NotEqual(t, dg, odg, name+" changes what is approved")
	}
	for name, mut := range map[string]func(map[string]string){
		"another kind":       func(m map[string]string) { m["kind"] = KindUpdateClose },
		"an unknown member":  func(m map[string]string) { m["class"] = "x" },
		"a missing member":   func(m map[string]string) { delete(m, "resource_id") },
		"a bad digest":       func(m map[string]string) { m["binding_digest"] = "sha256:xyz" },
		"a bad evidence":     func(m map[string]string) { m["evidence_digest"] = "x" },
		"a name outside":     func(m map[string]string) { m["logical_target"] = "a b" },
		"an empty id":        func(m map[string]string) { m["resource_id"] = "" },
		"an inverted window": func(m map[string]string) { m["not_after"] = "2026-12-12T09:00:00Z" },
		"a bad time":         func(m map[string]string) { m["not_before"] = "yesterday" },
	} {
		_, err := ParseAdopt(adoptDoc(mut))
		assert.Error(t, err, name)
	}
	_, err = ParseAdopt([]byte(`{"kind":"` + KindAdoptDecision + `"}`))
	assert.Error(t, err)
	_, err = ParseAdopt(append(adoptDoc(nil), ' ', '{'))
	assert.Error(t, err)
}

// An adoption may state the relation it expects of the object by semantic role: the roles are part of what is approved, are read strictly,
// and name no provider identifier. A decision without them is the decision it always was.
func TestAnAdoptDecisionStatesTheExpectedRelationsByRole(t *testing.T) {
	plain, err := ParseAdopt(adoptDoc(nil))
	require.NoError(t, err)
	assert.Nil(t, plain.ExpectedRelations)
	with := func(roles string) []byte {
		raw := adoptDoc(nil)
		return append(raw[:len(raw)-1], []byte(`,"expected_relations":`+roles+`}`)...)
	}
	d, err := ParseAdopt(with(`{"subnetId":"cic-ref:scope-a:prod-subnet"}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"subnetId": "cic-ref:scope-a:prod-subnet"}, d.ExpectedRelations)
	a, _ := plain.Digest()
	b, _ := d.Digest()
	assert.NotEqual(t, a, b, "the expectation is what is approved")
	canon, err := d.Canonical()
	require.NoError(t, err)
	again, err := ParseAdopt(canon)
	require.NoError(t, err)
	assert.Equal(t, d.ExpectedRelations, again.ExpectedRelations)
	for name, roles := range map[string]string{
		"an identifier, not a role":   `{"subnetId":"ocid1.subnet.oc1.eu-frankfurt-1.aaaa"}`,
		"a role with no name":         `{"subnetId":"cic-ref:scope-a"}`,
		"another prefix":              `{"subnetId":"x-ref:scope-a:prod-subnet"}`,
		"a null role":                 `{"subnetId":null}`,
		"a member twice":              `{"subnetId":"cic-ref:s:a","subnetId":"cic-ref:s:b"}`,
		"a role that is not a string": `{"subnetId":1}`,
	} {
		_, err := ParseAdopt(with(roles))
		assert.Error(t, err, name)
	}
}
