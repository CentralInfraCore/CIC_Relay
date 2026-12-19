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
