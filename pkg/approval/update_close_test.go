package approval

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ucDoc(mut func(m map[string]string)) []byte {
	g := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	m := map[string]string{"kind": KindUpdateClose, "update_approval_digest": g("1"), "update_decision_digest": g("2"), "target": "update-vcn|ocid1.vcn.x",
		"evidence_digest": g("3"), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z"}
	if mut != nil {
		mut(m)
	}
	out := "{"
	first := true
	for k, v := range m {
		if !first {
			out += ","
		}
		first = false
		out += `"` + k + `":"` + v + `"`
	}
	return []byte(out + `,"bundle_version":5}`)
}

// A closing is a Decision of its own: strict, and identified by the update it closes.
func TestAnUpdateCloseIsStrictAndIdentifiedByTheUpdateItCloses(t *testing.T) {
	d, err := ParseUpdateClose(ucDoc(nil))
	require.NoError(t, err)
	assert.Equal(t, "close-update|"+d.UpdateApprovalDigest, d.TargetString())
	dg, err := d.Digest()
	require.NoError(t, err)
	d2, err := ParseUpdateClose(ucDoc(nil))
	require.NoError(t, err)
	dg2, _ := d2.Digest()
	assert.Equal(t, dg, dg2, "the digest is of the canonical form")
	other, err := ParseUpdateClose(ucDoc(func(m map[string]string) { m["evidence_digest"] = "sha256:" + strings.Repeat("4", 64) }))
	require.NoError(t, err)
	odg, _ := other.Digest()
	assert.NotEqual(t, dg, odg, "the evidence is part of what is approved")

	for name, mut := range map[string]func(map[string]string){
		"another kind":               func(m map[string]string) { m["kind"] = KindResolutionDecision },
		"an unknown member":          func(m map[string]string) { m["class"] = "x" },
		"a missing member":           func(m map[string]string) { delete(m, "evidence_digest") },
		"a digest that is no digest": func(m map[string]string) { m["update_decision_digest"] = "sha256:xyz" },
		"a target outside the set":   func(m map[string]string) { m["target"] = "a b" },
		"a window that is inverted":  func(m map[string]string) { m["not_after"] = "2026-12-12T09:00:00Z" },
		"a time that is no time":     func(m map[string]string) { m["not_before"] = "yesterday" },
	} {
		_, err := ParseUpdateClose(ucDoc(mut))
		assert.Error(t, err, name)
	}
	_, err = ParseUpdateClose([]byte(`{"kind":"` + KindUpdateClose + `"}`))
	assert.Error(t, err)
}
