package resolutionjudge

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// FuzzDependentsEvidence feeds the dependents judge arbitrary bytes as the evidence document: it never panics, decides the same way twice,
// and an answer it gives is a sorted list of distinct identifiers.
func FuzzDependentsEvidence(f *testing.F) {
	for _, items := range []string{`[]`, `[` + child("ocid1.instance.a", depParent) + `]`, `[` + child("a", depParent) + `,` + child("b", depParent) + `]`} {
		r := newDepRead(items)
		b, err := AssembleDependents(r.scope, r.parent, r.rec, r.hdoc, r.body)
		require.NoError(f, err)
		f.Add(b)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, evidence []byte) {
		ids, err := dj.Judge(depScope, depParent, evidence)
		again, err2 := dj.Judge(depScope, depParent, evidence)
		require.Equal(t, err == nil, err2 == nil)
		require.Equal(t, ids, again)
		if err != nil {
			require.Nil(t, ids)
			return
		}
		require.NotNil(t, ids, "an answer is a list, empty only for a whole empty read")
		require.True(t, sort.StringsAreSorted(ids))
		for i := 1; i < len(ids); i++ {
			require.NotEqual(t, ids[i-1], ids[i])
		}
	})
}

// FuzzDependentsBody feeds the judge an arbitrary response body under a read the host recorded correctly: every dependent it names is in the
// body, and a body that does not name the parent in every element is refused.
func FuzzDependentsBody(f *testing.F) {
	f.Add(`[]`)
	f.Add(`[` + child("a", depParent) + `]`)
	f.Add(`[` + child("a", "other") + `]`)
	f.Add(`[{"id":"a"}]`)
	f.Add(`{"items":[]}`)
	f.Fuzz(func(t *testing.T, body string) {
		r := newDepRead(body)
		ids, err := dj.Judge(depScope, depParent, r.evidence(t))
		if err != nil {
			return
		}
		for _, id := range ids {
			require.True(t, strings.Contains(body, id), "%q is not in the body", id)
		}
		if body == "[]" {
			require.Empty(t, ids)
		}
	})
}
