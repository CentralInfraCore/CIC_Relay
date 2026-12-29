package approval

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// extAbsenceDoc is a well-formed ExternalAbsenceDecision as wire members.
func extAbsenceDoc() map[string]any {
	d := "sha256:" + strings.Repeat("ab", 32)
	return map[string]any{"kind": KindExternalAbsence, "binding_approval_digest": d, "binding_decision_digest": d, "operation": "create-vcn", "scope_id": "scope-1",
		"logical_target": "vcn-main", "resource_id": "ocid1.vcn.oc1..aaaa", "class": AbsenceConfirmed, "evidence_digest": d, "min_observations": 1,
		"not_before": "2026-12-29T10:00:00Z", "not_after": "2026-12-29T12:00:00Z", "bundle_version": 1}
}

func extAbsenceRaw(t *testing.T, mut func(map[string]any)) []byte {
	m := extAbsenceDoc()
	if mut != nil {
		mut(m)
	}
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return b
}

// The Decision that ends a binding is strict: every member is required and typed, the class is the only one that ends a binding, and a Decision of
// another kind is never read as one.
func TestAnExternalAbsenceDecisionIsStrictAndIdentifiesTheBindingItEnds(t *testing.T) {
	d, err := ParseExternalAbsence(extAbsenceRaw(t, nil))
	require.NoError(t, err)
	assert.Equal(t, "end|"+d.BindingApprovalDigest, d.TargetString())
	assert.Equal(t, "create-vcn|create@scope-1/vcn-main", d.LogicalKey())
	canon, err := d.Canonical()
	require.NoError(t, err)
	again, err := ParseExternalAbsence(canon)
	require.NoError(t, err, "the canonical form parses")
	g1, _ := d.Digest()
	g2, _ := again.Digest()
	assert.Equal(t, g1, g2)

	for name, mut := range map[string]func(map[string]any){
		"another kind":        func(m map[string]any) { m["kind"] = KindAbsenceClose },
		"another class":       func(m map[string]any) { m["class"] = "PRESENT" },
		"no observations":     func(m map[string]any) { m["min_observations"] = 0 },
		"too many":            func(m map[string]any) { m["min_observations"] = 17 },
		"a bad digest":        func(m map[string]any) { m["evidence_digest"] = "sha256:xyz" },
		"a bad binding":       func(m map[string]any) { m["binding_approval_digest"] = "nope" },
		"a bad scope":         func(m map[string]any) { m["scope_id"] = "scope 1" },
		"an empty resource":   func(m map[string]any) { m["resource_id"] = "" },
		"window reversed":     func(m map[string]any) { m["not_after"] = "2026-12-29T09:00:00Z" },
		"bundle version zero": func(m map[string]any) { m["bundle_version"] = 0 },
		"a member missing":    func(m map[string]any) { delete(m, "logical_target") },
		"an unknown member":   func(m map[string]any) { m["extra"] = 1 },
		"a null member":       func(m map[string]any) { m["resource_id"] = nil },
	} {
		_, err := ParseExternalAbsence(extAbsenceRaw(t, mut))
		require.Error(t, err, name)
		assert.ErrorContains(t, err, "DECISION_MALFORMED", name)
	}
	// the other kinds do not read as an ending
	_, err = ParseExternalAbsence([]byte(`{"kind":"` + KindAdoptDecision + `"}`))
	assert.Error(t, err)
}

// The number of later observations a Decision asks for is 1 to 16, both ends included, and the window may be a single instant but not run backwards.
func TestAnExternalAbsenceDecisionTakesTheEdgesOfItsRanges(t *testing.T) {
	for _, n := range []int{1, 2, 15, 16} {
		d, err := ParseExternalAbsence(extAbsenceRaw(t, func(m map[string]any) { m["min_observations"] = n }))
		require.NoError(t, err, "min_observations %d", n)
		assert.Equal(t, uint64(n), d.MinObservations)
	}
	for _, n := range []int{0, 17, 18, -1} {
		_, err := ParseExternalAbsence(extAbsenceRaw(t, func(m map[string]any) { m["min_observations"] = n }))
		assert.Error(t, err, "min_observations %d", n)
	}
	_, err := ParseExternalAbsence(extAbsenceRaw(t, func(m map[string]any) { m["not_after"] = m["not_before"] }))
	assert.NoError(t, err, "a window of one instant")
	_, err = ParseExternalAbsence(extAbsenceRaw(t, func(m map[string]any) { m["not_after"] = "2026-12-29T09:59:59Z" }))
	assert.Error(t, err, "a window one second backwards")
	_, err = ParseExternalAbsence(extAbsenceRaw(t, func(m map[string]any) { m["bundle_version"] = 1 }))
	assert.NoError(t, err, "bundle version 1 is the first")
}
