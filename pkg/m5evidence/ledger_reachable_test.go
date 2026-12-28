// Reachable ledger behaviour that no other test pinned: found by killing mutants once claimed equivalent (CIR-01 review).
package m5evidence

import (
	"encoding/json"
	"strings"
	"testing"

	"centralrelay/pkg/approvalid"

	"github.com/stretchr/testify/require"
)

// chainedLedger chains ledger lines (seq and prev_digest filled in) into ledger bytes, and returns the head digest.
func chainedLedger(t *testing.T, lines []map[string]any) ([]byte, string) {
	t.Helper()
	prev := genesisDigest
	var b strings.Builder
	for i, m := range lines {
		m["seq"] = i + 1
		m["prev_digest"] = prev
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		prev = sha256Hex(raw)
		b.Write(raw)
		b.WriteByte('\n')
	}
	return []byte(b.String()), prev
}

// fakeDigest is a well-formed sha256 digest made of one repeated hex character.
func fakeDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// A create bound a second time, to another object, is refused (kills ledger.go:242 second || -> &&).
func TestACreateBoundTwiceToAnotherObjectIsRefused(t *testing.T) {
	ap, dec := fakeDigest("a"), fakeDigest("b")
	raw, _ := chainedLedger(t, []map[string]any{
		{"state": "RESERVED", "approval_digest": ap, "decision_digest": dec, "target": "op|create@x", "creates": true},
		{"state": "COMPLETED", "approval_digest": ap, "decision_digest": dec, "target": "op|create@x", "status": 201},
		{"state": "BOUND", "approval_digest": ap, "decision_digest": dec, "target": "op|create@x", "object": "obj|one", "evidence_digest": fakeDigest("c")},
		{"state": "BOUND", "approval_digest": ap, "decision_digest": dec, "target": "op|create@x", "object": "obj|two", "evidence_digest": fakeDigest("d")},
	})
	_, _, rf := parseLedger(raw)
	require.NotNil(t, rf, "a create bound twice")
	require.Contains(t, rf.detail, "is bound already")
}

// refs on a RESERVED entry that both deletes and creates are refused as misplaced refs (kills ledger.go:158 || -> &&: the mutant
// lets the refs check pass and refuses later with another detail).
func TestRefsOnADeletingCreateAreRefusedAsMisplaced(t *testing.T) {
	raw, _ := chainedLedger(t, []map[string]any{
		{"state": "RESERVED", "approval_digest": fakeDigest("a"), "decision_digest": fakeDigest("b"), "target": "op|create@x", "creates": true, "deletes": true,
			"refs": "obj|p", "realization": fakeDigest("e")},
	})
	_, _, rf := parseLedger(raw)
	require.NotNil(t, rf)
	require.Equal(t, approvalid.CodeLedgerCorrupt, rf.code)
	require.Contains(t, rf.detail, "refs belong to a RESERVED create")
}

// stepLedger refuses (and does not panic on) a ledger that holds only the reservation of this Approval (kills ledger.go:406 || -> &&,
// whose mutant dereferences the nil fin).
func TestStepLedgerRefusesALedgerWithOnlyTheReservation(t *testing.T) {
	ap := fakeDigest("a")
	raw, head := chainedLedger(t, []map[string]any{
		{"state": "RESERVED", "approval_digest": ap, "decision_digest": fakeDigest("b"), "target": "op|x"},
	})
	hw, err := json.Marshal(map[string]any{"seq": 1, "head_digest": head})
	require.NoError(t, err)
	r := &run{files: map[string][]byte{"ledger.log": raw, "ledger.highwater": hw}}
	r.apRef.ApprovalDigest = ap
	var rf *refusal
	require.NotPanics(t, func() { rf = r.stepLedger() })
	require.NotNil(t, rf)
	require.Equal(t, ReasonChainGap, rf.code)
}
