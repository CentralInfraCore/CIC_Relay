// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package m5evidence

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRefusedEntryWithNegativeStatus: a REFUSED entry whose status member is negative is not read as carrying a status
// (ledgerInt admits only non-negative integers), so the package is accepted.
func TestRefusedEntryWithNegativeStatus(t *testing.T) {
	s := newSpec()
	s.prior = []ledgerLine{reservedPrior, with(refusedPrior, func(l *ledgerLine) { l.Status = -1 })}
	accept(t, build(t, s).check())
}

// TestSetDuplicateSeq: two executions of the set at the same ledger position do not advance.
func TestSetDuplicateSeq(t *testing.T) {
	s := newSpec()
	s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any {
		dup := map[string]any{"approval_digest": hx("c"), "ledger_seq": set[0]["ledger_seq"], "ledger_head": set[0]["ledger_head"]}
		return append([]map[string]any{set[0], dup}, set[1:]...)
	}
	need(t, build(t, s).check(), ReasonLedgerHeadRegressed)
}

// TestSetEntryExtraMember: an execution with a fourth member is malformed.
func TestSetEntryExtraMember(t *testing.T) {
	s := newSpec()
	s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[0]["extra"] = "x"; return set }
	need(t, build(t, s).check(), ReasonEvidenceMalformed)
}

// TestSetEntrySeqZero: a valid ledger_seq of 0 is malformed (not a panic, not a regression).
func TestSetEntrySeqZero(t *testing.T) {
	s := newSpec()
	s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[0]["ledger_seq"] = int64(0); return set }
	need(t, build(t, s).check(), ReasonEvidenceMalformed)
}

// TestSetEntryBadHead: an execution whose head is not a digest is malformed.
func TestSetEntryBadHead(t *testing.T) {
	s := newSpec()
	s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[0]["ledger_head"] = "x"; return set }
	need(t, build(t, s).check(), ReasonEvidenceMalformed)
}

// TestSetFileNumber: a non-integer number in evidence_set.json is refused as an unsupported number.
func TestSetFileNumber(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) { f["evidence_set.json"] = []byte(`{"executions":[],"x":1.5}`) }
	r := build(t, s).check()
	need(t, r, ReasonNumberNotSupported)
	require.Contains(t, r.Detail, "evidence_set.json")
}
