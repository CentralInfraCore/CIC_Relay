package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// F-04 (independent review), a measurement of what the ledger knows. A delete is held back (HAS_DEPENDENTS) only for the parents a create
// or adoption recorded. An instance that was created in subnet A and was moved to subnet B outside the ledger leaves B with no recorded
// dependent: the ledger alone does not refuse B's delete. This test pins that boundary so it is a stated, measured limit and not an
// assumption; the relation that changed is seen by the relation verifier (RELATION_DRIFT), not by the ledger.
func TestTheLedgerHoldsBackOnlyTheParentsItRecordedNotOnesAnObjectMovedToLater(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	a := bindCreate(t, l, "a", "subnet-a", "sa")
	b := bindCreate(t, l, "b", "subnet-b", "sb")
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("i", "op|create@sc/inst"), []string{"obj|sa"}, rz), "")
	// positive control: the recorded parent is held back
	wantCode(t, l.ReserveDelete(ctx, mkref("da", "op|delete@sc/subnet-a"), Deletion{Object: "obj|sa", Logical: "op|create@sc/subnet-a", Creator: a.ApprovalDigest}), approvalid.CodeHasDependents)
	// measured boundary: the object now lives in B, and nothing in the ledger says so
	wantCode(t, l.ReserveDelete(ctx, mkref("db", "op|delete@sc/subnet-b"), Deletion{Object: "obj|sb", Logical: "op|create@sc/subnet-b", Creator: b.ApprovalDigest}), "")
}
