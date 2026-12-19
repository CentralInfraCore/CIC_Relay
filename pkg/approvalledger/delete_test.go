package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// A delete does not end the object: the provider's acceptance keeps the logical target occupied and the object locked until the absence is closed.
func TestADeleteReleasesTheLogicalTargetOnlyWhenItsAbsenceIsClosed(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	create := mkref("c", "create|vcn-main")
	wantCode(t, l.ReserveCreate(ctx, create), "")
	wantCode(t, l.Complete(create, 201, "e", "o"), "")
	wantCode(t, l.ReserveCreate(ctx, mkref("c2", "create|vcn-main")), approvalid.CodeTargetOccupied)

	del := mkref("d", "delete|ocid1")
	d := Deletion{Object: "obj|ocid1", Logical: "create|vcn-main", Creator: create.ApprovalDigest}
	wantCode(t, l.ReserveDelete(ctx, del, d), "")
	// a delete is running: an update, another delete, a create on the object or the logical target reach nothing
	wantCode(t, l.ReserveObject(ctx, mkref("u", "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetBusy)
	wantCode(t, l.ReserveCreate(ctx, mkref("c3", "create|vcn-main")), approvalid.CodeTargetOccupied)
	wantCode(t, l.Request(del, 202, "", "opc"), "")
	if s, _ := l.State(del.ApprovalDigest); s != StateRequested {
		t.Fatal(s)
	}
	// the provider accepted it: that is not the end of the object
	wantCode(t, l.ReserveObject(ctx, mkref("u2", "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetOccupied)
	wantCode(t, l.ReserveDelete(ctx, mkref("d2", "delete2|ocid1"), d), approvalid.CodeTargetOccupied)
	wantCode(t, l.ReserveCreate(ctx, mkref("c4", "create|vcn-main")), approvalid.CodeTargetOccupied)
	l.Close()
	l2, err := Open(dir) // a restart changes none of it
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, l2.ReserveCreate(ctx, mkref("c5", "create|vcn-main")), approvalid.CodeTargetOccupied)
	wantCode(t, l2.ReserveObject(ctx, mkref("u3", "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetOccupied)
	cl := Closing{EvidenceDigest: dg("absence"), ClosingDigest: dg("closing"), ClosingApprovalDigest: dg("closer")}
	wantCode(t, l2.Release(del, Closing{EvidenceDigest: "bad", ClosingDigest: cl.ClosingDigest, ClosingApprovalDigest: cl.ClosingApprovalDigest}), approvalid.CodeBadRef)
	wantCode(t, l2.Release(del, cl), "")
	if s, _ := l2.State(del.ApprovalDigest); s != StateReleased {
		t.Fatal(s)
	}
	if s, _ := l2.State(cl.ClosingApprovalDigest); s != StateResolverUsed {
		t.Fatal(s, "the closing approval is consumed")
	}
	wantCode(t, l2.Release(del, Closing{EvidenceDigest: cl.EvidenceDigest, ClosingDigest: cl.ClosingDigest, ClosingApprovalDigest: dg("closer2")}), approvalid.CodeNotUncertain)
	wantCode(t, l2.ReserveCreate(ctx, mkref("c6", "create|vcn-main")), "") // the logical target is free again
}

// An uncertain write on an object blocks every other write on it, whatever its operation, and the other way round.
func TestTheObjectLockIsIndependentOfTheOperation(t *testing.T) {
	ctx := context.Background()
	for _, first := range []string{"update", "delete"} {
		l, dir := openDir(t)
		a := mkref("a", first+"|ocid1")
		if first == "update" {
			wantCode(t, l.ReserveObject(ctx, a, "obj|ocid1"), "")
		} else {
			wantCode(t, l.ReserveDelete(ctx, a, Deletion{Object: "obj|ocid1", Logical: "create|x"}), "")
		}
		wantCode(t, l.MarkUncertain(a, "lost"), "")
		wantCode(t, l.ReserveObject(ctx, mkref("b", "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetUncertain)
		wantCode(t, l.ReserveDelete(ctx, mkref("c", "delete|ocid1"), Deletion{Object: "obj|ocid1", Logical: "create|y"}), approvalid.CodeTargetUncertain)
		wantCode(t, l.ReserveObject(ctx, mkref("d", "update|ocid2"), "obj|ocid2"), "") // another object is not affected
		l.Close()
		l2, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		wantCode(t, l2.ReserveObject(ctx, mkref("e", "delete|ocid1"), "obj|ocid1"), approvalid.CodeTargetUncertain)
		if first == "update" {
			wantCode(t, l2.Resolve(a, resolution(OutcomeNotEffected, "a")), "")
			wantCode(t, l2.ReserveObject(ctx, mkref("f", "update|ocid1"), "obj|ocid1"), "")
		}
		l2.Close()
	}
}

// An uncertain delete resolved as effected still holds the logical target: only the closing releases it. Resolved as not effected it
// frees the object and leaves the logical target occupied.
func TestAnUncertainDeleteIsReleasedOnlyThroughTheClosing(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	create := mkref("c", "create|vcn")
	wantCode(t, l.ReserveCreate(ctx, create), "")
	wantCode(t, l.Complete(create, 200, "", ""), "")
	d := Deletion{Object: "obj|1", Logical: "create|vcn", Creator: create.ApprovalDigest}
	del := mkref("d", "delete|1")
	wantCode(t, l.ReserveDelete(ctx, del, d), "")
	wantCode(t, l.MarkUncertain(del, "lost"), "")
	wantCode(t, l.ReserveCreate(ctx, mkref("x", "create|vcn")), approvalid.CodeTargetOccupied)
	wantCode(t, l.Release(del, Closing{EvidenceDigest: dg("e"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("k")}), approvalid.CodeNotUncertain)
	wantCode(t, l.Resolve(del, resolution(OutcomeEffected, "d")), "")
	wantCode(t, l.ReserveCreate(ctx, mkref("y", "create|vcn")), approvalid.CodeTargetOccupied)
	wantCode(t, l.ReserveObject(ctx, mkref("z", "update|1"), "obj|1"), approvalid.CodeTargetOccupied)
	wantCode(t, l.Release(del, Closing{EvidenceDigest: dg("e"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("k")}), "")
	wantCode(t, l.ReserveCreate(ctx, mkref("y2", "create|vcn")), "")

	// not effected: the object is free, the logical target stays occupied, and there is nothing to release
	l2, _ := openDir(t)
	c2 := mkref("c", "create|vcn")
	wantCode(t, l2.ReserveCreate(ctx, c2), "")
	wantCode(t, l2.Complete(c2, 200, "", ""), "")
	d2 := mkref("d", "delete|1")
	wantCode(t, l2.ReserveDelete(ctx, d2, d), "")
	wantCode(t, l2.MarkUncertain(d2, "lost"), "")
	wantCode(t, l2.Resolve(d2, resolution(OutcomeNotEffected, "d")), "")
	wantCode(t, l2.ReserveObject(ctx, mkref("u", "update|1"), "obj|1"), "")
	wantCode(t, l2.Release(d2, Closing{EvidenceDigest: dg("e"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("k")}), approvalid.CodeNotUncertain)
}

// A delete that names a create that does not occupy the logical target, a refused delete and a delete the provider did not accept
// release nothing.
func TestADeleteThatWasNotAcceptedReleasesNothing(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	create := mkref("c", "create|vcn")
	wantCode(t, l.ReserveCreate(ctx, create), "")
	wantCode(t, l.Complete(create, 201, "", ""), "")
	d := Deletion{Object: "obj|1", Logical: "create|vcn", Creator: dg("someone-else")}
	wantCode(t, l.ReserveDelete(ctx, mkref("w", "delete|1"), d), approvalid.CodeBadRef)
	d.Creator = create.ApprovalDigest
	del := mkref("d", "delete|1")
	wantCode(t, l.ReserveDelete(ctx, del, d), "")
	wantCode(t, l.Complete(del, 409, "", ""), "") // the provider did not accept it
	wantCode(t, l.Release(del, Closing{EvidenceDigest: dg("e"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("k")}), approvalid.CodeNotUncertain)
	wantCode(t, l.Request(del, 202, "", ""), approvalid.CodeAlreadyConsumed)
	wantCode(t, l.ReserveCreate(ctx, mkref("y", "create|vcn")), approvalid.CodeTargetOccupied)
	wantCode(t, l.ReserveObject(ctx, mkref("u", "update|1"), "obj|1"), "") // the object is not held
	// a refusal frees the object
	r := mkref("r", "delete|2")
	wantCode(t, l.ReserveDelete(ctx, r, Deletion{Object: "obj|2", Logical: "create|other"}), "")
	wantCode(t, l.MarkRefused(r, "POLICY_TARGET", dg("rec")), "")
	wantCode(t, l.ReserveObject(ctx, mkref("u2", "update|2"), "obj|2"), "")
	// an object taken into management without a CIC create can be deleted and released
	adopted := mkref("a", "delete|3")
	wantCode(t, l.ReserveDelete(ctx, adopted, Deletion{Object: "obj|3", Logical: "create|adopted"}), "")
	wantCode(t, l.Request(adopted, 200, "", ""), "")
	wantCode(t, l.Release(adopted, Closing{EvidenceDigest: dg("e"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("k2")}), "")
}

// An UNCERTAIN update the provider accepted and a resolution says so is resolved, but its object stays HELD: the request's acceptance is
// not the update's completion, nor the state after it. No write on the object starts, a restart changes none of it, and no closing of a
// delete frees it. An update the provider refused frees the object at once.
func TestAnAcceptedUpdateKeepsItsObjectHeldAfterResolution(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	u := mkref("u", "update|ocid1")
	wantCode(t, l.ReserveObject(ctx, u, "obj|ocid1"), "")
	wantCode(t, l.MarkUncertain(u, "the answer was lost"), "")
	wantCode(t, l.ReserveObject(ctx, mkref("x", "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetUncertain)
	wantCode(t, l.Resolve(u, Resolution{Outcome: OutcomeEffected, EvidenceDigest: dg("ev"), ResolutionDigest: dg("res"), ResolverApprovalDigest: dg("resolver")}), "")
	if s, _ := l.State(u.ApprovalDigest); s != StateResolved {
		t.Fatal(s)
	}
	round := 0
	check := func(l *Ledger) {
		t.Helper()
		round++
		n := string(rune('0' + round))
		wantCode(t, l.ReserveObject(ctx, mkref("u2"+n, "update|ocid1"), "obj|ocid1"), approvalid.CodeTargetOccupied)
		wantCode(t, l.ReserveDelete(ctx, mkref("d2"+n, "delete|ocid1"), Deletion{Object: "obj|ocid1", Logical: "create|vcn-main"}), approvalid.CodeTargetOccupied)
		wantCode(t, l.ReserveObject(ctx, mkref("other"+n, "update|oth"+n), "obj|oth"+n), "") // another object is not held
	}
	check(l)
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(l2)

	// only a closing frees it, exactly once, and the closing Approval is consumed
	cl := Closing{EvidenceDigest: dg("a"), ClosingDigest: dg("c"), ClosingApprovalDigest: dg("closer")}
	wantCode(t, l2.Release(u, Closing{EvidenceDigest: "bad", ClosingDigest: cl.ClosingDigest, ClosingApprovalDigest: cl.ClosingApprovalDigest}), approvalid.CodeBadRef)
	wantCode(t, l2.Release(mkref("never", "update|ocid1"), cl), approvalid.CodeBadRef)
	wantCode(t, l2.Release(u, cl), "")
	if s, _ := l2.State(u.ApprovalDigest); s != StateReleased {
		t.Fatal(s)
	}
	wantCode(t, l2.Release(u, Closing{EvidenceDigest: cl.EvidenceDigest, ClosingDigest: cl.ClosingDigest, ClosingApprovalDigest: dg("closer2")}), approvalid.CodeNotUncertain)
	wantCode(t, l2.ReserveObject(ctx, mkref("after", "update|ocid1"), "obj|ocid1"), "")

	// an update that completed on its own answer is not held and has nothing to release
	c := mkref("c", "update|ocid4")
	wantCode(t, l2.ReserveObject(ctx, c, "obj|ocid4"), "")
	wantCode(t, l2.Complete(c, 200, "e", "o"), "")
	wantCode(t, l2.Release(c, Closing{EvidenceDigest: dg("a"), ClosingDigest: dg("c2"), ClosingApprovalDigest: dg("closer3")}), approvalid.CodeNotUncertain)

	// refused: the object is free
	r := mkref("r", "update|ocid3")
	wantCode(t, l2.ReserveObject(ctx, r, "obj|ocid3"), "")
	wantCode(t, l2.MarkUncertain(r, "the answer was lost"), "")
	wantCode(t, l2.Resolve(r, Resolution{Outcome: OutcomeNotEffected, EvidenceDigest: dg("ev2"), ResolutionDigest: dg("res2"), ResolverApprovalDigest: dg("resolver2")}), "")
	wantCode(t, l2.ReserveObject(ctx, mkref("r2", "update|ocid3"), "obj|ocid3"), "")
}
