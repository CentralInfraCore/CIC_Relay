package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// The ending of a binding whose object was removed outside the relay: it frees the logical target and the object lock, and only that. It
// is one entry of its own Approval, it holds across a restart, the binding's history stays, and the same logical target can be created
// again and bound to another object.
func TestAnExternalEndingFreesTheLogicalTargetAndTheObjectOfAnAdoptionAndOfABoundCreate(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	ad := mkref("ad", "adopt|vcn-ext/ocid1")
	a := Adoption{Object: "obj|ocid1", Logical: "op|create@sc/net", EvidenceDigest: dg("ev"), Realization: rz}
	wantCode(t, l.Adopt(ad, a), "")
	cr := bindCreate(t, l, "cr", "app", "o2")

	// refused: malformed, a binding that is not on the ledger, a create that is not bound, the approval of the binding itself
	end := mkref("end", "end|"+ad.ApprovalDigest)
	wantCode(t, l.End(mkref("e0", "end|x"), Ending{Binding: "nope", EvidenceDigest: dg("abs")}), approvalid.CodeBadRef)
	wantCode(t, l.End(mkref("e0", "end|x"), Ending{Binding: ad.ApprovalDigest, EvidenceDigest: "nope"}), approvalid.CodeBadRef)
	wantCode(t, l.End(mkref("e1", "end|x"), Ending{Binding: dg("unknown"), EvidenceDigest: dg("abs")}), approvalid.CodeBadRef)
	wantCode(t, l.End(ad, Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeAlreadyConsumed)
	pending := mkref("pending", "op|create@sc/pending")
	wantCode(t, l.ReserveCreate(ctx, pending), "")
	wantCode(t, l.End(mkref("e2", "end|p"), Ending{Binding: pending.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeBadRef)
	wantCode(t, l.Complete(pending, 201, "e", "o"), "") // completed, but its object is not shown: nothing is bound to end
	wantCode(t, l.End(mkref("e3", "end|p"), Ending{Binding: pending.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeBadRef)
	// the binding still holds
	wantCode(t, l.ReserveCreate(ctx, mkref("c0", "op|create@sc/net")), approvalid.CodeTargetOccupied)

	wantCode(t, l.End(end, Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), "")
	if s, _ := l.State(end.ApprovalDigest); s != StateEnded {
		t.Fatal("the ending is an entry of its own approval:", s)
	}
	if s, _ := l.State(ad.ApprovalDigest); s != StateAdopted {
		t.Fatal("the adoption stays as history:", s)
	}
	if _, _, ok := l.Binding(ad.ApprovalDigest); ok {
		t.Fatal("an ended adoption binds nothing")
	}
	if l.LogicalOf("obj|ocid1") != "" {
		t.Fatal("the object is no longer bound")
	}
	check := func(l *Ledger, tag string) {
		wantCode(t, l.End(end, Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeAlreadyConsumed)
		wantCode(t, l.End(mkref("again"+tag, "end|"+ad.ApprovalDigest), Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeBadRef)
		// a delete that names the ended adoption is refused: there is nothing it could delete or release
		if err := l.ReserveDelete(ctx, mkref("d"+tag, "delete|ocid1"), Deletion{Object: "obj|ocid1", Logical: "op|create@sc/net", Creator: ad.ApprovalDigest}); err == nil {
			t.Fatal("a delete naming an ended binding is refused")
		}
	}
	check(l, "a")
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(l2, "b") // the ending survives a restart
	// the same logical target is a new life-cycle: a create is admissible and binds another object; the old object cannot be taken for it
	again := mkref("again-create", "op|create@sc/net")
	wantCode(t, l2.ReserveCreate(ctx, again), "")
	wantCode(t, l2.Complete(again, 201, "e", "o"), "")
	wantCode(t, l2.BindCreated(again.ApprovalDigest, Binding{Object: "obj|ocid-new", EvidenceDigest: dg("ev-new"), Realization: rz}), "")
	if o, _, _, ok := l2.BoundOf("op|create@sc/net", rz); !ok || o != "obj|ocid-new" {
		t.Fatal("the logical target is bound to the new object:", o, ok)
	}
	// a bound create is ended the same way, and its logical target is free again
	endCr := mkref("end-cr", "end|"+cr.ApprovalDigest)
	wantCode(t, l2.End(endCr, Ending{Binding: cr.ApprovalDigest, EvidenceDigest: dg("abs2")}), "")
	wantCode(t, l2.ReserveCreate(ctx, mkref("c-app", "op|create@sc/app")), "")
}

// A binding that is not settled is not ended: a write running on its object, an unresolved UNCERTAIN write, an accepted write that is not closed,
// and a create or an adoption that still refers to the object, each refuse it; none of them changes the ledger.
func TestAnExternalEndingIsRefusedWhileTheBindingIsNotSettled(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	vcn := bindCreate(t, l, "vcn", "net", "v1")
	sub := mkref("sub", "adopt|sub")
	wantCode(t, l.Adopt(sub, Adoption{Object: "obj|s1", Logical: "op|create@sc/sub", EvidenceDigest: dg("ev"), Realization: rz, Refs: []string{"obj|v1"}}), "")
	// the parent is referred to: end the dependent first
	wantCode(t, l.End(mkref("e1", "end|v"), Ending{Binding: vcn.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeHasDependents)
	// a write running on the dependent's object
	upd := mkref("upd", "update|s1")
	wantCode(t, l.ReserveObject(ctx, upd, "obj|s1"), "")
	wantCode(t, l.End(mkref("e2", "end|s"), Ending{Binding: sub.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeTargetBusy)
	wantCode(t, l.MarkUncertain(upd, "lost"), "")
	wantCode(t, l.End(mkref("e3", "end|s"), Ending{Binding: sub.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeTargetUncertain)
	wantCode(t, l.Resolve(upd, Resolution{Outcome: OutcomeNotEffected, EvidenceDigest: dg("r-ev"), ResolutionDigest: dg("r"), ResolverApprovalDigest: dg("resolver")}), "")
	// settled: the dependent is ended, then its parent
	wantCode(t, l.End(mkref("e4", "end|s"), Ending{Binding: sub.ApprovalDigest, EvidenceDigest: dg("abs")}), "")
	wantCode(t, l.End(mkref("e5", "end|v"), Ending{Binding: vcn.ApprovalDigest, EvidenceDigest: dg("abs")}), "")
	// a delete accepted by the provider and not closed holds its object, and the binding with it
	l2, _ := openDir(t)
	ad := mkref("ad", "adopt|x")
	wantCode(t, l2.Adopt(ad, Adoption{Object: "obj|x1", Logical: "op|create@sc/x", EvidenceDigest: dg("ev")}), "")
	del := mkref("del", "delete|x1")
	wantCode(t, l2.ReserveDelete(ctx, del, Deletion{Object: "obj|x1", Logical: "op|create@sc/x", Creator: ad.ApprovalDigest}), "")
	wantCode(t, l2.End(mkref("e6", "end|x"), Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeTargetBusy)
	wantCode(t, l2.Request(del, 202, "", "opc"), "")
	wantCode(t, l2.End(mkref("e7", "end|x"), Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), approvalid.CodeTargetOccupied)
}

// BindingOf is what the controller takes the binding from: the approval, the object and the logical target of an adoption or of a bound create, and
// nothing for an approval that binds nothing, for a create whose object is not shown, or for a binding that was ended.
func TestBindingOfNamesTheBindingAnAdoptionOrABoundCreateHolds(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	ad := mkref("ad", "adopt|a")
	wantCode(t, l.Adopt(ad, Adoption{Object: "obj|o1", Logical: "op|create@sc/net", EvidenceDigest: dg("ev"), Realization: rz}), "")
	cr := bindCreate(t, l, "cr", "app", "o2")
	ref, object, logical, ok := l.BindingOf(ad.ApprovalDigest)
	if !ok || ref != ad || object != "obj|o1" || logical != "op|create@sc/net" {
		t.Fatal("the adoption's binding:", ref, object, logical, ok)
	}
	ref, object, logical, ok = l.BindingOf(cr.ApprovalDigest)
	if !ok || ref != cr || object != "obj|o2" || logical != cr.Target {
		t.Fatal("the bound create's binding:", ref, object, logical, ok)
	}
	if _, _, _, ok := l.BindingOf(dg("unknown")); ok {
		t.Fatal("an approval that is not on the ledger binds nothing")
	}
	pending := mkref("pending", "op|create@sc/pending")
	wantCode(t, l.ReserveCreate(ctx, pending), "")
	if _, _, _, ok := l.BindingOf(pending.ApprovalDigest); ok {
		t.Fatal("a reserved create binds nothing")
	}
	wantCode(t, l.Complete(pending, 201, "e", "o"), "")
	if _, _, _, ok := l.BindingOf(pending.ApprovalDigest); ok {
		t.Fatal("a completed create whose object is not shown binds nothing")
	}
	del := mkref("del", "delete|x")
	wantCode(t, l.ReserveDelete(ctx, del, Deletion{Object: "obj|o1", Logical: "op|create@sc/net", Creator: ad.ApprovalDigest}), "")
	if _, _, _, ok := l.BindingOf(del.ApprovalDigest); ok {
		t.Fatal("a delete binds nothing")
	}
	wantCode(t, l.MarkUncertain(del, "lost"), "")
	wantCode(t, l.Resolve(del, Resolution{Outcome: OutcomeNotEffected, EvidenceDigest: dg("r-ev"), ResolutionDigest: dg("r"), ResolverApprovalDigest: dg("resolver")}), "")
	wantCode(t, l.End(mkref("end", "end|a"), Ending{Binding: ad.ApprovalDigest, EvidenceDigest: dg("abs")}), "")
	if _, _, _, ok := l.BindingOf(ad.ApprovalDigest); ok {
		t.Fatal("an ended binding is no longer one")
	}
	if _, _, _, ok := l.BindingOf(mkref("end", "end|a").ApprovalDigest); ok {
		t.Fatal("the ending binds nothing")
	}
}
