package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// An adoption occupies the logical target like a create and binds the object; only a delete that names it, released, frees either. It holds
// across a restart, and every conflicting, repeated or unnamed use is refused.
func TestAnAdoptionOccupiesTheLogicalTargetAndBindsTheObjectUntilItsDeleteIsReleased(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	ad := mkref("ad", "adopt|vcn-ext/ocid1")
	a := Adoption{Object: "obj|ocid1", Logical: "create|vcn-ext", EvidenceDigest: dg("ev")}
	wantCode(t, l.Adopt(mkref("bad", "adopt|x"), Adoption{Object: "", Logical: "create|x", EvidenceDigest: dg("ev")}), approvalid.CodeBadRef)
	wantCode(t, l.Adopt(mkref("bad2", "adopt|x"), Adoption{Object: "obj|x", Logical: "create|x", EvidenceDigest: "no"}), approvalid.CodeBadRef)
	wantCode(t, l.Adopt(ad, a), "")
	if s, _ := l.State(ad.ApprovalDigest); s != StateAdopted {
		t.Fatal(s)
	}
	obj, logical, ok := l.Binding(ad.ApprovalDigest)
	if !ok || obj != a.Object || logical != a.Logical {
		t.Fatal(obj, logical, ok)
	}
	if _, _, ok := l.Binding(dg("none")); ok {
		t.Fatal("a binding that is not on the ledger")
	}
	check := func(l *Ledger, tag string) {
		// repeated: the same approval, the same binding under another approval, the same object under another name, another object under the name
		wantCode(t, l.Adopt(ad, a), approvalid.CodeAlreadyConsumed)
		wantCode(t, l.Adopt(mkref("r1"+tag, "adopt|vcn-ext/ocid1/again"), a), approvalid.CodeTargetOccupied)
		wantCode(t, l.Adopt(mkref("r2"+tag, "adopt|other"), Adoption{Object: "obj|ocid1", Logical: "create|other", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
		wantCode(t, l.Adopt(mkref("r3"+tag, "adopt|vcn-ext/ocid2"), Adoption{Object: "obj|ocid2", Logical: "create|vcn-ext", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
		// a create of the logical target is refused; an update of the object is not (a bound object stays managed)
		wantCode(t, l.ReserveCreate(ctx, mkref("c"+tag, "create|vcn-ext")), approvalid.CodeTargetOccupied)
		// a delete that does not name the adoption, or names it for another object, is refused
		wantCode(t, l.ReserveDelete(ctx, mkref("d1"+tag, "delete|ocid1"), Deletion{Object: "obj|ocid1", Logical: "create|vcn-ext"}), approvalid.CodeTargetOccupied)
		wantCode(t, l.ReserveDelete(ctx, mkref("d2"+tag, "delete|ocid2"), Deletion{Object: "obj|ocid2", Logical: "create|vcn-ext", Creator: ad.ApprovalDigest}), approvalid.CodeBadRef)
		wantCode(t, l.ReserveDelete(ctx, mkref("d3"+tag, "delete|ocid1"), Deletion{Object: "obj|ocid1", Logical: "create|other", Creator: ad.ApprovalDigest}), approvalid.CodeBadRef)
	}
	check(l, "a")
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(l2, "b") // the occupation and its evidence survive a restart
	if o, _, ok := l2.Binding(ad.ApprovalDigest); !ok || o != a.Object {
		t.Fatal("the binding is not on the reopened ledger")
	}
	wantCode(t, l2.ReserveObject(ctx, mkref("u", "update|ocid1"), "obj|ocid1"), "")
	wantCode(t, l2.Complete(mkref("u", "update|ocid1"), 200, "e", "o"), "")

	// the delete that names the adoption is the only way out, and only when released
	del := mkref("del", "delete|ocid1")
	wantCode(t, l2.ReserveDelete(ctx, del, Deletion{Object: "obj|ocid1", Logical: "create|vcn-ext", Creator: ad.ApprovalDigest}), "")
	wantCode(t, l2.Request(del, 202, "", "opc"), "")
	wantCode(t, l2.Adopt(mkref("r9", "adopt|vcn-ext/ocid1/z"), a), approvalid.CodeTargetOccupied)
	cl := Closing{EvidenceDigest: dg("absence"), ClosingDigest: dg("closing"), ClosingApprovalDigest: dg("closer")}
	wantCode(t, l2.Release(del, cl), "")
	wantCode(t, l2.Adopt(mkref("again", "adopt|vcn-ext/ocid1/again2"), a), "") // freed: the object can be bound again, by a new Approval
	l2.Close()
	l3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, l3.ReserveCreate(ctx, mkref("c9", "create|vcn-ext")), approvalid.CodeTargetOccupied)
}

// An object or a logical target with a write running or unresolved cannot be adopted, and an adopted object whose update is unresolved is
// not deleted.
func TestNothingRunningOrUnresolvedCanBeAdopted(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	upd := mkref("u", "update|ocid1")
	wantCode(t, l.ReserveObject(ctx, upd, "obj|ocid1"), "")
	wantCode(t, l.Adopt(mkref("a1", "adopt|1"), Adoption{Object: "obj|ocid1", Logical: "create|n1", EvidenceDigest: dg("ev")}), approvalid.CodeTargetBusy)
	wantCode(t, l.MarkUncertain(upd, "lost"), "")
	wantCode(t, l.Adopt(mkref("a2", "adopt|2"), Adoption{Object: "obj|ocid1", Logical: "create|n1", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain)
	cr := mkref("c", "create|n2")
	wantCode(t, l.ReserveCreate(ctx, cr), "")
	wantCode(t, l.Adopt(mkref("a3", "adopt|3"), Adoption{Object: "obj|ocid3", Logical: "create|n2", EvidenceDigest: dg("ev")}), approvalid.CodeTargetBusy)
	wantCode(t, l.MarkUncertain(cr, "lost"), "")
	wantCode(t, l.Adopt(mkref("a4", "adopt|4"), Adoption{Object: "obj|ocid3", Logical: "create|n2", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain)
	wantCode(t, l.Adopt(mkref("a5", "adopt|5"), Adoption{Object: "obj|ocid5", Logical: "create|n5", EvidenceDigest: dg("ev")}), "") // an unrelated binding is free
	// a create that completed occupies its logical target: the CIC-made object and the adopted one share one occupation model
	made := mkref("made", "create|n9")
	wantCode(t, l.ReserveCreate(ctx, made), "")
	wantCode(t, l.Complete(made, 201, "e", "o"), "")
	wantCode(t, l.Adopt(mkref("a9", "adopt|9"), Adoption{Object: "obj|ocid9", Logical: "create|n9", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
	// an accepted update whose effect is not closed holds its object: it is not adopted until the closing
	up := mkref("up", "update|ocid7")
	wantCode(t, l.ReserveObject(ctx, up, "obj|ocid7"), "")
	wantCode(t, l.MarkUncertain(up, "lost"), "")
	wantCode(t, l.Resolve(up, Resolution{Outcome: OutcomeEffected, EvidenceDigest: dg("e"), ResolutionDigest: dg("r"), ResolverApprovalDigest: dg("ra")}), "")
	wantCode(t, l.Adopt(mkref("a7", "adopt|7"), Adoption{Object: "obj|ocid7", Logical: "create|n7", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
}

// The bindings are carried through every later entry of the running ledger, not only after a restart: an unrelated write must not make an
// adopted object bindable a second time.
func TestABindingSurvivesLaterEntriesOfTheRunningLedger(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	wantCode(t, l.Adopt(mkref("ad", "adopt|1"), Adoption{Object: "obj|o1", Logical: "create|n1", EvidenceDigest: dg("ev")}), "")
	other := mkref("w", "update|o2")
	wantCode(t, l.ReserveObject(ctx, other, "obj|o2"), "")
	wantCode(t, l.Complete(other, 200, "e", "o"), "")
	wantCode(t, l.Adopt(mkref("ad2", "adopt|2"), Adoption{Object: "obj|o1", Logical: "create|n2", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
}
