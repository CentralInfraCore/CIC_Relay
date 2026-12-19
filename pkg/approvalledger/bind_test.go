package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// The identity of a created object is recorded once, holds across a restart, is refused for an object that is held or already bound, is not a
// state of a create that did not take effect, guards a delete that names the create, and is freed only by that delete's release.
func TestTheObjectOfACreateIsBoundOnceAndFreedOnlyByItsDeleteRelease(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	c1 := mkref("c1", "op|create@sc/n1")
	b1 := Binding{Object: "obj|o1", EvidenceDigest: dg("ev1")}
	// not on the ledger, reserved, uncertain, refused: nothing took effect, so no object is shown
	wantCode(t, l.BindCreated(c1.ApprovalDigest, b1), approvalid.CodeBadRef)
	wantCode(t, l.ReserveCreate(ctx, c1), "")
	wantCode(t, l.BindCreated(c1.ApprovalDigest, b1), approvalid.CodeTargetUncertain)
	wantCode(t, l.Complete(c1, 201, "e", "o"), "")
	wantCode(t, l.BindCreated(c1.ApprovalDigest, Binding{Object: "", EvidenceDigest: dg("ev1")}), approvalid.CodeBadRef)
	wantCode(t, l.BindCreated(c1.ApprovalDigest, Binding{Object: "obj|o1", EvidenceDigest: "no"}), approvalid.CodeBadRef)
	if _, ok := l.CreateRef(c1.ApprovalDigest); !ok {
		t.Fatal("a completed create whose object is not shown is bindable")
	}
	wantCode(t, l.BindCreated(c1.ApprovalDigest, b1), "")
	if o, ok := l.BoundObject(c1.ApprovalDigest); !ok || o != "obj|o1" {
		t.Fatal(o, ok)
	}
	if _, ok := l.CreateRef(c1.ApprovalDigest); ok {
		t.Fatal("a bound create is not bindable again")
	}
	if s, _ := l.State(c1.ApprovalDigest); s != StateCompleted {
		t.Fatal("binding is not a state of the create:", s)
	}
	check := func(l *Ledger, tag string) {
		wantCode(t, l.BindCreated(c1.ApprovalDigest, b1), approvalid.CodeAlreadyConsumed)
		c2 := mkref("c2"+tag, "op|create@sc/n2"+tag)
		wantCode(t, l.ReserveCreate(ctx, c2), "")
		wantCode(t, l.Complete(c2, 201, "e", "o"), "")
		wantCode(t, l.BindCreated(c2.ApprovalDigest, Binding{Object: "obj|o1", EvidenceDigest: dg("ev2")}), approvalid.CodeTargetOccupied) // one object, one binding
		wantCode(t, l.Adopt(mkref("ad"+tag, "adopt|o1"), Adoption{Object: "obj|o1", Logical: "op|create@sc/n3", EvidenceDigest: dg("ev")}), approvalid.CodeTargetOccupied)
		// a delete of the object that does not name the create, or names it for another object, is refused
		wantCode(t, l.ReserveDelete(ctx, mkref("d1"+tag, "delete|o1"), Deletion{Object: "obj|o1", Logical: "op|create@sc/n1"}), approvalid.CodeTargetOccupied)
		wantCode(t, l.ReserveDelete(ctx, mkref("d2"+tag, "delete|o9"), Deletion{Object: "obj|o9", Logical: "op|create@sc/n1", Creator: c1.ApprovalDigest}), approvalid.CodeBadRef)
	}
	check(l, "a")
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := l2.BoundObject(c1.ApprovalDigest); !ok || o != "obj|o1" {
		t.Fatal("the identity is not on the reopened ledger")
	}
	check(l2, "b")
	del := mkref("del", "delete|o1")
	wantCode(t, l2.ReserveDelete(ctx, del, Deletion{Object: "obj|o1", Logical: "op|create@sc/n1", Creator: c1.ApprovalDigest}), "")
	wantCode(t, l2.Request(del, 202, "", "opc"), "")
	c4 := mkref("c4", "op|create@sc/n4")
	wantCode(t, l2.ReserveCreate(ctx, c4), "")
	wantCode(t, l2.Complete(c4, 201, "e", "o"), "")
	wantCode(t, l2.BindCreated(c4.ApprovalDigest, Binding{Object: "obj|o1", EvidenceDigest: dg("ev4")}), approvalid.CodeTargetOccupied) // accepted, not yet closed
	wantCode(t, l2.Release(del, Closing{EvidenceDigest: dg("absence"), ClosingDigest: dg("closing"), ClosingApprovalDigest: dg("closer")}), "")
	wantCode(t, l2.BindCreated(c4.ApprovalDigest, Binding{Object: "obj|o1", EvidenceDigest: dg("ev4")}), "") // freed: the object is another create's now
}

// A create that was UNCERTAIN has an object to bind only once it is resolved as effected; one resolved as not effected never has.
func TestAnUncertainCreateIsBindableOnlyWhenResolvedAsEffected(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	u := mkref("u", "op|create@sc/nu")
	wantCode(t, l.ReserveCreate(ctx, u), "")
	wantCode(t, l.MarkUncertain(u, "lost"), "")
	wantCode(t, l.BindCreated(u.ApprovalDigest, Binding{Object: "obj|ou", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain)
	// an unresolved create in the scope holds adoptions of it
	wantCode(t, l.Adopt(mkref("a1", "adopt|1"), Adoption{Object: "obj|x", Logical: "op|create@sc/nx", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain)
	wantCode(t, l.Resolve(u, Resolution{Outcome: OutcomeEffected, EvidenceDigest: dg("e"), ResolutionDigest: dg("r"), ResolverApprovalDigest: dg("ra")}), "")
	wantCode(t, l.Adopt(mkref("a2", "adopt|2"), Adoption{Object: "obj|x", Logical: "op|create@sc/nx", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain) // effected, not bound
	wantCode(t, l.BindCreated(u.ApprovalDigest, Binding{Object: "obj|ou", EvidenceDigest: dg("ev")}), "")
	wantCode(t, l.Adopt(mkref("a3", "adopt|3"), Adoption{Object: "obj|x", Logical: "op|create@sc/nx", EvidenceDigest: dg("ev")}), "")
	// another scope is not held, and a create resolved as not effected holds nothing and has nothing to bind
	n := mkref("n", "op|create@other/nn")
	wantCode(t, l.ReserveCreate(ctx, n), "")
	wantCode(t, l.MarkUncertain(n, "lost"), "")
	wantCode(t, l.Adopt(mkref("a4", "adopt|4"), Adoption{Object: "obj|y", Logical: "op|create@sc/ny", EvidenceDigest: dg("ev")}), "")
	wantCode(t, l.Resolve(n, Resolution{Outcome: OutcomeNotEffected, EvidenceDigest: dg("e2"), ResolutionDigest: dg("r2"), ResolverApprovalDigest: dg("ra2")}), "")
	wantCode(t, l.BindCreated(n.ApprovalDigest, Binding{Object: "obj|on", EvidenceDigest: dg("ev")}), approvalid.CodeTargetUncertain)
	wantCode(t, l.Adopt(mkref("a5", "adopt|5"), Adoption{Object: "obj|z", Logical: "op|create@other/nz", EvidenceDigest: dg("ev")}), "")
}
