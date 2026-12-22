package approvalledger

import (
	"context"
	"testing"

	"centralrelay/pkg/approvalid"
)

// rz and rzOther are two realization contexts.
var rz, rzOther = dg("realization-a"), dg("realization-b")

// bindCreate reserves, completes and binds a create of logical target n (scope sc) to the object o.
func bindCreate(t *testing.T, l *Ledger, tag, n, o string) approvalid.Ref {
	t.Helper()
	ctx := context.Background()
	r := mkref(tag, "op|create@sc/"+n)
	wantCode(t, l.ReserveCreate(ctx, r), "")
	wantCode(t, l.Complete(r, 201, "e", "o"), "")
	wantCode(t, l.BindCreated(r.ApprovalDigest, Binding{Object: "obj|" + o, EvidenceDigest: dg("ev-" + tag), Realization: rz}), "")
	return r
}

// A create that refers to parents is reserved only while every parent is bound and settled, records them, and holds a delete of any of them
// until the create itself has been deleted and released; a parent that was never bound, whose binding ended, or that a write holds is refused.
func TestACreateWithParentsIsReservedOnlyWhileTheyAreBoundAndSettledAndBlocksTheirDelete(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	vcn := bindCreate(t, l, "vcn", "net", "v1")
	if o, ap, why, ok := l.BoundOf("op|create@sc/net", rz); !ok || o != "obj|v1" || ap != vcn.ApprovalDigest || why != "" {
		t.Fatal(o, ap, why, ok)
	}
	if _, _, why, ok := l.BoundOf("op|create@sc/other", rz); ok || why == "" {
		t.Fatal("a target nothing holds names no parent")
	}
	// a parent that is not bound, or not at all
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("s0", "op|create@sc/sub0"), []string{"obj|nope"}, rz), approvalid.CodeReferenceNotBound)
	unbound := mkref("ub", "op|create@sc/unbound")
	wantCode(t, l.ReserveCreate(ctx, unbound), "")
	wantCode(t, l.Complete(unbound, 201, "e", "o"), "") // effective, identity not shown
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("s0b", "op|create@sc/sub0b"), []string{"obj|u"}, rz), approvalid.CodeReferenceNotBound)
	if _, _, why, ok := l.BoundOf("op|create@sc/unbound", rz); ok || why == "" {
		t.Fatal("an object without a shown identity is not a parent")
	}
	sub := mkref("sub", "op|create@sc/subnet")
	wantCode(t, l.ReserveCreateRefs(ctx, sub, []string{"obj|v1"}, rz), "")
	// while the create runs, the parent cannot be deleted
	del := mkref("dv", "op|delete@sc/net")
	dv := Deletion{Object: "obj|v1", Logical: "op|create@sc/net", Creator: vcn.ApprovalDigest}
	wantCode(t, l.ReserveDelete(ctx, del, dv), approvalid.CodeHasDependents)
	wantCode(t, l.Complete(sub, 201, "e", "o"), "")
	wantCode(t, l.ReserveDelete(ctx, mkref("dv2", "op|delete@sc/net"), dv), approvalid.CodeHasDependents) // realised, still a dependent
	check := func(l *Ledger, tag string) {
		wantCode(t, l.ReserveDelete(ctx, mkref("dv"+tag, "op|delete@sc/net"), dv), approvalid.CodeHasDependents)
	}
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(l2, "r") // the dependency survives a restart
	wantCode(t, l2.BindCreated(sub.ApprovalDigest, Binding{Object: "obj|s1", EvidenceDigest: dg("evs")}), "")
	// the dependent goes first: delete and release the subnet, then the parent can go
	sd := mkref("sd", "op|delete@sc/subnet")
	wantCode(t, l2.ReserveDelete(ctx, sd, Deletion{Object: "obj|s1", Logical: "op|create@sc/subnet", Creator: sub.ApprovalDigest}), "")
	wantCode(t, l2.Request(sd, 202, "", "opc"), "")
	check(l2, "p") // accepted but not closed: still a dependent until released
	wantCode(t, l2.Release(sd, Closing{EvidenceDigest: dg("abs"), ClosingDigest: dg("cl"), ClosingApprovalDigest: dg("closer")}), "")
	wantCode(t, l2.ReserveDelete(ctx, del, dv), "")
	// a parent whose delete is running or accepted is no parent any more, and a released parent is gone
	wantCode(t, l2.ReserveCreateRefs(ctx, mkref("s2", "op|create@sc/subnet2"), []string{"obj|v1"}, rz), approvalid.CodeReferenceNotBound)
	if _, _, why, ok := l2.BoundOf("op|create@sc/net", rz); ok || why == "" {
		t.Fatal("a parent that is being deleted is not settled")
	}
}

// A create that did not take effect leaves no dependency behind.
func TestACreateThatDidNotTakeEffectLeavesNoDependent(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	vcn := bindCreate(t, l, "vcn", "net", "v1")
	sub := mkref("sub", "op|create@sc/subnet")
	wantCode(t, l.ReserveCreateRefs(ctx, sub, []string{"obj|v1"}, rz), "")
	wantCode(t, l.MarkRefused(sub, "POLICY_PATH", dg("rec")), "")
	del := mkref("dv", "op|delete@sc/net")
	wantCode(t, l.ReserveDelete(ctx, del, Deletion{Object: "obj|v1", Logical: "op|create@sc/net", Creator: vcn.ApprovalDigest}), "")
}

// An UNCERTAIN create holds its parent until it is resolved: as not effected it lets it go, as effected it keeps holding it.
func TestAnUncertainCreateHoldsItsParentUntilResolved(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	vcn := bindCreate(t, l, "vcn", "net", "v1")
	sub := mkref("sub", "op|create@sc/subnet")
	wantCode(t, l.ReserveCreateRefs(ctx, sub, []string{"obj|v1"}, rz), "")
	wantCode(t, l.MarkUncertain(sub, "lost"), "")
	dv := Deletion{Object: "obj|v1", Logical: "op|create@sc/net", Creator: vcn.ApprovalDigest}
	wantCode(t, l.ReserveDelete(ctx, mkref("d1", "op|delete@sc/net"), dv), approvalid.CodeHasDependents)
	wantCode(t, l.Resolve(sub, Resolution{Outcome: OutcomeNotEffected, EvidenceDigest: dg("e"), ResolutionDigest: dg("r"), ResolverApprovalDigest: dg("ra")}), "")
	wantCode(t, l.ReserveDelete(ctx, mkref("d2", "op|delete@sc/net"), dv), "")
}

// The refs of an entry are well formed or the ledger is corrupt: a replay refuses a hand-made line that names a parent that is not bound, or
// refs on anything but a create.
func TestMalformedRefsAreRefused(t *testing.T) {
	l, _ := openDir(t)
	bindCreate(t, l, "vcn", "net", "v1")
	ctx := context.Background()
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("a", "op|create@sc/a"), []string{"obj|v1", "obj|v1"}, rz), approvalid.CodeBadRef)
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("b", "op|create@sc/b"), []string{"v1"}, rz), approvalid.CodeBadRef)
}

// A create refers only to parents bound under its own realization: another realization, or a binding that recorded none, is refused.
func TestACreateReferstoParentsOfItsOwnRealizationOnly(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	bindCreate(t, l, "vcn", "net", "v1")
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("x", "op|create@sc/x"), []string{"obj|v1"}, rzOther), approvalid.CodeReferenceNotBound)
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("y", "op|create@sc/y"), []string{"obj|v1"}, ""), approvalid.CodeBadRef)
	if _, _, why, ok := l.BoundOf("op|create@sc/net", rzOther); ok || why == "" {
		t.Fatal("a binding of another realization names no parent")
	}
	// an older binding that recorded no realization is not referred to at all
	r := mkref("old", "op|create@sc/old")
	wantCode(t, l.ReserveCreate(ctx, r), "")
	wantCode(t, l.Complete(r, 201, "e", "o"), "")
	wantCode(t, l.BindCreated(r.ApprovalDigest, Binding{Object: "obj|old", EvidenceDigest: dg("evo")}), "")
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("z", "op|create@sc/z"), []string{"obj|old"}, rz), approvalid.CodeReferenceNotBound)
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("ok", "op|create@sc/ok"), []string{"obj|v1"}, rz), "")
}

// A binding that recorded no realization (an older ledger) is never a parent, and a create that names no realization refers to nothing:
// two empty realizations are not the same realization.
func TestNoRealizationOnEitherSideIsEverTheSameRealization(t *testing.T) {
	ctx := context.Background()
	l, _ := openDir(t)
	r := mkref("old", "op|create@sc/old")
	wantCode(t, l.ReserveCreate(ctx, r), "")
	wantCode(t, l.Complete(r, 201, "e", "o"), "")
	wantCode(t, l.BindCreated(r.ApprovalDigest, Binding{Object: "obj|old", EvidenceDigest: dg("ev-old")}), "")
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("c1", "op|create@sc/c1"), []string{"obj|old"}, ""), approvalid.CodeBadRef)
	wantCode(t, l.ReserveCreateRefs(ctx, mkref("c2", "op|create@sc/c2"), []string{"obj|old"}, rz), approvalid.CodeReferenceNotBound)
}

// An adoption records the parents the host's read showed exactly as a create does: it is refused for a parent that is not bound, settled and of
// its realization (nothing is recorded), it holds the delete of its parent until the adoption is deleted and released, across a restart, and
// a logical target of the adoption is found by its object.
func TestAnAdoptionWithParentsHoldsThemLikeACreate(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	vcn := bindCreate(t, l, "vcn", "net", "v1")
	if got := l.LogicalOf("obj|v1"); got != "op|create@sc/net" {
		t.Fatalf("the create's target is the logical target of its object, got %q", got)
	}
	adopt := func(tag, logical, object string, refs []string, rzn string) (approvalid.Ref, error) {
		r := mkref(tag, "op|create@sc/"+logical)
		return r, l.Adopt(r, Adoption{Object: object, Logical: "op|create@sc/" + logical, EvidenceDigest: dg("ev-" + tag), Realization: rzn, Refs: refs})
	}
	if _, err := adopt("a0", "sub0", "obj|s0", []string{"obj|nope"}, rz); err == nil {
		t.Fatal("a parent that is not bound is refused")
	} else {
		wantCode(t, err, approvalid.CodeReferenceNotBound)
	}
	if _, err := adopt("a1", "sub1", "obj|s1", []string{"obj|v1"}, rzOther); err == nil {
		t.Fatal("a parent of another realization is refused")
	}
	if _, err := adopt("a1b", "sub1b", "obj|s1b", []string{"obj|v1"}, ""); err == nil {
		t.Fatal("an adoption with parents names its realization")
	}
	if l.LogicalOf("obj|s0") != "" || l.LogicalOf("obj|s1") != "" {
		t.Fatal("a refused adoption binds nothing")
	}
	sub, err := adopt("a2", "subnet", "obj|s2", []string{"obj|v1"}, rz)
	wantCode(t, err, "")
	if got := l.LogicalOf("obj|s2"); got != "op|create@sc/subnet" {
		t.Fatalf("an adoption's logical target, got %q", got)
	}
	del := mkref("dv", "op|delete@sc/net")
	dv := Deletion{Object: "obj|v1", Logical: "op|create@sc/net", Creator: vcn.ApprovalDigest}
	wantCode(t, l.ReserveDelete(ctx, del, dv), approvalid.CodeHasDependents)
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, l2.ReserveDelete(ctx, mkref("dvr", "op|delete@sc/net"), dv), approvalid.CodeHasDependents)
	sd := mkref("sd", "op|delete@sc/subnet")
	wantCode(t, l2.ReserveDelete(ctx, sd, Deletion{Object: "obj|s2", Logical: "op|create@sc/subnet", Creator: sub.ApprovalDigest}), "")
	wantCode(t, l2.ReserveDelete(ctx, del, dv), approvalid.CodeHasDependents)
	wantCode(t, l2.Request(sd, 202, "", "opc"), "")
	wantCode(t, l2.ReserveDelete(ctx, mkref("dvp", "op|delete@sc/net"), dv), approvalid.CodeHasDependents)
	wantCode(t, l2.Release(sd, Closing{EvidenceDigest: dg("abs"), ClosingDigest: dg("cl"), ClosingApprovalDigest: dg("closer")}), "")
	wantCode(t, l2.ReserveDelete(ctx, del, dv), "")
}

// What the ledger records as depending on an object can be read, sorted, with the object each record is bound to; reading changes
// nothing, and a dependent stops being one when its create did not take effect or it is deleted and released.
func TestTheDependentsTheLedgerRecordsCanBeReadWithoutChangingIt(t *testing.T) {
	ctx := context.Background()
	l, dir := openDir(t)
	bindCreate(t, l, "vcn", "net", "v1")
	if got := l.DependentsOf("obj|v1"); len(got) != 0 {
		t.Fatalf("nothing refers to the object yet: %v", got)
	}
	// a running create with the parent: a dependent whose object is not yet shown
	run := mkref("run", "op|create@sc/running")
	wantCode(t, l.ReserveCreateRefs(ctx, run, []string{"obj|v1"}, rz), "")
	got := l.DependentsOf("obj|v1")
	if len(got) != 1 || got[0].Approval != run.ApprovalDigest || got[0].Object != "" {
		t.Fatalf("a running create is a dependent without an object: %v", got)
	}
	// realised and bound: the object is shown
	wantCode(t, l.Complete(run, 201, "e", "o"), "")
	wantCode(t, l.BindCreated(run.ApprovalDigest, Binding{Object: "obj|c1", EvidenceDigest: dg("ev-run"), Realization: rz}), "")
	// an adoption with the same parent
	ad := mkref("ad", "op|create@sc/adopted")
	wantCode(t, l.Adopt(ad, Adoption{Object: "obj|a1", Logical: "op|create@sc/adopted", EvidenceDigest: dg("ev-ad"), Realization: rz, Refs: []string{"obj|v1"}}), "")
	got = l.DependentsOf("obj|v1")
	if len(got) != 2 {
		t.Fatalf("a create and an adoption: %v", got)
	}
	byApproval := map[string]string{got[0].Approval: got[0].Object, got[1].Approval: got[1].Object}
	if byApproval[run.ApprovalDigest] != "obj|c1" || byApproval[ad.ApprovalDigest] != "obj|a1" {
		t.Fatalf("each dependent is bound to its own object: %v", byApproval)
	}
	if !(got[0].Approval < got[1].Approval) {
		t.Fatalf("sorted by approval: %v", got)
	}
	if other := l.DependentsOf("obj|other"); len(other) != 0 {
		t.Fatalf("another object has none: %v", other)
	}
	// the read is a read: the head and the file do not move, and the dependents survive a reopen unchanged
	seq, head := l.Head()
	l.DependentsOf("obj|v1")
	if s2, h2 := l.Head(); s2 != seq || h2 != head {
		t.Fatal("reading the dependents changed the ledger")
	}
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again := l2.DependentsOf("obj|v1"); len(again) != 2 || again[0] != got[0] || again[1] != got[1] {
		t.Fatalf("the dependents after a reopen: %v, before %v", again, got)
	}
	// the first is the one the delete refusal names
	if d := l2.v.dependentOf("obj|v1"); d != got[0].Approval {
		t.Fatalf("the refusal names the first dependent, got %q", d)
	}
	if d := l2.v.dependentOf("obj|none"); d != "" {
		t.Fatalf("no dependent, no name: %q", d)
	}
}
