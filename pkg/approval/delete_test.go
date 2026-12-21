package approval

import (
	"testing"

	"centralrelay/pkg/approvalid"
)

func deleteMembers() map[string]any {
	return map[string]any{
		"kind": KindDeleteDecision, "scope_id": "scope-a", "logical_target": "vcn-main", "operation": "delete-vcn", "resource_id": "ocid1.vcn.oc1..aaaa",
		"binding_digest": hh("3"), "observe_digest": hh("6"), "etag": "etag-1", "member_contract_digest": hh("4"), "derivation_id": "derive-v1",
		"binding_origin": OriginCreate, "binding_evidence": hh("7"), "declared_effects": []any{}, "absence_operation": "list-vcns", "min_observations": 1,
		"not_before": "2026-12-11T10:00:00Z", "not_after": "2026-12-11T12:00:00Z", "bundle_version": 5,
	}
}

func closeMembers() map[string]any {
	return map[string]any{
		"kind": KindAbsenceClose, "delete_approval_digest": hh("a"), "delete_decision_digest": hh("b"), "target": "delete-vcn|delete@scope-a/vcn-main/ocid1.vcn.oc1..aaaa",
		"class": AbsenceConfirmed, "evidence_digest": hh("e"), "not_before": "2026-12-11T10:00:00Z", "not_after": "2026-12-11T12:00:00Z", "bundle_version": 5,
	}
}

// A delete and its closing are decisions of their own kinds: an Approval of any other kind, and the Decision bytes of any other kind,
// are refused, and the target of a delete is never the target of an update or a create.
func TestTheDeleteKindsAreNotInterchangeable(t *testing.T) {
	f := newFixture(t)
	dd, cl, cr, ud := raw(t, deleteMembers()), raw(t, closeMembers()), raw(t, createMembers()), f.decisionRaw()
	d, err := ParseDeleteDecision(dd)
	if err != nil {
		t.Fatal(err)
	}
	ddig, _ := d.Digest()
	c, err := ParseAbsenceClose(cl)
	if err != nil {
		t.Fatal(err)
	}
	cdig, _ := c.Digest()
	cc, _ := ParseCreateDecision(cr)
	crdig, _ := cc.Digest()
	u, _ := ParseDecision(ud)
	udig, _ := u.Digest()
	seen := map[string]bool{}
	for _, g := range []string{ddig, cdig, crdig, udig} {
		if seen[g] {
			t.Fatal("two kinds share a digest")
		}
		seen[g] = true
	}
	// positive controls
	ref, err := VerifyDelete(f.signFor(ddig), dd, f.view, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Target != "delete-vcn|delete@scope-a/vcn-main/ocid1.vcn.oc1..aaaa" || ref.DecisionDigest != ddig {
		t.Fatalf("bad ref %+v", ref)
	}
	if _, err := VerifyAbsenceClose(f.signFor(cdig), cl, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	// every other pairing is refused
	_, err = Verify(f.signFor(ddig), dd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	_, err = VerifyCreate(f.signFor(ddig), dd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	_, err = VerifyDelete(f.signFor(udig), ud, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	_, err = VerifyDelete(f.signFor(cdig), dd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMismatch)
	_, err = VerifyAbsenceClose(f.signFor(ddig), cl, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMismatch)
	_, err = VerifyDelete(f.signFor(cdig), cl, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
}

func TestTheDeleteWireDefects(t *testing.T) {
	type mut struct {
		name string
		m    func(map[string]any)
	}
	for _, c := range []mut{
		{"unknown member", func(m map[string]any) { m["extra"] = 1 }},
		{"a desired state", func(m map[string]any) { m["scs_digest"] = hh("1") }},
		{"missing member", func(m map[string]any) { delete(m, "observe_digest") }},
		{"missing effects", func(m map[string]any) { delete(m, "declared_effects") }},
		{"wrong kind", func(m map[string]any) { m["kind"] = KindCreateDecision }},
		{"bad digest", func(m map[string]any) { m["binding_evidence"] = "sha256:XYZ" }},
		{"unknown origin", func(m map[string]any) { m["binding_origin"] = "inferred" }},
		{"empty etag", func(m map[string]any) { m["etag"] = "" }},
		{"bad resource", func(m map[string]any) { m["resource_id"] = "a b" }},
		{"no observation required", func(m map[string]any) { m["min_observations"] = 0 }},
		{"effects unsorted", func(m map[string]any) { m["declared_effects"] = []any{"b", "a"} }},
		{"effects duplicated", func(m map[string]any) { m["declared_effects"] = []any{"a", "a"} }},
		{"effects not tokens", func(m map[string]any) { m["declared_effects"] = []any{"a b"} }},
		{"window reversed", func(m map[string]any) { m["not_after"] = "2026-12-11T09:00:00Z" }},
		{"version zero", func(m map[string]any) { m["bundle_version"] = 0 }},
		{"a null member", func(m map[string]any) { m["logical_target"] = nil }},
	} {
		m := deleteMembers()
		c.m(m)
		if _, err := ParseDeleteDecision(raw(t, m)); CodeOf(err) != approvalid.CodeDecisionMalformed {
			t.Errorf("delete/%s: %v", c.name, err)
		}
	}
	for _, c := range []mut{
		{"unknown member", func(m map[string]any) { m["extra"] = 1 }},
		{"missing evidence", func(m map[string]any) { delete(m, "evidence_digest") }},
		{"another class", func(m map[string]any) { m["class"] = "NOT_OBSERVABLE" }},
		{"in progress", func(m map[string]any) { m["class"] = "IN_PROGRESS" }},
		{"bad target", func(m map[string]any) { m["target"] = "a b" }},
		{"bad digest", func(m map[string]any) { m["delete_approval_digest"] = "nope" }},
		{"window reversed", func(m map[string]any) { m["not_after"] = "2026-12-11T09:00:00Z" }},
	} {
		m := closeMembers()
		c.m(m)
		if _, err := ParseAbsenceClose(raw(t, m)); CodeOf(err) != approvalid.CodeDecisionMalformed {
			t.Errorf("close/%s: %v", c.name, err)
		}
	}
	// positive controls: effects that are sorted and unique are accepted, and two Decisions that differ in effects differ in digest
	m := deleteMembers()
	m["declared_effects"] = []any{"boot_volume", "vnic"}
	d, err := ParseDeleteDecision(raw(t, m))
	if err != nil {
		t.Fatal(err)
	}
	d0, _ := ParseDeleteDecision(raw(t, deleteMembers()))
	a, _ := d.Digest()
	b, _ := d0.Digest()
	if a == b {
		t.Fatal("the declared effects are not in the digest")
	}
}
