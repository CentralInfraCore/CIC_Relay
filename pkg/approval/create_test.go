package approval

import (
	"encoding/json"
	"testing"
	"time"

	"centralrelay/pkg/approvalid"
)

func createMembers() map[string]any {
	return map[string]any{
		"kind": KindCreateDecision, "scope_id": "scope-a", "logical_target": "vcn-main", "operation": "create-vcn",
		"binding_digest": hh("3"), "absence_digest": hh("5"), "scs_digest": hh("1"), "member_contract_digest": hh("4"),
		"derivation_id": "derive-v1", "not_before": "2026-12-11T10:00:00Z", "not_after": "2026-12-11T12:00:00Z", "bundle_version": 5,
	}
}

func resolutionMembers() map[string]any {
	return map[string]any{
		"kind": KindResolutionDecision, "uncertain_approval_digest": hh("a"), "uncertain_decision_digest": hh("b"),
		"target": "create-vcn|create@scope-a/vcn-main", "outcome": "NOT_EFFECTED", "evidence_digest": hh("e"),
		"not_before": "2026-12-11T10:00:00Z", "not_after": "2026-12-11T12:00:00Z", "bundle_version": 5,
	}
}

func raw(t *testing.T, m map[string]any) []byte {
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signFor builds an Approval for the Decision bytes (parsed by parse) with the fixture's approver.
func (f *fixture) signFor(digest string) []byte {
	f.pay.DecisionDigest = digest
	msg, _ := f.pay.SignedMessage()
	a, err := Marshal(f.pay, f.signer.sign(f.t, msg))
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestCreateDecisionVerifies(t *testing.T) {
	f := newFixture(t)
	d := raw(t, createMembers())
	cd, err := ParseCreateDecision(d)
	if err != nil {
		t.Fatal(err)
	}
	dg, _ := cd.Digest()
	ref, err := VerifyCreate(f.signFor(dg), d, f.view, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Target != "create-vcn|create@scope-a/vcn-main" || ref.DecisionDigest != dg {
		t.Fatalf("bad ref %+v", ref)
	}
	// the same logical name in another scope is another target
	m := createMembers()
	m["scope_id"] = "scope-b"
	cd2, _ := ParseCreateDecision(raw(t, m))
	if cd2.TargetString() == cd.TargetString() {
		t.Fatal("two scopes share a target")
	}
	// the scope and the logical name cannot run together: a "/" is not allowed in either
	for _, k := range []string{"scope_id", "logical_target"} {
		m := createMembers()
		m[k] = "a/b"
		if _, err := ParseCreateDecision(raw(t, m)); CodeOf(err) != approvalid.CodeDecisionMalformed {
			t.Fatalf("%s with a slash: %v", k, err)
		}
	}
}

// TestKindsAreNotInterchangeable: an Approval signed for one kind of Decision is refused for every other kind.
func TestKindsAreNotInterchangeable(t *testing.T) {
	f := newFixture(t)
	cd := raw(t, createMembers())
	rd := raw(t, resolutionMembers())
	ud := f.decisionRaw()
	c, _ := ParseCreateDecision(cd)
	cdig, _ := c.Digest()
	r, _ := ParseResolutionDecision(rd)
	rdig, _ := r.Digest()
	u, _ := ParseDecision(ud)
	udig, _ := u.Digest()
	if cdig == rdig || cdig == udig || rdig == udig {
		t.Fatal("two kinds share a digest")
	}
	approvalFor := map[string][]byte{"create": f.signFor(cdig), "resolution": f.signFor(rdig), "update": f.signFor(udig)}
	// positive controls: each Approval verifies for its own kind
	if _, err := VerifyCreate(approvalFor["create"], cd, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyResolution(approvalFor["resolution"], rd, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(approvalFor["update"], ud, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	// the Decision bytes of another kind are refused as malformed, never accepted under the wrong rules
	_, err := Verify(approvalFor["create"], cd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	_, err = VerifyCreate(approvalFor["update"], ud, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	_, err = VerifyResolution(approvalFor["create"], cd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMalformed)
	// and an Approval of one kind never matches the Decision of another of the same shape class
	_, err = VerifyCreate(approvalFor["resolution"], cd, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMismatch)
}

func TestResolutionDecisionVerifies(t *testing.T) {
	f := newFixture(t)
	d := raw(t, resolutionMembers())
	rd, err := ParseResolutionDecision(d)
	if err != nil {
		t.Fatal(err)
	}
	dg, _ := rd.Digest()
	ref, err := VerifyResolution(f.signFor(dg), d, f.view, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Target != "resolve|"+hh("a") {
		t.Fatalf("bad target %s", ref.Target)
	}
	// the same refusals as for an update: the writer key is not an approver, the window and the bundle are checked
	g := newFixture(t)
	g.signer = g.writer
	g.pay.ApproverKeyID = g.writer.id
	_, err = VerifyResolution(g.signFor(dg), d, g.view, g.now)
	wantCode(t, err, approvalid.CodeApproverRole)
	h := newFixture(t)
	h.now = t0.Add(5 * time.Hour)
	_, err = VerifyResolution(h.signFor(dg), d, h.view, h.now)
	wantCode(t, err, approvalid.CodeExpired)
}

func TestNewDecisionWireDefects(t *testing.T) {
	cases := []struct {
		name  string
		build func() ([]byte, error)
	}{}
	type mut struct {
		name string
		m    func(map[string]any)
	}
	for _, c := range []mut{
		{"unknown member", func(m map[string]any) { m["extra"] = 1 }},
		{"missing member", func(m map[string]any) { delete(m, "absence_digest") }},
		{"wrong kind", func(m map[string]any) { m["kind"] = KindDecision }},
		{"bad digest", func(m map[string]any) { m["scs_digest"] = "sha256:XYZ" }},
		{"bad operation", func(m map[string]any) { m["operation"] = "1bad" }},
		{"window reversed", func(m map[string]any) { m["not_after"] = "2026-12-11T09:00:00Z" }},
		{"version zero", func(m map[string]any) { m["bundle_version"] = 0 }},
		{"a null member", func(m map[string]any) { m["logical_target"] = nil }},
	} {
		m := createMembers()
		c.m(m)
		if _, err := ParseCreateDecision(raw(t, m)); CodeOf(err) != approvalid.CodeDecisionMalformed {
			t.Errorf("create/%s: %v", c.name, err)
		}
	}
	_ = cases
	for _, c := range []mut{
		{"unknown member", func(m map[string]any) { m["extra"] = 1 }},
		{"missing evidence", func(m map[string]any) { delete(m, "evidence_digest") }},
		{"unknown outcome", func(m map[string]any) { m["outcome"] = "MAYBE" }},
		{"lower-case outcome", func(m map[string]any) { m["outcome"] = "effected" }},
		{"bad target", func(m map[string]any) { m["target"] = "a b" }},
		{"bad digest", func(m map[string]any) { m["uncertain_approval_digest"] = "nope" }},
		{"window reversed", func(m map[string]any) { m["not_after"] = "2026-12-11T09:00:00Z" }},
	} {
		m := resolutionMembers()
		c.m(m)
		if _, err := ParseResolutionDecision(raw(t, m)); CodeOf(err) != approvalid.CodeDecisionMalformed {
			t.Errorf("resolution/%s: %v", c.name, err)
		}
	}
	// positive controls
	if _, err := ParseCreateDecision(raw(t, createMembers())); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResolutionDecision(raw(t, resolutionMembers())); err != nil {
		t.Fatal(err)
	}
}
