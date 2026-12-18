package approval

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/releaseadmission"
)

type key struct {
	priv *ecdsa.PrivateKey
	id   string
	spki []byte
}

func newKey(t *testing.T) key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key{priv: k, id: releaseadmission.KeyID(der), spki: der}
}

func (k key) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	d := sha256.Sum256(msg)
	s, err := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var (
	t0 = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	hh = func(s string) string { return "sha256:" + strings.Repeat(s, 64) }
)

// fixture is one consistent, valid world; each test mutates one thing.
type fixture struct {
	t        *testing.T
	approver key
	writer   key
	other    key
	dec      map[string]any // decision members
	pay      Payload
	view     View
	hist     map[uint64]Issuance // the relay's admission history as the fixture's History lookup sees it
	signer   key
	now      time.Time
	revoke   bool // put the approval's own digest on the revokes list when it is built
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, approver: newKey(t), writer: newKey(t), other: newKey(t), now: t0.Add(30 * time.Minute)}
	f.signer = f.approver
	f.dec = map[string]any{
		"kind": KindDecision, "scs_digest": hh("1"), "observe_digest": hh("2"), "etag": "etag1",
		"target":                 map[string]any{"operation": "update-vcn", "resource_id": "ocid1.vcn.x", "binding_digest": hh("3")},
		"member_contract_digest": hh("4"), "derivation_id": "derive-v1",
		"not_before": "2026-12-11T10:00:00Z", "not_after": "2026-12-11T12:00:00Z", "bundle_version": 5,
	}
	f.pay = Payload{ApproverKeyID: f.approver.id, BundleVersion: 5, BundleDigest: hh("b"),
		NotBefore: t0.Add(10 * time.Minute), NotAfter: t0.Add(90 * time.Minute), Nonce: "nonce-0123456789ab"}
	f.view = View{BundleVersion: 5, BundleDigest: hh("b"), WriterKeyID: f.writer.id,
		Roles:    map[string][]string{f.approver.id: {RoleApprove}, f.writer.id: {RoleWrite}, f.other.id: {"module:sign"}},
		Verifier: ECDSAP256Verifier{SPKI: map[string][]byte{f.approver.id: f.approver.spki, f.writer.id: f.writer.spki, f.other.id: f.other.spki}}}
	roles := map[string][]string{}
	for k, v := range f.view.Roles {
		roles[k] = append([]string(nil), v...)
	}
	f.hist = map[uint64]Issuance{5: {Digest: hh("b"), Roles: roles}}
	f.view.History = func(v uint64) (Issuance, bool) { i, ok := f.hist[v]; return i, ok }
	return f
}

// setRoles sets a key's roles in the current bundle and in the issuance bundle (version 5) alike.
func (f *fixture) setRoles(id string, roles ...string) {
	f.view.Roles[id] = roles
	f.hist[5].Roles[id] = roles
}

func (f *fixture) decisionRaw() []byte {
	b, err := json.Marshal(f.dec)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// build signs the payload (with f.signer) and returns the approval and decision bytes. The decision digest is derived
// from the current decision unless the payload already carries one.
func (f *fixture) build() (approval, decision []byte) {
	if f.pay.DecisionDigest == "" {
		if d, err := ParseDecision(f.decisionRaw()); err == nil {
			f.pay.DecisionDigest, _ = d.Digest()
		} else {
			f.pay.DecisionDigest = hh("0") // the decision is malformed on purpose
		}
	}
	if f.revoke {
		pd, _ := f.pay.Digest()
		f.view.Revokes = []string{hh("9"), pd}
	}
	msg, _ := f.pay.SignedMessage()
	a, err := Marshal(f.pay, f.signer.sign(f.t, msg))
	if err != nil {
		f.t.Fatal(err)
	}
	return a, f.decisionRaw()
}

func (f *fixture) verify() (approvalid.Ref, error) {
	a, d := f.build()
	return Verify(a, d, f.view, f.now)
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if got := CodeOf(err); got != code {
		t.Fatalf("want %s, got %q (%v)", code, got, err)
	}
}

func TestPositive(t *testing.T) {
	f := newFixture(t)
	ref, err := f.verify()
	if err != nil {
		t.Fatal(err)
	}
	if !ref.Valid() || ref.Target != "update-vcn|ocid1.vcn.x" {
		t.Fatalf("bad ref %+v", ref)
	}
	d, _ := ParseDecision(f.decisionRaw())
	dd, _ := d.Digest()
	pd, _ := f.pay.Digest()
	if ref.DecisionDigest != dd || ref.ApprovalDigest != pd {
		t.Fatal("ref digests do not match the objects")
	}
}

// each case: mutate the fixture so exactly one check fails; the positive control is TestPositive plus the same fixture
// verified before the mutation (asserted inside run).
func TestEachRefusalCodeWithPositiveControl(t *testing.T) {
	cases := []struct {
		name string
		code string
		mut  func(f *fixture)
	}{
		{"M-malformed-approval-kind", approvalid.CodeApprovalMalformed, func(f *fixture) { f.pay.Nonce = "short" }},
		{"M-malformed-decision-kind", approvalid.CodeDecisionMalformed, func(f *fixture) { f.dec["kind"] = "Other" }},
		{"signature-by-other-key", approvalid.CodeApprovalSignature, func(f *fixture) { f.signer = f.other }},
		{"approver-without-role (M45)", approvalid.CodeApproverRole, func(f *fixture) {
			f.pay.ApproverKeyID = f.other.id
			f.signer = f.other
		}},
		{"approver-key-is-writer-key (M45, current)", approvalid.CodeApproverIsWriter, func(f *fixture) { f.view.WriterKeyID = f.approver.id }},
		{"approver-holds-writer-role (M45, both bundles)", approvalid.CodeApproverIsWriter, func(f *fixture) {
			f.setRoles(f.approver.id, RoleApprove, RoleWrite)
		}},
		{"issuance-version-in-the-future", approvalid.CodeBundleMismatch, func(f *fixture) { f.view.BundleVersion = 4 }},
		{"history-digest-differs (M60)", approvalid.CodeBundleMismatch, func(f *fixture) { f.hist[5] = Issuance{Digest: hh("c"), Roles: f.hist[5].Roles} }},
		{"current-digest-differs-at-the-current-version", approvalid.CodeBundleMismatch, func(f *fixture) { f.view.BundleDigest = hh("c") }},
		{"approval-bundle-version-without-history-entry", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) { f.pay.BundleVersion = 4 }},
		{"decision-bundle-version-differs", approvalid.CodeBundleMismatch, func(f *fixture) { f.dec["bundle_version"] = 4 }},
		{"history-entry-missing", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) { delete(f.hist, 5) }},
		{"history-lookup-absent", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) { f.view.History = nil }},
		{"historical-bytes-unavailable", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) {
			f.hist[5] = Issuance{Digest: hh("b"), Unavailable: "no retained bytes"}
		}},
		{"approver-was-not-an-approver-at-issuance", approvalid.CodeApproverRole, func(f *fixture) { f.hist[5].Roles[f.approver.id] = nil }},
		{"approver-was-a-writer-at-issuance", approvalid.CodeApproverIsWriter, func(f *fixture) { f.hist[5].Roles[f.approver.id] = []string{RoleApprove, RoleWrite} }},
		{"approve-role-removed-in-the-current-bundle", approvalid.CodeApproverRole, func(f *fixture) { f.view.Roles[f.approver.id] = nil }},
		{"writer-role-added-in-the-current-bundle", approvalid.CodeApproverIsWriter, func(f *fixture) { f.view.Roles[f.approver.id] = []string{RoleApprove, RoleWrite} }},
		{"generation-below-the-minimum", approvalid.CodeApprovalGenerationRevoked, func(f *fixture) { f.view.MinApprovalBundleVersion = 6 }},
		{"revoked (M53)", approvalid.CodeApprovalRevoked, func(f *fixture) { f.revoke = true }},
		{"not-yet-valid (M52)", approvalid.CodeNotYetValid, func(f *fixture) { f.now = t0.Add(5 * time.Minute) }},
		{"expired", approvalid.CodeExpired, func(f *fixture) { f.now = t0.Add(91 * time.Minute) }},
		{"decision-expired-first-approval-longer", approvalid.CodeApprovalWindowOutsideDecision, func(f *fixture) {
			f.dec["not_after"] = "2026-12-11T11:00:00Z"
		}},
		{"window-starts-before-decision", approvalid.CodeApprovalWindowOutsideDecision, func(f *fixture) {
			f.pay.NotBefore = t0.Add(-time.Minute)
		}},
		{"decision-mismatch-altered-decision", approvalid.CodeDecisionMismatch, func(f *fixture) {
			d, _ := ParseDecision(f.decisionRaw())
			f.pay.DecisionDigest, _ = d.Digest()
			f.dec["etag"] = "etag2"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if _, err := f.verify(); err != nil { // positive control: same input without the defect
				t.Fatalf("control: %v", err)
			}
			f = newFixture(t)
			c.mut(f)
			_, err := f.verify()
			wantCode(t, err, c.code)
		})
	}
}

func TestInclusiveBoundaries(t *testing.T) {
	f := newFixture(t)
	f.now = f.pay.NotBefore
	if _, err := f.verify(); err != nil {
		t.Fatalf("now == not_before must verify: %v", err)
	}
	f = newFixture(t)
	f.now = f.pay.NotAfter
	if _, err := f.verify(); err != nil {
		t.Fatalf("now == not_after must verify: %v", err)
	}
	f = newFixture(t)
	f.now = f.pay.NotAfter.Add(time.Second)
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeExpired)
	f = newFixture(t)
	f.now = f.pay.NotBefore.Add(-time.Second)
	_, err = f.verify()
	wantCode(t, err, approvalid.CodeNotYetValid)
}

func TestDecisionOwnBoundsEnforced(t *testing.T) {
	// approval window equals the decision window, so only the decision's own bound can be what refuses
	f := newFixture(t)
	f.pay.NotBefore, f.pay.NotAfter = t0, t0.Add(2*time.Hour)
	f.now = t0.Add(time.Hour)
	if _, err := f.verify(); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(2*time.Hour + time.Second)
	f.pay.DecisionDigest = ""
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeExpired)
}

// ordering: every pair of the eight normative steps; the earlier check's code wins, each pair has a control with only the later defect.
func TestOrderingPairs(t *testing.T) {
	defects := []struct {
		step string
		code string
		frag string // part of the message that tells the issuance and the current checks apart
		mut  func(f *fixture)
	}{
		{"1a", approvalid.CodeApprovalMalformed, "", func(f *fixture) { f.pay.Nonce = "short" }},
		{"1b", approvalid.CodeDecisionMalformed, "", func(f *fixture) { f.dec["kind"] = "Other" }},
		{"2", approvalid.CodeApprovalSignature, "", func(f *fixture) { f.signer = f.other }},
		{"3", approvalid.CodeApproverRole, "issuance bundle", func(f *fixture) { f.hist[5].Roles[f.approver.id] = nil }},
		{"4", approvalid.CodeApproverRole, "current bundle", func(f *fixture) { f.view.Roles[f.approver.id] = nil }},
		{"5", approvalid.CodeApprovalGenerationRevoked, "", func(f *fixture) { f.view.MinApprovalBundleVersion = 6 }},
		{"6", approvalid.CodeApprovalRevoked, "", func(f *fixture) { f.revoke = true }},
		{"7", approvalid.CodeApprovalWindowOutsideDecision, "", func(f *fixture) { f.pay.NotBefore = t0.Add(-time.Minute) }},
		{"8", approvalid.CodeDecisionMismatch, "", func(f *fixture) {
			d, _ := ParseDecision(f.decisionRaw())
			f.pay.DecisionDigest, _ = d.Digest()
			f.dec["etag"] = "etag2"
		}},
	}
	// The mutations that make the later defect do not undo the earlier one: the signature is made last by build(), so a
	// defect that edits the payload before signing is not undone.
	for i := range defects {
		for j := i + 1; j < len(defects); j++ {
			a, b := defects[i], defects[j]
			t.Run(a.step+"_before_"+b.step, func(t *testing.T) {
				f := newFixture(t)
				b.mut(f)
				a.mut(f)
				_, err := f.verify()
				wantCode(t, err, a.code)
				if a.frag != "" && !strings.Contains(err.Error(), a.frag) {
					t.Fatalf("message %q lacks %q", err, a.frag)
				}
				// control: only the later defect
				g := newFixture(t)
				b.mut(g)
				_, err = g.verify()
				wantCode(t, err, b.code)
				if b.frag != "" && !strings.Contains(err.Error(), b.frag) {
					t.Fatalf("message %q lacks %q", err, b.frag)
				}
			})
		}
	}
}

// inner order of step 3 and of step 7; each later defect alone is its own code (control).
func TestInnerOrderOfHistoricalAndValidityChecks(t *testing.T) {
	type d struct {
		name string
		code string
		mut  func(f *fixture)
	}
	groups := map[string][]d{
		"step3": {
			{"future", approvalid.CodeBundleMismatch, func(f *fixture) { f.view.BundleVersion = 4 }},
			{"no-entry", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) { delete(f.hist, 5) }},
			{"digest-differs", approvalid.CodeBundleMismatch, func(f *fixture) { f.hist[5] = Issuance{Digest: hh("c"), Roles: f.hist[5].Roles} }},
			{"decision-version", approvalid.CodeBundleMismatch, func(f *fixture) { f.dec["bundle_version"] = 4 }},
			{"bytes-unavailable", approvalid.CodeHistoricalBundleUnavailable, func(f *fixture) {
				f.hist[5] = Issuance{Digest: f.hist[5].Digest, Unavailable: "gone"}
			}},
			{"hist-role-missing", approvalid.CodeApproverRole, func(f *fixture) { f.hist[5].Roles[f.approver.id] = []string{} }},
			{"hist-writer", approvalid.CodeApproverIsWriter, func(f *fixture) { f.hist[5].Roles[f.approver.id] = []string{RoleApprove, RoleWrite} }},
		},
		"step4": {
			{"cur-role-missing", approvalid.CodeApproverRole, func(f *fixture) { f.view.Roles[f.approver.id] = []string{} }},
			{"cur-writer", approvalid.CodeApproverIsWriter, func(f *fixture) { f.view.Roles[f.approver.id] = []string{RoleApprove, RoleWrite} }},
		},
		"step7": {
			{"window", approvalid.CodeApprovalWindowOutsideDecision, func(f *fixture) { f.pay.NotAfter = t0.Add(3 * time.Hour) }},
			{"not-yet", approvalid.CodeNotYetValid, func(f *fixture) { f.now = t0.Add(5 * time.Minute) }},
			{"expired", approvalid.CodeExpired, func(f *fixture) { f.now = t0.Add(91 * time.Minute) }},
		},
	}
	for gname, g := range groups {
		for i := range g {
			// an expired Approval cannot also be not-yet-valid; that pair is the only impossible one
			for j := i + 1; j < len(g); j++ {
				a, b := g[i], g[j]
				if a.name == "not-yet" && b.name == "expired" {
					continue
				}
				t.Run(gname+"/"+a.name+"_before_"+b.name, func(t *testing.T) {
					f := newFixture(t)
					b.mut(f)
					a.mut(f)
					_, err := f.verify()
					wantCode(t, err, a.code)
					c := newFixture(t)
					b.mut(c)
					_, err = c.verify()
					wantCode(t, err, b.code)
				})
			}
		}
	}
}

// an Approval issued under an older admitted bundle is accepted while the current bundle still authorises it (WP2c).
func TestOlderIssuanceIsAcceptedWhileTheCurrentBundleAllows(t *testing.T) {
	f := newFixture(t)
	f.view.BundleVersion, f.view.BundleDigest = 7, hh("d")
	f.hist[7] = Issuance{Digest: hh("d"), Roles: f.view.Roles}
	if _, err := f.verify(); err != nil {
		t.Fatal(err)
	}
	// boundary: min equal to the issuance version still passes, one above does not
	f.view.MinApprovalBundleVersion = 5
	if _, err := f.verify(); err != nil {
		t.Fatalf("min == issuance version must pass: %v", err)
	}
	f.view.MinApprovalBundleVersion = 6
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeApprovalGenerationRevoked)
	// the revoked list of the current bundle names the older approval
	g := newFixture(t)
	g.view.BundleVersion, g.view.BundleDigest = 7, hh("d")
	g.hist[7] = Issuance{Digest: hh("d"), Roles: g.view.Roles}
	g.revoke = true
	_, err = g.verify()
	wantCode(t, err, approvalid.CodeApprovalRevoked)
}

func TestSharedContractCodesAreUsed(t *testing.T) {
	// the two WP2c codes live in approvalid only: no parallel definition in this package
	if approvalid.CodeHistoricalBundleUnavailable != "HISTORICAL_BUNDLE_UNAVAILABLE" || approvalid.CodeApprovalGenerationRevoked != "APPROVAL_GENERATION_REVOKED" {
		t.Fatal("the shared spellings changed")
	}
	if approvalid.ContractVersion < 3 {
		t.Fatal("the shared contract predates the codes")
	}
}

func TestM62RevokedAndNotYetValid(t *testing.T) {
	f := newFixture(t)
	f.revoke = true
	f.now = t0.Add(5 * time.Minute)
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeApprovalRevoked)
}

func TestRoleSeparationM45(t *testing.T) {
	// the writer key signs an approval and holds only the writer role
	f := newFixture(t)
	f.pay.ApproverKeyID = f.writer.id
	f.signer = f.writer
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeApproverRole)
	// the writer key additionally granted the approve role in both bundles: still refused as the writer
	f = newFixture(t)
	f.pay.ApproverKeyID = f.writer.id
	f.signer = f.writer
	f.setRoles(f.writer.id, RoleApprove, RoleWrite)
	_, err = f.verify()
	wantCode(t, err, approvalid.CodeApproverIsWriter)
	// the writer key without the writer role in either bundle, but pinned as WriterKeyID (the current check)
	f = newFixture(t)
	f.pay.ApproverKeyID = f.writer.id
	f.signer = f.writer
	f.setRoles(f.writer.id, RoleApprove)
	_, err = f.verify()
	wantCode(t, err, approvalid.CodeApproverIsWriter)
	// approver key swapped into the writer slot is the same as WriterKeyID == approver
	f = newFixture(t)
	f.view.WriterKeyID = f.approver.id
	_, err = f.verify()
	wantCode(t, err, approvalid.CodeApproverIsWriter)
	// control: distinct keys verify
	f = newFixture(t)
	if _, err := f.verify(); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownKeyIsSignatureRefusal(t *testing.T) {
	f := newFixture(t)
	stranger := newKey(t)
	f.pay.ApproverKeyID = stranger.id
	f.signer = stranger
	_, err := f.verify()
	wantCode(t, err, approvalid.CodeApprovalSignature)
	f = newFixture(t)
	f.view.Verifier = nil
	_, err = f.verify()
	wantCode(t, err, approvalid.CodeApprovalSignature)
}

func TestTamperAfterSigning(t *testing.T) {
	f := newFixture(t)
	a, d := f.build()
	if _, err := Verify(a, d, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	// alter the nonce inside the signed payload without re-signing
	tampered := []byte(strings.Replace(string(a), "nonce-0123456789ab", "nonce-0123456789ac", 1))
	if string(tampered) == string(a) {
		t.Fatal("tamper did not change bytes")
	}
	_, err := Verify(tampered, d, f.view, f.now)
	wantCode(t, err, approvalid.CodeApprovalSignature)
	// alter the not_after
	tampered = []byte(strings.Replace(string(a), "2026-12-11T11:30:00Z", "2026-12-11T11:59:00Z", 1))
	if string(tampered) == string(a) {
		t.Fatal("tamper did not change bytes")
	}
	_, err = Verify(tampered, d, f.view, f.now)
	wantCode(t, err, approvalid.CodeApprovalSignature)
}

func TestReplayForAnotherDecision(t *testing.T) {
	f := newFixture(t)
	a, d := f.build()
	if _, err := Verify(a, d, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	g := newFixture(t)
	g.dec["target"] = map[string]any{"operation": "update-vcn", "resource_id": "ocid1.vcn.other", "binding_digest": hh("3")}
	other := g.decisionRaw()
	_, err := Verify(a, other, f.view, f.now)
	wantCode(t, err, approvalid.CodeDecisionMismatch)
}

func TestWireDefects(t *testing.T) {
	f := newFixture(t)
	a, d := f.build()
	if _, err := Verify(a, d, f.view, f.now); err != nil {
		t.Fatal(err)
	}
	s := string(a)
	bad := map[string]string{
		"duplicate-key":       strings.Replace(s, `"nonce":`, `"nonce":"zzzzzzzzzzzzzzzzzz","nonce":`, 1),
		"unknown-member":      strings.Replace(s, `{"kind"`, `{"extra":1,"kind"`, 1),
		"unknown-in-payload":  strings.Replace(s, `"payload":{`, `"payload":{"prr_digest":"x",`, 1),
		"trailing-data":       s + " {}",
		"wrong-type-version":  strings.Replace(s, `"bundle_version":5`, `"bundle_version":"5"`, 1),
		"null-member":         strings.Replace(s, `"bundle_version":5`, `"bundle_version":null`, 1),
		"non-closed-digest":   strings.Replace(s, `"bundle_digest":"sha256:`, `"bundle_digest":"SHA256:`, 1),
		"non-utc-time":        strings.Replace(s, `T10:10:00Z`, `T10:10:00+00:00`, 1),
		"fractional-time":     strings.Replace(s, `T10:10:00Z`, `T10:10:00.5Z`, 1),
		"bad-base64":          strings.Replace(s, `"signature":"`, `"signature":"!!`, 1),
		"upper-case-member":   strings.Replace(s, `"kind"`, `"Kind"`, 1),
		"wrong-kind":          strings.Replace(s, KindApproval, "CICApprovalV0", 1),
		"short-nonce":         strings.Replace(s, "nonce-0123456789ab", "short", 1),
		"not-after-before-nb": strings.Replace(s, `"not_after":"2026-12-11T11:30:00Z"`, `"not_after":"2026-12-11T09:00:00Z"`, 1),
	}
	for name, b := range bad {
		t.Run("approval-"+name, func(t *testing.T) {
			if b == s {
				t.Fatal("mutation did not apply")
			}
			_, err := Verify([]byte(b), d, f.view, f.now)
			wantCode(t, err, approvalid.CodeApprovalMalformed)
		})
	}
	ds := string(d)
	badDec := map[string]string{
		"duplicate-key": strings.Replace(ds, `"etag":"etag1"`, `"etag":"etag1","etag":"etag2"`, 1),
		"unknown":       strings.Replace(ds, `"etag"`, `"prr_digest":"sha256:`+strings.Repeat("0", 64)+`","etag"`, 1),
		"trailing":      ds + "\n[]",
		"bad-digest":    strings.Replace(ds, `"scs_digest":"sha256:`, `"scs_digest":"sha1:`, 1),
		"version-zero":  strings.Replace(ds, `"bundle_version":5`, `"bundle_version":0`, 1),
		"float-version": strings.Replace(ds, `"bundle_version":5`, `"bundle_version":5.0`, 1),
		"bad-op":        strings.Replace(ds, `"update-vcn"`, `"update|vcn"`, 1),
	}
	for name, b := range badDec {
		t.Run("decision-"+name, func(t *testing.T) {
			if b == ds {
				t.Fatal("mutation did not apply")
			}
			_, err := Verify(a, []byte(b), f.view, f.now)
			wantCode(t, err, approvalid.CodeDecisionMalformed)
		})
	}
}

func TestDecisionHasNoPRRDigestAndCanonicalIsStable(t *testing.T) {
	f := newFixture(t)
	d, _ := ParseDecision(f.decisionRaw())
	c, _ := d.Canonical()
	if strings.Contains(string(c), "prr") {
		t.Fatal("decision must not carry a prr_digest")
	}
	// whitespace / key order of the producer does not change the digest
	reordered := `{ "bundle_version": 5, "kind":"CICDecisionV1", "not_after":"2026-12-11T12:00:00Z","not_before":"2026-12-11T10:00:00Z","derivation_id":"derive-v1","member_contract_digest":"` + hh("4") + `","target":{"binding_digest":"` + hh("3") + `","resource_id":"ocid1.vcn.x","operation":"update-vcn"},"etag":"etag1","observe_digest":"` + hh("2") + `","scs_digest":"` + hh("1") + `"}`
	d2, err := ParseDecision([]byte(reordered))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := d.Digest()
	b, _ := d2.Digest()
	if a != b {
		t.Fatal("digest depends on producer spelling")
	}
}

func TestRevocationsMonotone(t *testing.T) {
	a, b, c := hh("a"), hh("b"), hh("c")
	if err := CheckRevocationsMonotone([]string{a, b}, []string{b, a, c}); err != nil { // control: grows
		t.Fatal(err)
	}
	if err := CheckRevocationsMonotone(nil, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, CheckRevocationsMonotone([]string{a, b}, []string{a}), approvalid.CodeRevocationsShrink) // M61
	wantCode(t, CheckRevocationsMonotone([]string{a}, []string{b, c}), approvalid.CodeRevocationsShrink) // replaced, not grown
	wantCode(t, CheckRevocationsMonotone([]string{a}, nil), approvalid.CodeRevocationsShrink)
}

func TestSignedDomainSeparation(t *testing.T) {
	// a signature over the bare canonical payload (no domain prefix) must not verify
	f := newFixture(t)
	d, _ := ParseDecision(f.decisionRaw())
	f.pay.DecisionDigest, _ = d.Digest()
	bare, _ := f.pay.Canonical()
	a, _ := Marshal(f.pay, f.approver.sign(t, bare))
	_, err := Verify(a, f.decisionRaw(), f.view, f.now)
	wantCode(t, err, approvalid.CodeApprovalSignature)
}

// ---- golden vectors ----

type vecIn struct {
	Name     string          `json:"name"`
	Decision json.RawMessage `json:"decision"`
	Payload  json.RawMessage `json:"payload"`
}
type vecOut struct {
	Name              string `json:"name"`
	DecisionCanonical string `json:"decision_canonical"`
	DecisionDigest    string `json:"decision_digest"`
	PayloadCanonical  string `json:"payload_canonical"`
	ApprovalDigest    string `json:"approval_digest"`
	SignedMessageHex  string `json:"signed_message_hex"`
}

// The expected file is the output of testdata/make_approval_vectors.py (independent canonicalisation); Go must reproduce it exactly.
func TestGoldenVectorsMatchIndependentScript(t *testing.T) {
	var in []vecIn
	var want []vecOut
	for path, dst := range map[string]any{"testdata/vectors-input.json": &in, "testdata/vectors-expected.json": &want} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	if len(in) == 0 || len(in) != len(want) {
		t.Fatalf("vector count %d vs %d", len(in), len(want))
	}
	for i, v := range in {
		d, err := ParseDecision(v.Decision)
		if err != nil {
			t.Fatal(err)
		}
		dc, _ := d.Canonical()
		dd, _ := d.Digest()
		// the payload input has no placeholder members the Go type would drop: build it via the wire parser
		var m map[string]string
		_ = json.Unmarshal(v.Payload, &m) // bundle_version is a number: decode separately
		var pl struct {
			Decision string `json:"decision_digest"`
			Approver string `json:"approver_key_id"`
			Version  uint64 `json:"bundle_version"`
			Bundle   string `json:"bundle_digest"`
			NB       string `json:"not_before"`
			NA       string `json:"not_after"`
			Nonce    string `json:"nonce"`
		}
		if err := json.Unmarshal(v.Payload, &pl); err != nil {
			t.Fatal(err)
		}
		nb, _ := parseTime("nb", pl.NB, malformed)
		na, _ := parseTime("na", pl.NA, malformed)
		p := Payload{DecisionDigest: pl.Decision, ApproverKeyID: pl.Approver, BundleVersion: pl.Version, BundleDigest: pl.Bundle, NotBefore: nb, NotAfter: na, Nonce: pl.Nonce}
		pc, _ := p.Canonical()
		pd, _ := p.Digest()
		sm, _ := p.SignedMessage()
		w := want[i]
		if string(dc) != w.DecisionCanonical || dd != w.DecisionDigest || string(pc) != w.PayloadCanonical || pd != w.ApprovalDigest {
			t.Errorf("%s: Go and the independent script disagree\n go: %s %s\n py: %s %s", v.Name, dc, dd, w.DecisionCanonical, w.DecisionDigest)
		}
		if hexOf(sm) != w.SignedMessageHex {
			t.Errorf("%s: signed message differs", v.Name)
		}
		if pl.Decision != dd {
			t.Errorf("%s: payload decision_digest does not name the decision", v.Name)
		}
	}
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}
