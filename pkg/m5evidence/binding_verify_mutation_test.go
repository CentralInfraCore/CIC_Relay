package m5evidence_test

// binding_verify_mutation_test.go holds the binding package to each of its checks one at a time: every case changes the recorded binding
// package (e3-bind) or the policy in exactly one respect, keeps the proof chain honest over the changed files, and names the code and the
// check that refuses it. A refusal by a later check, or by the proof chain, would not show that the check under test holds.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/m5evidence"
)

// bindingChecks are the checks of a binding package, in the order they run.
var bindingChecks = []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "binding", "ledger", "proof-chain"}

// bindingCase is the recorded binding package and its policy; verify re-proves the files it is given and verifies them.
type bindingCase struct {
	t     *testing.T
	files map[string][]byte
	pol   m5evidence.Policy
}

func newBindingCase(t *testing.T) *bindingCase {
	t.Helper()
	files, pol, _ := fixturePackage(t, "e3-bind", "binding")
	return &bindingCase{t: t, files: files, pol: pol}
}

// verify verifies files under pol with the proof chain rebuilt over them.
func (b *bindingCase) verify(files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
	files = copyFiles(files)
	files["proof.json"] = proof(b.t, files, m5evidence.BindingProof())
	return m5evidence.VerifyBinding(mapFS(files), pol)
}

// withRecord is the package with the record changed by f and the files changed by more.
func (b *bindingCase) withRecord(f func(map[string]any), more map[string][]byte) map[string][]byte {
	return editRecord(b.t, b.files, f, more)
}

// editRecord is a copy of files with record.json changed by f (its numbers kept as written) and the files of more put in.
func editRecord(t *testing.T, files map[string][]byte, f func(map[string]any), more map[string][]byte) map[string][]byte {
	t.Helper()
	files = copyFiles(files)
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(files["record.json"]))
	d.UseNumber()
	require.NoError(t, d.Decode(&m))
	f(m)
	files["record.json"] = js(t, m)
	for k, v := range more {
		files[k] = v
	}
	return files
}

// withLedger is the package whose ledger is lines, rechained, with its high-water mark at its last entry.
func (b *bindingCase) withLedger(lines []string) map[string][]byte {
	files := copyFiles(b.files)
	files["ledger.log"] = []byte(strings.Join(lines, "\n") + "\n")
	return rechain(b.t, files, func([]string) {})
}

func (b *bindingCase) ledgerLines() []string {
	return strings.Split(strings.TrimSuffix(string(b.files["ledger.log"]), "\n"), "\n")
}

// refusedBy requires r to be refused with code by the named check: every check before it passed.
func refusedBy(t *testing.T, r m5evidence.Result, checks []string, code, check string) {
	t.Helper()
	refused(t, r, code)
	at := -1
	for i, c := range checks {
		if c == check {
			at = i
		}
	}
	require.GreaterOrEqual(t, at, 0, "unknown check %s", check)
	require.Equal(t, checks[:at], r.Checks, "refused by another check than %s: %s", check, r.Detail)
}

func otherDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestTheBindingCaseHelperKeepsTheRecordedPackage(t *testing.T) {
	b := newBindingCase(t)
	r := b.verify(b.files, b.pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	require.Equal(t, bindingChecks, r.Checks)
	r = b.verify(b.withRecord(func(map[string]any) {}, nil), b.pol)
	require.True(t, r.Accepted, "the record re-encoded is the same record: %s %s", r.Code, r.Detail)
	r = b.verify(b.withLedger(b.ledgerLines()), b.pol)
	require.True(t, r.Accepted, "the ledger rechained unchanged is the same ledger: %s %s", r.Code, r.Detail)
}

// The record is read strictly: a member of another record, another kind, a missing or empty claim, a bundle version that is no integer, a
// digest of another form, and a number outside the profile are refused by the record check itself.
func TestTheBindingRecordIsReadStrictly(t *testing.T) {
	b := newBindingCase(t)
	for name, f := range map[string]func(map[string]any){
		"an unknown member":         func(m map[string]any) { m["unknown"] = "member" },
		"another kind":              func(m map[string]any) { m["kind"] = "CICM5AdoptionRecordV0" },
		"no kind":                   func(m map[string]any) { delete(m, "kind") },
		"no revokes digest":         func(m map[string]any) { delete(m, "revokes_digest") },
		"an empty revokes digest":   func(m map[string]any) { m["revokes_digest"] = "" },
		"a revokes digest number":   func(m map[string]any) { m["revokes_digest"] = 7 },
		"no authorization time":     func(m map[string]any) { delete(m, "authorized_at") },
		"no bundle version":         func(m map[string]any) { delete(m, "bundle_version") },
		"a bundle version string":   func(m map[string]any) { m["bundle_version"] = "5" },
		"a read authz digest upper": func(m map[string]any) { m["read_authz_digest"] = strings.ToUpper(m["read_authz_digest"].(string)) },
		"a read digest of no form":  func(m map[string]any) { m["read_interaction_digest"] = "sha256:abc" },
		"a binding digest unprefixed": func(m map[string]any) {
			m["binding_digest"] = strings.TrimPrefix(m["binding_digest"].(string), "sha256:")
		},
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, b.verify(b.withRecord(f, nil), b.pol), bindingChecks, m5evidence.ReasonEvidenceMalformed, "record")
		})
	}
	// a number outside the integer profile is named as such, not as a malformed record
	files := copyFiles(b.files)
	files["record.json"] = bytes.Replace(files["record.json"], []byte(`"bundle_version":5`), []byte(`"bundle_version":5.0`), 1)
	require.NotEqual(t, b.files["record.json"], files["record.json"])
	refusedBy(t, b.verify(files, b.pol), bindingChecks, m5evidence.ReasonNumberNotSupported, "record")
}

// The Decision is held to the create the operator pinned: no pinned create, another operation, another binding or a scope not pinned is
// refused by the binding check.
func TestTheBindingIsHeldToThePinnedCreate(t *testing.T) {
	b := newBindingCase(t)
	pin := func(f func(*m5evidence.CreatePins)) m5evidence.Policy {
		p := b.pol
		c := *p.Create
		f(&c)
		p.Create = &c
		return p
	}
	noCreate := b.pol
	noCreate.Create = nil
	refusedBy(t, b.verify(b.files, noCreate), bindingChecks, m5evidence.ReasonPolicyIncomplete, "binding")
	refusedBy(t, b.verify(b.files, pin(func(c *m5evidence.CreatePins) { c.Operation = "create_subnet" })), bindingChecks, m5evidence.ReasonCreateTargetMismatch, "binding")
	refusedBy(t, b.verify(b.files, pin(func(c *m5evidence.CreatePins) { c.BindingDigest = otherDigest("9") })), bindingChecks, m5evidence.ReasonCreateTargetMismatch, "binding")
	refusedBy(t, b.verify(b.files, pin(func(c *m5evidence.CreatePins) { c.Scopes = []string{"ocid1.compartment.oc1..other"} })), bindingChecks, m5evidence.ReasonCreateTargetMismatch, "binding")
	// a scope pinned among others is pinned
	r := b.verify(b.files, pin(func(c *m5evidence.CreatePins) { c.Scopes = []string{"ocid1.compartment.oc1..other", c.Scopes[0]} }))
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// Each claim of the record is held to what the verifier recomputes: the Decision's target, the retained evidence and its read, the
// authority of the read, and the object the judge finds.
func TestTheBindingRecordIsHeldToWhatTheVerifierRecomputes(t *testing.T) {
	b := newBindingCase(t)
	for _, c := range []struct {
		name, member string
		value        any
		code         string
	}{
		{"another operation", "operation", "create_subnet", m5evidence.ReasonChainGap},
		{"another binding", "binding_digest", otherDigest("1"), m5evidence.ReasonChainGap},
		{"another scope", "scope_id", "ocid1.compartment.oc1..other", m5evidence.ReasonChainGap},
		{"another name", "logical_target", "other-vcn", m5evidence.ReasonChainGap},
		{"another evidence", "evidence_digest", otherDigest("2"), m5evidence.ReasonEvidenceMismatch},
		{"another read", "read_interaction_digest", otherDigest("3"), m5evidence.ReasonEvidenceMismatch},
		{"another read authority", "read_authz_digest", otherDigest("4"), m5evidence.ReasonChainGap},
		{"another object", "resource_id", "ocid1.vcn.oc1.eu-frankfurt-1.bbbb", m5evidence.ReasonChainGap},
	} {
		t.Run(c.name, func(t *testing.T) {
			refusedBy(t, b.verify(b.withRecord(func(m map[string]any) { m[c.member] = c.value }, nil), b.pol), bindingChecks, c.code, "binding")
		})
	}
}

// Evidence that is no read, retained and named by the record, is malformed, not another read.
func TestBindingEvidenceThatIsNoReadIsMalformed(t *testing.T) {
	b := newBindingCase(t)
	ev := []byte(`{"kind":"CICResolutionReadV1"}`)
	files := b.withRecord(func(m map[string]any) { m["evidence_digest"] = hexOf(ev) }, map[string][]byte{"bind_evidence.bin": ev})
	refusedBy(t, b.verify(files, b.pol), bindingChecks, m5evidence.ReasonEvidenceMalformed, "binding")
}

// Without a list-read judge and the id field of the listed elements nothing establishes the object.
func TestTheBindingIsNotJudgedWithoutAJudgeAndAnIDField(t *testing.T) {
	b := newBindingCase(t)
	noJudge := b.pol
	noJudge.Judge = nil
	refusedBy(t, b.verify(b.files, noJudge), bindingChecks, m5evidence.ReasonEvidenceNotJudged, "binding")
	noAbsence := b.pol
	noAbsence.Absence = nil
	refusedBy(t, b.verify(b.files, noAbsence), bindingChecks, m5evidence.ReasonEvidenceNotJudged, "binding")
	noID := b.pol
	a := *noID.Absence
	a.IDField = ""
	noID.Absence = &a
	refusedBy(t, b.verify(b.files, noID), bindingChecks, m5evidence.ReasonEvidenceNotJudged, "binding")
	// an id field the marked element does not carry shows no object
	otherID := b.pol
	a2 := *otherID.Absence
	a2.IDField = "vcnId"
	otherID.Absence = &a2
	refusedBy(t, b.verify(b.files, otherID), bindingChecks, m5evidence.ReasonBindingNotShown, "binding")
}

// The authority of the read is one external-read sign+send grant of the pinned read, for this read alone, and a well-formed one.
func TestTheAuthorityOfTheBindingReadIsHeldToThePinnedRead(t *testing.T) {
	b := newBindingCase(t)
	var am map[string]map[string]any
	require.NoError(t, json.Unmarshal(b.files["read_authz.json"], &am))
	require.Len(t, am, 1)
	var rd string
	for k := range am {
		rd = k
	}
	with := func(raw []byte) map[string][]byte {
		return b.withRecord(func(m map[string]any) { m["read_authz_digest"] = hexOf(raw) }, map[string][]byte{"read_authz.json": raw})
	}
	grant := func(f func(g map[string]any)) []byte {
		g := map[string]any{}
		for k, v := range am[rd] {
			g[k] = v
		}
		f(g)
		return js(t, map[string]any{rd: g})
	}
	require.True(t, b.verify(with(grant(func(map[string]any) {})), b.pol).Accepted, "the grant re-encoded is the same grant")

	for name, f := range map[string]func(map[string]any){
		"another effect":   func(g map[string]any) { g["Effect"] = "external-write" },
		"another boundary": func(g map[string]any) { g["HostBoundary"] = "sign" },
		"another read":     func(g map[string]any) { g["Operation"] = "list_subnets" },
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, b.verify(with(grant(f)), b.pol), bindingChecks, m5evidence.ReasonCreateTargetMismatch, "binding")
		})
	}
	// a second grant beside the read's own
	two := map[string]any{rd: am[rd], otherDigest("5"): am[rd]}
	refusedBy(t, b.verify(with(js(t, two)), b.pol), bindingChecks, m5evidence.ReasonCreateTargetMismatch, "binding")
	// a grant that is not whole
	refusedBy(t, b.verify(with(grant(func(g map[string]any) { delete(g, "ModuleID") })), b.pol), bindingChecks, m5evidence.ReasonEvidenceMalformed, "binding")
	// an authority file that is no object, or carries a number outside the profile
	refusedBy(t, b.verify(with([]byte(`[]`)), b.pol), bindingChecks, m5evidence.ReasonEvidenceMalformed, "binding")
	refusedBy(t, b.verify(with([]byte(`{"n":1.5}`)), b.pol), bindingChecks, m5evidence.ReasonNumberNotSupported, "binding")
}

// The ledger must hold this create's reservation, its effect and its one binding, of this Decision, target, object and evidence; another
// write's entries on the same ledger are not this create's.
func TestTheBindingLedgerIsHeldToThisCreate(t *testing.T) {
	b := newBindingCase(t)
	l := b.ledgerLines()
	require.Len(t, l, 3)
	require.Contains(t, l[2], `"BOUND"`)

	// a ledger that is not one
	files := copyFiles(b.files)
	files["ledger.log"] = []byte("")
	refusedBy(t, b.verify(files, b.pol), bindingChecks, approvalid.CodeLedgerCorrupt, "ledger")

	// the create took effect but was never bound
	refusedBy(t, b.verify(b.withLedger(l[:2]), b.pol), bindingChecks, m5evidence.ReasonChainGap, "ledger")

	// a 200 is as much a success as a 201
	ok200 := append([]string{}, l...)
	swapIn(t, ok200, `"COMPLETED"`, `"status":201`, `"status":200`)
	r := b.verify(b.withLedger(ok200), b.pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// the later delete of the object (other Approvals on the same ledger) does not change what the ledger says of this create
	del, _, _ := fixturePackage(t, "e3-bind", "delete")
	withDelete := copyFiles(b.files)
	withDelete["ledger.log"], withDelete["ledger.highwater"] = del["ledger.log"], del["ledger.highwater"]
	require.True(t, bytes.HasPrefix(del["ledger.log"], b.files["ledger.log"]))
	r = b.verify(withDelete, b.pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// the binding names another Decision, target, object or evidence than the verified one (each alone, the ledger otherwise consistent)
	decision := l[0][strings.Index(l[0], `"decision_digest":"`)+len(`"decision_digest":"`):]
	decision = decision[:strings.Index(decision, `"`)]
	all := func(from, to string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			require.Contains(t, s, from)
			out[i] = strings.ReplaceAll(s, from, to)
		}
		return out
	}
	evidence := append([]string{}, l...)
	flipDigest(t, evidence, `"BOUND"`, "evidence_digest")
	object := append([]string{}, l...)
	swapIn(t, object, `"BOUND"`, `"object":"obj|ocid1.vcn.oc1.eu-frankfurt-1.aaaa"`, `"object":"obj|ocid1.vcn.oc1.eu-frankfurt-1.bbbb"`)
	for name, lines := range map[string][]string{
		"another Decision": all(decision, otherDigest("6")),
		"another target":   all("create@ocid1.compartment.oc1..c/prod-vcn", "create@ocid1.compartment.oc1..c/other-vcn"),
		"another object":   object,
		"another evidence": evidence,
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, b.verify(b.withLedger(lines), b.pol), bindingChecks, m5evidence.ReasonChainGap, "ledger")
		})
	}
}

// The facts of a verified binding are the create's Approval, Decision and target, the host's read and the retained ledger.
func TestTheFactsOfABindingAreTheVerifiedCreatesAndItsRead(t *testing.T) {
	b := newBindingCase(t)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(b.files["record.json"], &rec))
	r, f := m5evidence.VerifyFacts(m5evidence.KindBinding, mapFS(b.files), b.pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	require.NotNil(t, f)
	require.Equal(t, m5evidence.KindBinding, f.Kind)
	require.Equal(t, rec["approval_digest"], f.Approval)
	require.Equal(t, rec["decision_digest"], f.Decision)
	require.Equal(t, "create_vcn|create@ocid1.compartment.oc1..c/prod-vcn", f.Target)
	require.Equal(t, rec["read_interaction_digest"], f.ReadInteractionDigest)
	require.Len(t, f.Ledger, 3)
	require.Equal(t, "BOUND", f.Ledger[2].State)
}

// A create that was UNCERTAIN and was resolved as effected took effect: its binding verifies; resolved as not effected, it never bound.
func TestABindingOfAnUncertainCreateResolvedAsEffectedVerifies(t *testing.T) {
	b := newBindingCase(t)
	l := b.ledgerLines()
	var done map[string]any
	require.NoError(t, json.Unmarshal([]byte(l[1]), &done))
	require.Equal(t, "COMPLETED", done["state"])
	uncertain := map[string]any{"seq": 2, "state": "UNCERTAIN", "approval_digest": done["approval_digest"], "decision_digest": done["decision_digest"],
		"target": done["target"], "prev_digest": done["prev_digest"]}
	resolved := map[string]any{"seq": 3, "state": "RESOLVED", "approval_digest": done["approval_digest"], "decision_digest": done["decision_digest"],
		"target": done["target"], "prev_digest": done["prev_digest"], "outcome": "EFFECTED", "evidence_digest": otherDigest("a"),
		"resolution_digest": otherDigest("b"), "resolver_approval_digest": otherDigest("c")}
	lines := []string{l[0], string(js(t, uncertain)), string(js(t, resolved)), strings.Replace(l[2], `"seq":3`, `"seq":4`, 1)}
	r := b.verify(b.withLedger(lines), b.pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}
