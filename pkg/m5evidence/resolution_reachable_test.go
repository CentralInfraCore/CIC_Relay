// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package m5evidence_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
)

// eqG is a format 1 resolution of a real uncertain create, with the parts to write variants of it.
type eqG struct {
	t   *testing.T
	x   *world
	out *controlledwrite.Outcome
	ev  []byte
	in  controlledwrite.ResolveInput
	n   int
}

var eqGProof = [][2]string{{"attempt", "attempt.json"}, {"original_decision", "original_decision.json"}, {"original_approval", "original_approval.json"},
	{"evidence", "evidence.bin"}, {"read_authz", "read_authz.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}

func newEqG(t *testing.T) *eqG {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ev := observation(`[{"id":"ocid1.thing.a","display-name":"` + e2eName + `"}]`)
	_, in := x.resolve(out, "EFFECTED", ev)
	return &eqG{t: t, x: x, out: out, ev: ev, in: in}
}

func eqGGrant(effect, op string) map[string]any {
	return map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": op, "HostBoundary": "sign+send", "Effect": effect}
}

func (g *eqG) attempt() *pkgwriter.Attempt {
	x := g.x
	return &pkgwriter.Attempt{Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Absence: x.absence, Sent: x.body, AuthorizedAt: x.w.Now,
		Reason: "connection reset", Method: "POST", Path: "/synthetic/things", Module: js(g.t, eqGGrant("external-write", "create-synthetic")),
		ReadAuthz: js(g.t, eqGGrant("external-read", "list-things"))}
}

// files writes the package of in with the attempt a.
func (g *eqG) files(in controlledwrite.ResolveInput, a *pkgwriter.Attempt) map[string][]byte {
	g.n++
	dir := filepath.Join(g.t.TempDir(), "p")
	require.NoError(g.t, pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in, Attempt: a}, g.x.material(), nil))
	return packageFilesOf(g.t, dir)
}

func (g *eqG) verify(files map[string][]byte) m5evidence.Result {
	return m5evidence.VerifyResolution(toMapFS(files), g.x.policy())
}

// reseal replaces attempt.json by edit of it and makes the record and the proof name it again.
func (g *eqG) reseal(files map[string][]byte, edit func([]byte) []byte) map[string][]byte {
	files = copyFiles(files)
	files["attempt.json"] = edit(files["attempt.json"])
	files = editRecord(g.t, files, func(m map[string]any) { m["attempt_digest"] = hexOf(files["attempt.json"]) }, nil)
	files["proof.json"] = proof(g.t, files, eqGProof)
	return files
}

// resolveFor is a resolution of the write (ad, dd) at target, signed but not run through the controller.
func (g *eqG) resolveFor(ad, dd, target string) controlledwrite.ResolveInput {
	return g.resolveOn(ad, dd, target, g.ev)
}

// resolveOn is resolveFor on the evidence ev.
func (g *eqG) resolveOn(ad, dd, target string, ev []byte) controlledwrite.ResolveInput {
	t, x := g.t, g.x
	rd := map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": ad, "uncertain_decision_digest": dd,
		"target": target, "outcome": "EFFECTED", "evidence_digest": hexOf(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version}
	raw := synthetic.Bytes(t, rd)
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	rdd, err := d.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-eqg-resolve-0123456789"
	return controlledwrite.ResolveInput{DecisionRaw: raw, ApprovalRaw: x.sc.ApprovalFor(rdd, x.w.Approver, x.w.Approver.ID), Evidence: ev}
}

// forgedCreate is a create Decision over the desired state of the world changed by scsMut, its Approval, and their digests.
func (g *eqG) forgedCreate(scsMut func(map[string]any)) (scsRaw, decRaw, apRaw []byte, ad, dd string) {
	t, x := g.t, g.x
	var scsM, decM map[string]any
	require.NoError(t, json.Unmarshal(x.scsRaw, &scsM))
	scsMut(scsM)
	scsRaw = js(t, scsM)
	scs, err := realizationrel.ParseSCS(scsRaw)
	require.NoError(t, err)
	sd, err := scs.Digest()
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(x.decRaw, &decM))
	decM["scs_digest"] = sd
	decRaw = js(t, decM)
	cd, err := approval.ParseCreateDecision(decRaw)
	require.NoError(t, err)
	dd, err = cd.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-eqg-forged-0123456789"
	apRaw = x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
	ap, err := approval.ParseApproval(apRaw)
	require.NoError(t, err)
	ad, err = ap.Payload.Digest()
	require.NoError(t, err)
	return
}

func eqGCode(t *testing.T, r m5evidence.Result, code, detail string) {
	t.Helper()
	require.False(t, r.Accepted, "accepted after %v", r.Checks)
	require.Equal(t, code, r.Code, r.Detail)
	require.Contains(t, r.Detail, detail)
}

func TestBase(t *testing.T) {
	g := newEqG(t)
	r := g.verify(g.files(g.in, g.attempt()))
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
	r = g.verify(g.reseal(g.files(g.in, g.attempt()), func(b []byte) []byte { return b }))
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
}

// 1178423 / 3c9f0af: a number outside the profile in attempt.json is NUMBER_NOT_SUPPORTED, not a malformed attempt.
func TestAttemptNumber(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, g.attempt())
	f["attempt.json"] = bytes.Replace(f["attempt.json"], []byte(`"reason":"connection reset"`), []byte(`"reason":1.5`), 1)
	eqGCode(t, g.verify(f), m5evidence.ReasonNumberNotSupported, "attempt.json: number")
}

// e2b5cf: an unknown member that takes the place of a known one is refused.
func TestAttemptMemberSwapped(t *testing.T) {
	g := newEqG(t)
	f := g.reseal(g.files(g.in, g.attempt()), func(b []byte) []byte {
		b = setMember(t, "reason", nil)(b)
		return setMember(t, "surprise", "x")(b)
	})
	eqGCode(t, g.verify(f), m5evidence.ReasonEvidenceMalformed, "unknown member")
}

// 03290b: the Digest error of the original Decision (forced by the canonicaljson test hook) is DECISION_MALFORMED.
func TestOriginalDecisionDigestFails(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, g.attempt())
	canonicaljson.SetToJSONMock(func(v any) ([]byte, error) {
		if m, ok := v.(map[string]any); ok && m["kind"] == approval.KindCreateDecision {
			return nil, errors.New("hook")
		}
		return canonicaljson.ToJSONOriginal(v)
	})
	defer canonicaljson.SetToJSONMock(nil)
	eqGCode(t, g.verify(f), "DECISION_MALFORMED", "original_decision.json: hook")
}

// bbd5b5: another original Decision than the one the resolution names is a chain gap, refused before its Approval is verified.
func TestOriginalDecisionOther(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	var m map[string]any
	require.NoError(t, json.Unmarshal(a.Decision, &m))
	m["not_after"] = "2026-12-12T11:59:59Z"
	a.Decision = js(t, m)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonChainGap, "the original Decision is")
}

// 06fbdf: an authorized_at that is no time is a malformed attempt.
func TestAuthorizedAtNoTime(t *testing.T) {
	g := newEqG(t)
	f := g.reseal(g.files(g.in, g.attempt()), setMember(t, "authorized_at", "not a time"))
	eqGCode(t, g.verify(f), m5evidence.ReasonEvidenceMalformed, "authorized_at is not an RFC 3339")
}

// 1d493d, 1029f2, 8929a5, e85d67: the original Approval judged after its window answers its own code.
func TestOriginalApprovalExpired(t *testing.T) {
	g := newEqG(t)
	f := g.reseal(g.files(g.in, g.attempt()), setMember(t, "authorized_at", "2026-12-13T10:00:00Z"))
	eqGCode(t, g.verify(f), "APPROVAL_EXPIRED", "the original Approval")
}

// 041ee9, 1f2b86: another Approval of the same original Decision is not the one the resolution names.
func TestOriginalApprovalOther(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	cd, err := approval.ParseCreateDecision(a.Decision)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	g.x.sc.ApprovalNonce = "nonce-eqg-other-0123456789"
	a.Approval = g.x.sc.ApprovalFor(dd, g.x.w.Approver, g.x.w.Approver.ID)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonChainGap, "the original Approval is")
}

// 4f2749: a resolution of the write at another pinned target is a target mismatch.
func TestResolutionTargetOther(t *testing.T) {
	g := newEqG(t)
	in := g.resolveFor(g.out.Record.ApprovalDigest, g.out.Record.DecisionDigest, "create-synthetic|create@scope-a/other-name")
	eqGCode(t, g.verify(g.files(in, g.attempt())), m5evidence.ReasonResolutionTargetMismatch, "the resolution's target")
}

// 6397c1: a desired state that already sets the marker path is refused, without a panic.
func TestSCSSetsTheMarker(t *testing.T) {
	g := newEqG(t)
	scsRaw, decRaw, apRaw, ad, dd := g.forgedCreate(func(m map[string]any) {
		m["changes"].(map[string]any)["opts.marker"] = map[string]any{"to": "x"}
	})
	a := g.attempt()
	a.SCS, a.Decision, a.Approval = scsRaw, decRaw, apRaw
	var r m5evidence.Result
	require.NotPanics(t, func() { r = g.verify(g.files(g.resolveFor(ad, dd, e2eTarget), a)) })
	t.Logf("%s %s %v", r.Code, r.Detail, r.Checks)
	require.False(t, r.Accepted)
	require.Equal(t, m5evidence.ReasonEvidenceMalformed, r.Code)
	require.Contains(t, r.Detail, "derivation: ")
	require.Contains(t, r.Detail, "correlation marker")
}

// ca79d7: a desired state the pinned contract does not derive is refused, without a panic.
func TestSCSNotDerived(t *testing.T) {
	g := newEqG(t)
	scsRaw, decRaw, apRaw, ad, dd := g.forgedCreate(func(m map[string]any) {
		m["changes"].(map[string]any)["bogus.member"] = map[string]any{"to": "x"}
	})
	a := g.attempt()
	a.SCS, a.Decision, a.Approval = scsRaw, decRaw, apRaw
	var r m5evidence.Result
	require.NotPanics(t, func() { r = g.verify(g.files(g.resolveFor(ad, dd, e2eTarget), a)) })
	t.Logf("%s %s %v", r.Code, r.Detail, r.Checks)
	require.False(t, r.Accepted)
	require.Equal(t, m5evidence.ReasonPRRDerivationMismatch, r.Code)
	require.Contains(t, r.Detail, "derivation: ")
}

// 602fe8: a module that is no grant is malformed, not a mismatching grant.
func TestModuleNotAGrant(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	a.Module = json.RawMessage(`"not a grant"`)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonEvidenceMalformed, "attempt.json module: not a module grant")
}

// e58ca0: a grant with an empty member is malformed, not a mismatching grant.
func TestModuleEmptyMember(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	m := eqGGrant("external-write", "create-synthetic")
	m["ProfileID"] = ""
	a.Module = js(t, m)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonEvidenceMalformed, "ProfileID is missing or empty")
}

// 04f296: a number outside the profile in read_authz.json is NUMBER_NOT_SUPPORTED.
func TestReadAuthzNumber(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	a.ReadAuthz = []byte(`{"ModuleID":1.5}`)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonNumberNotSupported, "read_authz.json: number")
}

// f76bd0: a read grant with an empty member is malformed.
func TestReadAuthzEmptyMember(t *testing.T) {
	g := newEqG(t)
	a := g.attempt()
	m := eqGGrant("external-read", "list-things")
	m["ModuleID"] = ""
	a.ReadAuthz = js(t, m)
	eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonEvidenceMalformed, "read_authz.json: ModuleID is missing or empty")
}

// 3a71f2, 6ecfa4, c0e841: a format 1 record with an unknown member is refused.
func TestRecordV1UnknownMember(t *testing.T) {
	g := newEqG(t)
	f := editRecord(t, g.files(g.in, g.attempt()), func(m map[string]any) { m["surprise"] = "x" }, nil)
	f["proof.json"] = proof(t, f, eqGProof)
	eqGCode(t, g.verify(f), m5evidence.ReasonEvidenceMalformed, `record.json: unknown member "surprise"`)
}

// 24e94c: a format 0 record that carries a format 1 member is refused.
func TestRecordV0WithV1Member(t *testing.T) {
	g := newEqG(t)
	f := editRecord(t, g.files(g.in, nil), func(m map[string]any) { m["attempt_digest"] = hexOf([]byte("a")) }, nil)
	f["proof.json"] = proof(t, f, [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}})
	eqGCode(t, g.verify(f), m5evidence.ReasonEvidenceMalformed, `record.json: unknown member "attempt_digest"`)
}

// v0 is the format 0 package with manifest.json replaced (the manifest is in no proof step).
func (g *eqG) v0Manifest(manifest string) m5evidence.Result {
	f := g.files(g.in, nil)
	f["manifest.json"] = []byte(manifest)
	return g.verify(f)
}

const eqGFmt = `{"format":"` + m5evidence.ResolutionFormatID + `","references":`

// 2107aa: invalid UTF-8 in a manifest is malformed.
func TestManifestInvalidUTF8(t *testing.T) {
	g := newEqG(t)
	require.True(t, g.v0Manifest(eqGFmt+`{"a":true}}`).Accepted)
	eqGCode(t, g.v0Manifest(eqGFmt+"{\"\xff\":true}}"), m5evidence.ReasonEvidenceMalformed, "not valid UTF-8")
}

// 28007b, 7160fb: an escaped quote inside a string does not end it: what follows is no number token.
func TestManifestEscapedQuote(t *testing.T) {
	g := newEqG(t)
	r := g.v0Manifest(eqGFmt + `{"a\"1.5":true}}`)
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
}

// b86148: a bad number after a good one is NUMBER_NOT_SUPPORTED even when the document also has a duplicate key.
func TestManifestSecondNumber(t *testing.T) {
	g := newEqG(t)
	eqGCode(t, g.v0Manifest(eqGFmt+`{"x":1,"x":1.5}}`), m5evidence.ReasonNumberNotSupported, `number "1.5"`)
}

// b95ae1: a value at depth 32 is decoded; one at depth 33 is not.
func TestManifestDepthEdge(t *testing.T) {
	g := newEqG(t)
	r := g.v0Manifest(eqGFmt + `{"x":` + strings.Repeat("[", 31) + strings.Repeat("]", 31) + `}}`)
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
	eqGCode(t, g.v0Manifest(eqGFmt+`{"x":`+strings.Repeat("[", 32)+strings.Repeat("]", 32)+`}}`), m5evidence.ReasonEvidenceMalformed, "nested too deeply")
}

// 3704a1: nesting through objects counts as nesting.
func TestManifestDeepObjects(t *testing.T) {
	g := newEqG(t)
	eqGCode(t, g.v0Manifest(eqGFmt+`{"x":`+strings.Repeat(`{"a":`, 40)+`1`+strings.Repeat("}", 40)+`}}`), m5evidence.ReasonEvidenceMalformed, "nested too deeply")
}

// 96f8ee: a scalar member value at depth 33 is too deep.
func TestManifestDeepMemberValue(t *testing.T) {
	g := newEqG(t)
	// references (1), x (2) and 30 more objects: the innermost object is at depth 32, its member value at 33
	doc := eqGFmt + `{"x":` + strings.Repeat(`{"a":`, 30) + `{"k":"v"}` + strings.Repeat("}", 30) + `}}`
	eqGCode(t, g.v0Manifest(doc), m5evidence.ReasonEvidenceMalformed, "nested too deeply")
}

// 99c924: the detail of a number outside the profile says what the number is.
func TestNumberErrorText(t *testing.T) {
	g := newEqG(t)
	eqGCode(t, g.v0Manifest(eqGFmt+`{"x":1.5}}`), m5evidence.ReasonNumberNotSupported, `manifest.json: number "1.5" is not a plain decimal integer`)
}

// 7cfc5f, 3cf310, 6ca706, 25ea1a, 34b8aa, 3866be: a desired state that is no whole JSON document is malformed, never digested.
func TestSCSTruncated(t *testing.T) {
	for doc, detail := range map[string]string{
		`{"a":1`:     "scs.json: EOF",
		`{"a":1,`:    "scs.json: EOF",
		`{"a":1,"a"`: `scs.json: duplicate object key "a"`,
		`[[1`:        "scs.json: EOF",
		`[1`:         "scs.json: EOF",
	} {
		t.Run(doc, func(t *testing.T) {
			g := newEqG(t)
			a := g.attempt()
			a.SCS = []byte(doc)
			eqGCode(t, g.verify(g.files(g.in, a)), m5evidence.ReasonEvidenceMalformed, detail)
		})
	}
}

// logsFS is a package whose logs directory lists entries (in the order given, with err) and one of whose files cannot be read.
type logsFS struct {
	fstest.MapFS
	entries []fs.DirEntry
	err     error
	deny    string
}

func (f logsFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "logs" {
		return f.entries, f.err
	}
	return f.MapFS.ReadDir(name)
}

func (f logsFS) ReadFile(name string) ([]byte, error) {
	if name == f.deny {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadFile(name)
}

func (f logsFS) Open(name string) (fs.File, error) {
	if name == f.deny {
		return nil, fs.ErrPermission
	}
	return f.MapFS.Open(name)
}

// 433a1d: a directory under logs/ is not a log.
func TestLogsSubdirectory(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, nil)
	f["logs/sub/x.log"] = []byte("plain")
	f["logs/a.log"] = []byte("plain")
	r := g.verify(f)
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
}

// e03167: a log that is listed but cannot be read is not retained.
func TestLogUnreadable(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, nil)
	dir := filepath.Join(t.TempDir(), "pkg")
	for name, b := range f {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "logs"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "logs", "a.log")))
	eqGCode(t, m5evidence.VerifyResolutionDir(dir, g.x.policy()), m5evidence.ReasonEvidenceNotRetained, "logs/a.log cannot be read")
}

// b0d91d: a logs directory that cannot be listed is not scanned, even when the listing returns some entries with its error.
func TestLogsListingFails(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, nil)
	f["logs/a.log"] = []byte("-----BEGIN RSA PRIVATE KEY-----")
	m := toMapFS(f)
	es, err := fs.ReadDir(m, "logs")
	require.NoError(t, err)
	r := m5evidence.VerifyResolution(logsFS{MapFS: m, entries: es, err: errors.New("listing broke")}, g.x.policy())
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
}

// b3d19d: the logs are scanned in name order whatever order the listing gives.
func TestLogsOrder(t *testing.T) {
	g := newEqG(t)
	f := g.files(g.in, nil)
	f["logs/a.log"] = []byte("plain")
	f["logs/b.log"] = []byte("-----BEGIN RSA PRIVATE KEY-----")
	m := toMapFS(f)
	es, err := fs.ReadDir(m, "logs")
	require.NoError(t, err)
	sort.Slice(es, func(i, j int) bool { return es[i].Name() > es[j].Name() })
	r := m5evidence.VerifyResolution(logsFS{MapFS: m, entries: es, deny: "logs/a.log"}, g.x.policy())
	eqGCode(t, r, m5evidence.ReasonEvidenceNotRetained, "logs/a.log cannot be read")
}

// 100e44: an adopted object that a released delete removed is ended.
func TestBindingsAdoptedReleased(t *testing.T) {
	d := newDeleteWorld(t)
	d.adoptRun = true
	files, _ := d.good()
	bs, _, err := m5evidence.LedgerBindings(files["ledger.log"], 0)
	require.NoError(t, err)
	require.Len(t, bs, 1)
	require.Equal(t, m5evidence.BindingAdopted, bs[0].Origin)
	require.Equal(t, m5evidence.BindingEnded, bs[0].State)
	require.NotZero(t, bs[0].EndSeq)
}

// 8a1e11, c27aef: the release of a delete whose creator holds no binding ends no binding.
func TestBindingsReleaseOfUnboundCreator(t *testing.T) {
	d := newDeleteWorld(t)
	files, _ := d.good()
	var bs []m5evidence.LedgerBinding
	var err error
	require.NotPanics(t, func() { bs, _, err = m5evidence.LedgerBindings(files["ledger.log"], 0) })
	require.NoError(t, err)
	require.Empty(t, bs)
}

// 9d47f0: evidence that carries no interaction record is rejected at the read origin.
func TestEvidenceNoRead(t *testing.T) {
	g := newEqG(t)
	in := g.resolveOn(g.out.Record.ApprovalDigest, g.out.Record.DecisionDigest, e2eTarget, []byte("no observation"))
	rd, err := approval.ParseResolutionDecision(in.DecisionRaw)
	require.NoError(t, err)
	dd, err := rd.Digest()
	require.NoError(t, err)
	ap, err := approval.ParseApproval(in.ApprovalRaw)
	require.NoError(t, err)
	ad, err := ap.Payload.Digest()
	require.NoError(t, err)
	f := g.files(g.in, g.attempt())
	f = editRecord(t, f, func(m map[string]any) { m["decision_digest"], m["approval_digest"] = dd, ad }, map[string][]byte{
		"decision.json": in.DecisionRaw, "approval.json": in.ApprovalRaw, "evidence.bin": in.Evidence})
	f["proof.json"] = proof(t, f, eqGProof)
	r := g.verify(f)
	t.Logf("%s %s %v", r.Code, r.Detail, r.Checks)
	require.False(t, r.Accepted)
	require.Equal(t, m5evidence.ReasonEvidenceRejected, r.Code, r.Detail)
	require.Contains(t, r.Checks, "original-attempt")
}
