package m5evidence_test

// create_e2e_test.go runs the REAL controller (ExecuteCreate, Resolve over the file-backed ledger, the real approval chain) in
// the synthetic world, packages what it produced in the layout the create and resolution verifiers read, and verifies it. Nothing
// here is measured against a provider: the sender, the provider, the keys and the judge are synthetic. The packager below is test
// code; the runtime does not yet write these packages.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
)

const (
	e2eScope  = "scope-a"
	e2eName   = "vcn-main"
	e2eTarget = "create-synthetic|create@scope-a/vcn-main"
	e2eBind   = "sha256:8888888888888888888888888888888888888888888888888888888888888888"
)

func hexOf(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

func js(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

type fakeSender struct {
	answer func() (controlledwrite.SendResult, error)
	// calls counts the sends that reached the provider.
	calls int
}

func (f *fakeSender) Send(_ context.Context, _ controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	f.calls++
	return f.answer()
}

type fakeJudge struct{ err error }

func (j *fakeJudge) Judge(*approval.ResolutionDecision, []byte) error { return j.err }

// world is the synthetic world with a controller that can create and resolve.
type world struct {
	t        *testing.T
	w        *synthetic.World
	a        *realizationrel.Admitted
	raw      []byte
	led      *approvalledger.Ledger
	dir      string
	sc       *synthetic.Scenario
	c        *controlledwrite.Controller
	snd      *fakeSender
	judge    judgeBoth
	tag      int
	pins     m5evidence.CreatePins
	scsRaw   []byte
	absence  []byte
	decRaw   []byte
	apRaw    []byte
	body     []byte
	lastInfo *controlledwrite.CreateInfo
}

// judgeBoth is a judge both the controller and the verifier take.
type judgeBoth interface {
	Judge(*approval.ResolutionDecision, []byte) error
}

func newWorld(t *testing.T) *world { return newWorldJudging(t, &fakeJudge{}) }

func newWorldJudging(t *testing.T, judge judgeBoth) *world {
	t.Helper()
	w := synthetic.NewWorld(t)
	w.MustAdmit(w.BundleJSON(5, nil, -1))
	a, raw, _ := synthetic.PinnedContract(t, synthetic.ContractDoc())
	dir := t.TempDir()
	led, err := approvalledger.Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = led.Close() })
	p := synthetic.NewProvider()
	x := &world{t: t, w: w, a: a, raw: raw, led: led, dir: dir, sc: synthetic.NewScenario(w, p, a), judge: judge}
	x.snd = &fakeSender{answer: func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{InteractionDigest: hexOf([]byte("the host record of the send")), Date: "Sat, 12 Dec 2026 10:30:00 GMT", Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}}
	ct := controlledwrite.CreateTarget{Operation: "create-synthetic", Method: "POST", Path: "/synthetic/things", BindingDigest: e2eBind,
		Scopes: []string{e2eScope}, ScopePath: "opts.scope", NamePath: "opts.name", CorrelationPath: "opts.marker"}
	x.pins = m5evidence.CreatePins{Operation: ct.Operation, Method: ct.Method, Path: ct.Path, BindingDigest: ct.BindingDigest, Scopes: ct.Scopes, ScopePath: ct.ScopePath, NamePath: ct.NamePath, CorrelationPath: ct.CorrelationPath}
	c, err := controlledwrite.New(controlledwrite.Config{Contract: a, Ledger: led, Target: x.sc.Target, CreateTarget: &ct, Judge: x.judge, Sender: x.snd,
		View: w.View, Now: func() time.Time { return w.Now }})
	require.NoError(t, err)
	x.c = c
	return x
}

func (x *world) policy() m5evidence.Policy {
	c := x.pins
	return m5evidence.Policy{PinnedCurrentBundleDigest: x.w.Current.Digest, WriterKeyID: x.w.Writer.ID, PinnedContractDigests: []string{x.a.Digest()},
		Create: &c, Judge: x.judge}
}

// create runs one create through the controller and returns the outcome.
func (x *world) create(name string) *controlledwrite.Outcome {
	t := x.t
	x.tag++
	x.scsRaw = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"opts.scope": map[string]any{"to": e2eScope}, "opts.name": map[string]any{"to": name}, "capacity": map[string]any{"to": 10}}})
	scs, err := realizationrel.ParseSCS(x.scsRaw)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	x.absence = js(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": e2eScope, "logical_target": name})
	dec := map[string]any{"kind": approval.KindCreateDecision, "scope_id": e2eScope, "logical_target": name, "operation": "create-synthetic",
		"binding_digest": e2eBind, "absence_digest": hexOf(x.absence), "scs_digest": scsDigest, "member_contract_digest": x.a.Digest(),
		"derivation_id": realizationrel.DeriveCreateID, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version}
	x.decRaw = synthetic.Bytes(t, dec)
	cd, err := approval.ParseCreateDecision(x.decRaw)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-create-" + string(rune('a'+x.tag)) + "-0123456789"
	x.apRaw = x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
	// the body the host derives: the desired state and the digest of this Approval at the pinned marker path
	pa, err := approval.ParseApproval(x.apRaw)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	marked, err := scs.WithCorrelation(x.pins.CorrelationPath, ad)
	require.NoError(t, err)
	exp, err := realizationrel.DeriveCreate(x.a, marked)
	require.NoError(t, err)
	x.body = exp.CanonicalBytes
	out, info, err := x.c.ExecuteCreate(context.Background(), controlledwrite.CreateInput{DecisionRaw: x.decRaw, ApprovalRaw: x.apRaw, SCSRaw: x.scsRaw,
		Module: controlledwrite.ModuleRequest{Method: "POST", Path: "/synthetic/things", Headers: map[string]string{"content-type": "application/json"}, Body: x.body}})
	require.NoError(t, err)
	x.lastInfo = info
	return out
}

// common is what both packages hold: the trust material and the ledger.
func (x *world) common(files map[string][]byte) {
	t := x.t
	led, err := os.ReadFile(filepath.Join(x.dir, "approvals.ledger"))
	require.NoError(t, err)
	hw, err := os.ReadFile(filepath.Join(x.dir, "approvals.highwater"))
	require.NoError(t, err)
	files["ledger.log"], files["ledger.highwater"] = led, hw
	var hist []any
	for _, h := range x.w.State.History {
		hist = append(hist, map[string]any{"version": h.Version, "digest": h.Digest})
		b, ok := x.w.Store.Lookup(h.Version)
		require.True(t, ok)
		files["bundles/"+itoa(h.Version)+".json"] = b
	}
	files["history.json"] = js(t, map[string]any{"admission_history": hist})
	files["keys.json"] = js(t, map[string]string{x.w.Approver.ID: base64.StdEncoding.EncodeToString(x.w.Approver.SPKI), x.w.Writer.ID: base64.StdEncoding.EncodeToString(x.w.Writer.SPKI)})
}

func itoa(v uint64) string { b, _ := json.Marshal(v); return string(b) }

// proof builds proof.json over the named files, in order.
func proof(t *testing.T, files map[string][]byte, steps [][2]string) []byte {
	link := "CICM5PROOFv0"
	var list []any
	for _, s := range steps {
		d := hexOf(files[s[1]])
		list = append(list, map[string]any{"step": s[0], "digest": d})
		link = hexOf([]byte(link + "\n" + s[0] + "\n" + d))
	}
	return js(t, map[string]any{"kind": "CICM5ProofV0", "steps": list, "head": link})
}

func (x *world) revokesDigest() string {
	list := x.w.Current.Revoked
	if list == nil {
		list = []string{}
	}
	return hexOf(js(x.t, list))
}

// createPackage packages the create the controller just made.
func (x *world) createPackage(out *controlledwrite.Outcome) map[string][]byte {
	t := x.t
	files := map[string][]byte{
		"decision.json": x.decRaw, "approval.json": x.apRaw, "scs.json": x.scsRaw, "contract.json": x.raw, "absence.json": x.absence, "sent_body.bin": x.body,
		"execute_result.json": js(t, map[string]any{"kind": "CICM5ExecuteResultV0", "status": 201, "etag": "etag-c", "opc_request_id": "opc-c", "date": "Sat, 12 Dec 2026 10:30:00 GMT"}),
		"record.json": js(t, map[string]any{"kind": "CICM5CreateRecordV0", "approval_digest": out.Record.ApprovalDigest, "decision_digest": out.Record.DecisionDigest,
			"authorized_at": x.w.Now.UTC().Format(time.RFC3339), "bundle_version": out.Record.BundleVersion, "bundle_digest": out.Record.BundleDigest, "revokes_digest": x.revokesDigest(),
			"member_contract_digest": out.Record.MemberContractDigest, "serializer_id": out.Record.SerializerID, "expected_prr_digest": out.Record.ExpectedPRRDigest,
			"actual_prr_digest": out.Record.ActualPRRDigest, "request_body_sha256": out.Record.RequestBodySHA256, "method": out.Record.Method, "path": out.Record.Path,
			"scope_id": x.lastInfo.ScopeID, "logical_target": x.lastInfo.LogicalTarget, "absence_digest": x.lastInfo.AbsenceDigest}),
		"manifest.json": js(t, map[string]any{"format": m5evidence.CreateFormatID}),
	}
	x.common(files)
	files["proof.json"] = proof(t, files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
	return files
}

func mapFS(files map[string][]byte) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: v}
	}
	return m
}

func refused(t *testing.T, r m5evidence.Result, code string) {
	t.Helper()
	require.False(t, r.Accepted, "expected %s, accepted after %v", code, r.Checks)
	require.Equal(t, code, r.Code, r.Detail)
}

func TestARealCreateIsVerifiedOffline(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	files := x.createPackage(out)
	r := m5evidence.VerifyCreate(mapFS(files), x.policy())
	require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
	assert.Contains(t, r.Checks, "create-gates")
	assert.Contains(t, r.Checks, "derivation")
	// the same package from a directory, with the policy file
	dir := t.TempDir()
	for n, b := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), b, 0o600))
	}
	assert.True(t, m5evidence.VerifyCreateDir(dir, x.policy()).Accepted)
}

func TestACreatePackageIsRefusedWhereItDeparts(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	good := x.createPackage(out)
	mut := func(f func(map[string][]byte, *m5evidence.Policy)) m5evidence.Result {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = v
		}
		pol := x.policy()
		f(files, &pol)
		if _, changed := files["proof.json"]; changed { // keep the proof honest unless the case is about it
			files["proof.json"] = proof(t, files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
		}
		return m5evidence.VerifyCreate(mapFS(files), pol)
	}
	setRec := func(files map[string][]byte, k string, v any) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(files["record.json"], &m))
		m[k] = v
		files["record.json"] = js(t, m)
	}
	cases := map[string]struct {
		f    func(map[string][]byte, *m5evidence.Policy)
		code string
	}{
		"no create pinned":         {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create = nil }, m5evidence.ReasonPolicyIncomplete},
		"an incomplete create pin": {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.NamePath = "" }, m5evidence.ReasonPolicyIncomplete},
		"another operation pinned": {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.Operation = "create-other" }, m5evidence.ReasonCreateTargetMismatch},
		"another binding pinned":   {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.BindingDigest = hexOf([]byte("x")) }, m5evidence.ReasonCreateTargetMismatch},
		"the scope not pinned":     {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.Scopes = []string{"scope-z"} }, m5evidence.ReasonScopeNotAllowed},
		"another scope path":       {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.ScopePath = "opts.name" }, m5evidence.ReasonScopeMismatch},
		"another name path":        {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.NamePath = "opts.scope" }, m5evidence.ReasonLogicalTargetMismatch},
		"another method pinned":    {func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.Method = "PUT" }, m5evidence.ReasonCreateTargetMismatch},
		"contract not pinned": {func(_ map[string][]byte, p *m5evidence.Policy) {
			p.PinnedContractDigests = []string{hexOf([]byte("c"))}
		}, m5evidence.ReasonContractNotPinned},
		"no absence evidence": {func(f map[string][]byte, _ *m5evidence.Policy) { delete(f, "absence.json") }, m5evidence.ReasonEvidenceNotRetained},
		"other absence evidence": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["absence.json"] = js(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": e2eScope, "logical_target": "other"})
		}, m5evidence.ReasonAbsenceMismatch},
		"the record's scope":       {func(f map[string][]byte, _ *m5evidence.Policy) { setRec(f, "scope_id", "scope-z") }, m5evidence.ReasonScopeMismatch},
		"the record's name":        {func(f map[string][]byte, _ *m5evidence.Policy) { setRec(f, "logical_target", "x") }, m5evidence.ReasonLogicalTargetMismatch},
		"the record's path":        {func(f map[string][]byte, _ *m5evidence.Policy) { setRec(f, "path", "/other") }, m5evidence.ReasonCreateTargetMismatch},
		"the record's body digest": {func(f map[string][]byte, _ *m5evidence.Policy) { setRec(f, "request_body_sha256", hexOf([]byte("x"))) }, m5evidence.ReasonBodyBytesMismatch},
		"another body sent": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["sent_body.bin"] = []byte(strings.Replace(string(good["sent_body.bin"]), "10", "11", 1))
		}, m5evidence.ReasonPRRDerivationMismatch},
		"the answer is not a success": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["execute_result.json"] = js(t, map[string]any{"kind": "CICM5ExecuteResultV0", "status": 500, "etag": "etag-c", "opc_request_id": "opc-c", "date": "d"})
		}, m5evidence.ReasonExecutionNotSuccessful},
		"another answer than the ledger's": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["execute_result.json"] = js(t, map[string]any{"kind": "CICM5ExecuteResultV0", "status": 201, "etag": "etag-x", "opc_request_id": "opc-c", "date": "d"})
		}, m5evidence.ReasonChainGap},
		"the Approval is altered": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["approval.json"] = []byte(strings.Replace(string(good["approval.json"]), "nonce-create", "nonce-creatf", 1))
		}, ""},
		"the ledger is truncated": {func(f map[string][]byte, _ *m5evidence.Policy) {
			lines := strings.SplitAfter(string(good["ledger.log"]), "\n")
			f["ledger.log"] = []byte(lines[0])
		}, m5evidence.ReasonLedgerHeadRegressed},
		"a format of another kind": {func(f map[string][]byte, _ *m5evidence.Policy) {
			f["manifest.json"] = js(t, map[string]any{"format": m5evidence.FormatID})
		}, m5evidence.ReasonFormatUnsupported},
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := cases[n]
		r := mut(c.f)
		require.False(t, r.Accepted, n)
		if c.code != "" {
			require.Equal(t, c.code, r.Code, "%s: %s", n, r.Detail)
		}
	}
	// positive control: the unmutated package passes the same helper
	require.True(t, mut(func(map[string][]byte, *m5evidence.Policy) {}).Accepted)
}

// TestAnUpdatePackageIsNotACreatePackage: the two kinds are not read as one another.
func TestACreateIsNotReadWithoutItsLedgerMark(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	files := x.createPackage(out)
	files["ledger.log"] = []byte(strings.Replace(string(files["ledger.log"]), `,"creates":true`, ``, 1))
	// the chain is broken by the edit: refused as a corrupt ledger, never read as an update
	r := m5evidence.VerifyCreate(mapFS(files), x.policy())
	require.False(t, r.Accepted)
	assert.NotEqual(t, "", r.Code)
}

// uncertain leaves an UNCERTAIN create of name.
func (x *world) uncertain(name string) *controlledwrite.Outcome {
	x.snd.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	out := x.create(name)
	require.Equal(x.t, controlledwrite.StateUncertain, out.State)
	return out
}

// resolve resolves the uncertain create with the outcome and evidence and returns the package.
func (x *world) resolve(out *controlledwrite.Outcome, outcome string, evidence []byte) (map[string][]byte, controlledwrite.ResolveInput) {
	t := x.t
	rd := map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": out.Record.ApprovalDigest, "uncertain_decision_digest": out.Record.DecisionDigest,
		"target": e2eTarget, "outcome": outcome, "evidence_digest": hexOf(evidence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version}
	raw := synthetic.Bytes(t, rd)
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	dd, err := d.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-resolve-0123456789ab"
	apRaw := x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
	in := controlledwrite.ResolveInput{DecisionRaw: raw, ApprovalRaw: apRaw, Evidence: evidence}
	require.NoError(t, x.c.Resolve(in))
	ap, err := approval.ParseApproval(apRaw)
	require.NoError(t, err)
	apDigest, err := ap.Payload.Digest()
	require.NoError(t, err)
	files := map[string][]byte{
		"decision.json": raw, "approval.json": apRaw, "evidence.bin": evidence,
		"record.json": js(t, map[string]any{"kind": "CICM5ResolutionRecordV0", "approval_digest": apDigest, "decision_digest": dd, "authorized_at": x.w.Now.UTC().Format(time.RFC3339),
			"bundle_version": x.w.Current.Version, "bundle_digest": x.w.Current.Digest, "revokes_digest": x.revokesDigest()}),
		"manifest.json": js(t, map[string]any{"format": m5evidence.ResolutionFormatID}),
	}
	x.common(files)
	files["proof.json"] = proof(t, files, [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}})
	return files, in
}

func TestARealResolutionIsVerifiedOffline(t *testing.T) {
	for _, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		t.Run(outcome, func(t *testing.T) {
			x := newWorld(t)
			out := x.uncertain(e2eName)
			files, _ := x.resolve(out, outcome, []byte("the provider says: "+outcome))
			r := m5evidence.VerifyResolution(mapFS(files), x.policy())
			require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
			assert.Contains(t, r.Checks, "resolution-gates")
			assert.Contains(t, r.Checks, "ledger")
		})
	}
}

func TestAResolutionPackageIsRefusedWhereItDeparts(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	evidence := []byte("the provider says: NOT_EFFECTED")
	good, _ := x.resolve(out, "NOT_EFFECTED", evidence)
	run := func(f func(map[string][]byte, *m5evidence.Policy)) m5evidence.Result {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = v
		}
		pol := x.policy()
		f(files, &pol)
		return m5evidence.VerifyResolution(mapFS(files), pol)
	}
	reproof := func(files map[string][]byte) {
		files["proof.json"] = proof(t, files, [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}})
	}
	require.True(t, run(func(map[string][]byte, *m5evidence.Policy) {}).Accepted, "positive control")
	refused(t, run(func(_ map[string][]byte, p *m5evidence.Policy) { p.Judge = nil }), m5evidence.ReasonEvidenceNotJudged)
	refused(t, run(func(_ map[string][]byte, p *m5evidence.Policy) {
		p.Judge = &fakeJudge{err: errors.New("the evidence shows no such thing")}
	}), m5evidence.ReasonEvidenceRejected)
	refused(t, run(func(f map[string][]byte, _ *m5evidence.Policy) {
		f["evidence.bin"] = []byte("other evidence")
		reproof(f)
	}), m5evidence.ReasonEvidenceMismatch)
	refused(t, run(func(f map[string][]byte, _ *m5evidence.Policy) { delete(f, "evidence.bin") }), m5evidence.ReasonEvidenceNotRetained)
	refused(t, run(func(_ map[string][]byte, p *m5evidence.Policy) { p.Create.Scopes = []string{"scope-z"} }), m5evidence.ReasonResolutionTargetMismatch)
	refused(t, run(func(_ map[string][]byte, p *m5evidence.Policy) { p.Create = nil }), m5evidence.ReasonResolutionTargetMismatch)
	refused(t, run(func(f map[string][]byte, _ *m5evidence.Policy) {
		f["manifest.json"] = js(t, map[string]any{"format": m5evidence.CreateFormatID})
	}), m5evidence.ReasonFormatUnsupported)
	refused(t, run(func(f map[string][]byte, _ *m5evidence.Policy) { f["ledger.log"] = []byte("") }), "LEDGER_CORRUPT")
	// the update operation, when pinned, makes a resolution of an update target acceptable by the pin alone
	pol := x.policy()
	pol.Create = nil
	pol.UpdateOperation = "create-synthetic"
	assert.True(t, m5evidence.VerifyResolution(mapFS(good), pol).Accepted, "the operation prefix is what pins an update target")
}

// TestAResolutionThatTheLedgerDoesNotHold: the Decision and the ledger must say the same thing.
func TestAResolutionThatTheLedgerDoesNotHold(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	good, _ := x.resolve(out, "NOT_EFFECTED", []byte("nothing there"))
	// the ledger stays; the Decision (re-signed) claims the other outcome, with its own evidence
	ev2 := []byte("the object is there")
	alt, _ := func() (map[string][]byte, controlledwrite.ResolveInput) {
		rd := map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": out.Record.ApprovalDigest, "uncertain_decision_digest": out.Record.DecisionDigest,
			"target": e2eTarget, "outcome": "EFFECTED", "evidence_digest": hexOf(ev2), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version}
		raw := synthetic.Bytes(t, rd)
		d, err := approval.ParseResolutionDecision(raw)
		require.NoError(t, err)
		dd, err := d.Digest()
		require.NoError(t, err)
		x.sc.ApprovalNonce = "nonce-resolve-other-0123456789"
		apRaw := x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
		ap, err := approval.ParseApproval(apRaw)
		require.NoError(t, err)
		apDigest, err := ap.Payload.Digest()
		require.NoError(t, err)
		f := map[string][]byte{}
		for k, v := range good {
			f[k] = v
		}
		f["decision.json"], f["approval.json"], f["evidence.bin"] = raw, apRaw, ev2
		f["record.json"] = js(t, map[string]any{"kind": "CICM5ResolutionRecordV0", "approval_digest": apDigest, "decision_digest": dd, "authorized_at": x.w.Now.UTC().Format(time.RFC3339),
			"bundle_version": x.w.Current.Version, "bundle_digest": x.w.Current.Digest, "revokes_digest": x.revokesDigest()})
		f["proof.json"] = proof(t, f, [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}})
		return f, controlledwrite.ResolveInput{}
	}()
	refused(t, m5evidence.VerifyResolution(mapFS(alt), x.policy()), m5evidence.ReasonChainGap)
}

// rechain edits the ledger lines of a package and rebuilds the hash chain and the high-water mark, so that the edit is a
// ledger that is internally consistent and says something else, not a corrupt one.
func rechain(t *testing.T, files map[string][]byte, edit func(lines []string)) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range files {
		out[k] = v
	}
	lines := strings.Split(strings.TrimSuffix(string(files["ledger.log"]), "\n"), "\n")
	edit(lines)
	prev := "sha256:" + strings.Repeat("0", 64)
	var b strings.Builder
	for i, l := range lines {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		old, _ := m["prev_digest"].(string)
		l = strings.Replace(l, `"prev_digest":"`+old+`"`, `"prev_digest":"`+prev+`"`, 1)
		lines[i] = l
		prev = hexOf([]byte(l))
		b.WriteString(l + "\n")
	}
	out["ledger.log"] = []byte(b.String())
	out["ledger.highwater"] = js(t, map[string]any{"seq": len(lines), "head_digest": prev})
	return out
}

// flipDigest changes one hex digit of the digest member key of the first ledger line containing marker.
func flipDigest(t *testing.T, lines []string, marker, key string) {
	prefix := `"` + key + `":"sha256:`
	for i, l := range lines {
		if strings.Contains(l, marker) && strings.Contains(l, prefix) {
			at := strings.Index(l, prefix) + len(prefix)
			c := "0"
			if l[at] == '0' {
				c = "1"
			}
			lines[i] = l[:at] + c + l[at+1:]
			return
		}
	}
	t.Fatalf("no ledger line with %s and %s", marker, key)
}

func swapIn(t *testing.T, lines []string, containing, from, to string) {
	for i, l := range lines {
		if strings.Contains(l, containing) {
			require.Contains(t, l, from)
			lines[i] = strings.Replace(l, from, to, 1)
			return
		}
	}
	t.Fatalf("no ledger line with %s", containing)
}

// forge re-issues a create package's Decision (and the desired state it names) with a change, honestly re-signed and re-bound in
// the record and the proof; the ledger stays the one of the original create.
func (x *world) forge(good map[string][]byte, decMut, scsMut func(map[string]any)) map[string][]byte {
	t := x.t
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = v
	}
	var scsM, decM, recM map[string]any
	require.NoError(t, json.Unmarshal(good["scs.json"], &scsM))
	if scsMut != nil {
		scsMut(scsM)
	}
	files["scs.json"] = js(t, scsM)
	scs, err := realizationrel.ParseSCS(files["scs.json"])
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(good["decision.json"], &decM))
	decM["scs_digest"] = scsDigest
	if decMut != nil {
		decMut(decM)
	}
	files["decision.json"] = js(t, decM)
	cd, err := approval.ParseCreateDecision(files["decision.json"])
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-forged-0123456789abcd"
	files["approval.json"] = x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
	ap, err := approval.ParseApproval(files["approval.json"])
	require.NoError(t, err)
	apd, err := ap.Payload.Digest()
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(good["record.json"], &recM))
	recM["approval_digest"], recM["decision_digest"] = apd, dd
	if v, ok := decM["absence_digest"].(string); ok {
		recM["absence_digest"] = v
	}
	files["record.json"] = js(t, recM)
	files["proof.json"] = proof(t, files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
	return files
}

func TestACreateThatTheDecisionOrTheLedgerDoesNotBear(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	good := x.createPackage(out)
	pol := x.policy()
	other := hexOf([]byte("another absence"))
	refused(t, m5evidence.VerifyCreate(mapFS(x.forge(good, func(d map[string]any) { d["absence_digest"] = other }, nil)), pol), m5evidence.ReasonAbsenceMismatch)
	refused(t, m5evidence.VerifyCreate(mapFS(x.forge(good, nil, func(s map[string]any) {
		s["changes"].(map[string]any)["opts.scope"] = map[string]any{"from": "scope-old", "to": e2eScope}
	})), pol), m5evidence.ReasonScopeMismatch)
	// a record that claims another absence than the Decision names
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = v
	}
	var rec map[string]any
	require.NoError(t, json.Unmarshal(good["record.json"], &rec))
	rec["absence_digest"] = other
	files["record.json"] = js(t, rec)
	files["proof.json"] = proof(t, files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
	refused(t, m5evidence.VerifyCreate(mapFS(files), pol), m5evidence.ReasonAbsenceMismatch)
	// a ledger that reserved the Approval as an update, not as a create
	upd := rechain(t, good, func(l []string) { swapIn(t, l, `"RESERVED"`, `,"creates":true`, ``) })
	refused(t, m5evidence.VerifyCreate(mapFS(upd), pol), m5evidence.ReasonChainGap)
	// positive control for the helper
	require.True(t, m5evidence.VerifyCreate(mapFS(rechain(t, good, func([]string) {})), pol).Accepted)
}

func TestAResolutionTheLedgerHoldsDifferently(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	good, _ := x.resolve(out, "NOT_EFFECTED", []byte("nothing there"))
	pol := x.policy()
	require.True(t, m5evidence.VerifyResolution(mapFS(rechain(t, good, func([]string) {})), pol).Accepted, "positive control for the helper")
	for name, edit := range map[string]func(l []string){
		"another evidence": func(l []string) {
			flipDigest(t, l, `"RESOLVED"`, "evidence_digest")
		},
		"another resolution digest": func(l []string) {
			flipDigest(t, l, `"RESOLVED"`, "resolution_digest")
		},
		"another resolver": func(l []string) {
			flipDigest(t, l, `"RESOLVED"`, "resolver_approval_digest")
		},
		"another outcome": func(l []string) { swapIn(t, l, `"RESOLVED"`, `"outcome":"NOT_EFFECTED"`, `"outcome":"EFFECTED"`) },
		"another decision on the write": func(l []string) {
			flipDigest(t, l, `"RESERVED"`, "decision_digest")
		},
	} {
		r := m5evidence.VerifyResolution(mapFS(rechain(t, good, edit)), pol)
		require.False(t, r.Accepted, name)
		assert.Equal(t, m5evidence.ReasonChainGap, r.Code, name)
	}
}

// The verifier derives the body with the marker the operator pinned: a package whose body was made for another marker path, or for
// none, is not the create the policy pins, whatever else is intact. (A resolution of format 1 re-derives the same way; its test is
// the one of the package writer.)
func TestTheMarkerPathIsThePolicysNotThePackages(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	files := x.createPackage(out)
	require.True(t, m5evidence.VerifyCreate(mapFS(files), x.policy()).Accepted)
	for name, path := range map[string]string{"no marker pinned": "", "another path": "opts.other"} {
		pol := x.policy()
		c := *pol.Create
		c.CorrelationPath = path
		pol.Create = &c
		r := m5evidence.VerifyCreate(mapFS(files), pol)
		assert.False(t, r.Accepted, name)
	}
}
