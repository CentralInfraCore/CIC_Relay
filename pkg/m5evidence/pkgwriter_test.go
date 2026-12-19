package m5evidence_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// material is what the operator's runtime holds beside the writes of the world.
func (x *world) material() pkgwriter.Material {
	var hist []pkgwriter.Bundle
	for _, h := range x.w.State.History {
		b, ok := x.w.Store.Lookup(h.Version)
		require.True(x.t, ok)
		hist = append(hist, pkgwriter.Bundle{Version: h.Version, Digest: h.Digest, Bytes: b})
	}
	return pkgwriter.Material{LedgerDir: x.dir, History: hist, Revoked: x.w.Current.Revoked,
		Keys:         map[string][]byte{x.w.Approver.ID: x.w.Approver.SPKI, x.w.Writer.ID: x.w.Writer.SPKI},
		AuthorizedAt: x.w.Now, SignedAt: x.w.Now}
}

func (x *world) createMaterial() pkgwriter.Create {
	return pkgwriter.Create{Input: controlledwrite.CreateInput{DecisionRaw: x.decRaw, ApprovalRaw: x.apRaw, SCSRaw: x.scsRaw}, Info: x.lastInfo,
		Contract: x.raw, Absence: x.absence, Sent: x.body}
}

func (x *world) createVerifier() pkgwriter.Verifier {
	return func(f fs.FS) m5evidence.Result { return m5evidence.VerifyCreate(f, x.policy()) }
}

func TestARuntimeCreatePackageVerifiesAndNamesTheInteraction(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	dir := filepath.Join(t.TempDir(), "pkg", "create-1")
	require.NoError(t, pkgwriter.WriteCreate(dir, out, x.createMaterial(), x.material(), x.createVerifier()))
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(dir), x.policy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	require.NotEmpty(t, out.Record.InteractionDigest, "the create path carries the digest too")
	assert.Equal(t, out.Record.InteractionDigest, f.InteractionDigest)
	assert.Equal(t, out.Record.ApprovalDigest, f.Approval)
	// the same bytes the second time: a package can be written again from the same material
	again := filepath.Join(t.TempDir(), "again")
	require.NoError(t, pkgwriter.WriteCreate(again, out, x.createMaterial(), x.material(), nil))
	a, _ := os.ReadFile(filepath.Join(dir, "record.json"))
	b, _ := os.ReadFile(filepath.Join(again, "record.json"))
	assert.Equal(t, a, b)
}

func TestARuntimeResolutionPackageVerifies(t *testing.T) {
	x := newWorld(t) // a lax judge: this test is about the package, the judge has its own
	out := x.uncertain(e2eName)
	_, in := x.resolve(out, "EFFECTED", []byte("the provider says: EFFECTED"))
	dir := filepath.Join(t.TempDir(), "res")
	verify := func(f fs.FS) m5evidence.Result { return m5evidence.VerifyResolution(f, x.policy()) }
	require.NoError(t, pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in}, x.material(), verify))
	res, f := m5evidence.VerifyFacts(m5evidence.KindResolution, os.DirFS(dir), x.policy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, out.Record.ApprovalDigest, f.ResolvesApproval)
}

// TestAFailedPackageNeverRepeatsTheWrite: the provider write succeeded and kept the evidence fails; the write is final in the ledger,
// the Approval is consumed, and no path of the writer reaches the sender.
func TestAFailedPackageNeverRepeatsTheWrite(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	require.Equal(t, 1, x.snd.calls)
	parent := t.TempDir()
	dir := filepath.Join(parent, "create-1")
	m, c := x.material(), x.createMaterial()

	// the package directory is already there
	require.NoError(t, os.Mkdir(dir, 0o700))
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, out, c, m, nil), pkgwriter.ErrExists)
	require.NoError(t, os.Remove(dir))
	// the ledger of the material is unreadable
	bad := m
	bad.LedgerDir = filepath.Join(parent, "nowhere")
	assert.Error(t, pkgwriter.WriteCreate(dir, out, c, bad, nil))
	// the finished package does not verify: nothing is published, nothing is left beside it
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, out, c, m, func(fs.FS) m5evidence.Result { return m5evidence.Result{Code: "NO"} }), pkgwriter.ErrNotVerified)
	// the material is wrong: the sent bytes, the date, the interaction, an outcome that is not a completion
	wrong := c
	wrong.Sent = []byte("{}")
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, out, wrong, m, nil), pkgwriter.ErrBodyMismatch)
	noDate, noInt := *out, *out
	noDate.Record.ResponseDate, noInt.Record.InteractionDigest = "", ""
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, &noDate, c, m, nil), pkgwriter.ErrNoDate)
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, &noInt, c, m, nil), pkgwriter.ErrNoInteraction)
	assert.ErrorIs(t, pkgwriter.WriteCreate(dir, &controlledwrite.Outcome{State: controlledwrite.StateUncertain}, c, m, nil), pkgwriter.ErrNotCompleted)
	assert.ErrorIs(t, pkgwriter.WriteUpdate(dir, nil, pkgwriter.Update{}, m, nil), pkgwriter.ErrNotCompleted)
	assert.ErrorIs(t, pkgwriter.WriteUpdate(dir, &noInt, pkgwriter.Update{}, m, nil), pkgwriter.ErrNoInteraction)
	assert.ErrorIs(t, pkgwriter.WriteUpdate(dir, out, pkgwriter.Update{Sent: []byte("x")}, m, nil), pkgwriter.ErrBodyMismatch)

	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	assert.Empty(t, entries, "a failed write leaves neither a package nor a half-written one")

	// the write itself stays what it was: completed, once, and its Approval cannot be used again
	st, _ := x.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateCompleted, st)
	assert.Equal(t, 1, x.snd.calls)
	_, _, err = x.c.ExecuteCreate(context.Background(), controlledwrite.CreateInput{DecisionRaw: x.decRaw, ApprovalRaw: x.apRaw, SCSRaw: x.scsRaw,
		Module: controlledwrite.ModuleRequest{Method: "POST", Path: "/synthetic/things", Headers: map[string]string{"content-type": "application/json"}, Body: x.body}})
	require.Error(t, err, "the consumed Approval is refused")
	assert.Equal(t, 1, x.snd.calls, "no second send reached the provider")
	// and the package can still be written afterwards, from the same material
	require.NoError(t, pkgwriter.WriteCreate(dir, out, c, m, x.createVerifier()))
}

func TestARuntimeUpdatePackageVerifiesAndNamesTheInteraction(t *testing.T) {
	x := newWorld(t)
	x.sc.SignDecision()
	out, err := x.c.Execute(context.Background(), x.sc.Input)
	require.NoError(t, err)
	require.True(t, out.Succeeded(), "%+v", out)
	obs := func(etag string, observed map[string]any) []byte {
		return js(t, map[string]any{"kind": "CICObservationEvidenceV0", "etag": etag, "observed": observed})
	}
	var before map[string]any
	require.NoError(t, json.Unmarshal(x.sc.Input.ObservedRaw, &before))
	after := map[string]any{}
	for k, v := range before {
		after[k] = v
	}
	for k, c := range x.sc.SCS["changes"].(map[string]any) {
		after[k] = c.(map[string]any)["to"]
	}
	scs, err := realizationrel.ParseSCS(x.sc.Input.SCSRaw)
	require.NoError(t, err)
	o1, err := realizationrel.ParseObserved(x.sc.Input.ObservedRaw)
	require.NoError(t, err)
	exp, err := realizationrel.Derive(x.a, o1, scs)
	require.NoError(t, err)
	u := pkgwriter.Update{Decision: x.sc.Input.DecisionRaw, Approval: x.sc.Input.ApprovalRaw, SCS: x.sc.Input.SCSRaw, Contract: x.raw,
		Observe1: obs(out.Record.IfMatch, before), Observe2: obs("etag-after", after), Sent: exp.CanonicalBytes}
	pol := x.policy()
	pol.UpdateOperation = x.sc.Target.Operation
	verify := func(f fs.FS) m5evidence.Result { return m5evidence.Verify(f, pol) }
	dir := filepath.Join(t.TempDir(), "update-1")
	require.NoError(t, pkgwriter.WriteUpdate(dir, out, u, x.material(), verify))
	res, f := m5evidence.VerifyFacts(m5evidence.KindUpdate, os.DirFS(dir), pol)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, out.Record.InteractionDigest, f.InteractionDigest)
}

// theJudge is the judge of the world's create: the pinned list read and the marker the create puts into the object.
var theJudge = resolutionjudge.Judge{Operation: "create-synthetic", NameField: "display-name", CorrelationField: "cic-approval", ReadOperation: "list-things",
	ReadPath: "/synthetic/things", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"}

// observation is the evidence a resolution of the world's create rests on: the host's record of one list read of the scope, the headers
// document it digests (the paging header observed and absent) and the response body.
func observation(items string) []byte {
	body := []byte(items)
	bd := hexOf(body)
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &bd)
	q, hd, status := hexOf([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": e2eScope, "displayName": e2eName}))), hexOf(hdoc), 200
	rec := hostsign.Record{InteractionID: "i-read", Decision: "allowed", Method: "GET", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		ResponseBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list-things", ResourceID: "r", BindingDigest: hexOf([]byte("b"))}}
	b, err := resolutionjudge.Assemble(e2eScope, e2eName, rec, hdoc, body)
	if err != nil {
		panic(err)
	}
	return b
}

// tryResolve presents evidence for the outcome to the controller and returns its answer, without requiring success.
func (x *world) tryResolve(out *controlledwrite.Outcome, outcome string, evidence []byte) error {
	rd := map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": out.Record.ApprovalDigest, "uncertain_decision_digest": out.Record.DecisionDigest,
		"target": e2eTarget, "outcome": outcome, "evidence_digest": hexOf(evidence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version}
	raw := synthetic.Bytes(x.t, rd)
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(x.t, err)
	dd, err := d.Digest()
	require.NoError(x.t, err)
	x.sc.ApprovalNonce = "nonce-resolve-" + outcome + "-0123"
	return x.c.Resolve(controlledwrite.ResolveInput{DecisionRaw: raw, ApprovalRaw: x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID), Evidence: evidence})
}

// TestTheJudgeSeparatesThePresentFromTheCause: the same judge is the controller's and the verifier's. A listing shows what is there now;
// only an object that carries the marker of the uncertain create is its effect, and absence never closes the request.
func TestTheJudgeSeparatesThePresentFromTheCause(t *testing.T) {
	j := theJudge
	x := newWorldJudging(t, j)
	out := x.uncertain(e2eName)
	uncertain := func() {
		st, _ := x.led.State(out.Record.ApprovalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, "the write stays uncertain")
	}
	// an object of the name without the marker, or with another's: present, not shown to be this create's
	require.Error(t, x.tryResolve(out, "EFFECTED", observation(`[{"display-name":"vcn-main"}]`)))
	uncertain()
	require.Error(t, x.tryResolve(out, "EFFECTED", observation(`[{"display-name":"vcn-main","cic-approval":"sha256:`+strings.Repeat("cd", 32)+`"}]`)))
	uncertain()
	// absence is the present too: it does not close the request
	require.Error(t, x.tryResolve(out, "NOT_EFFECTED", observation(`[]`)))
	uncertain()
	// the object that carries this create's marker is its effect, in the run and in the audit
	files, _ := x.resolve(out, "EFFECTED", observation(`[{"display-name":"vcn-main","cic-approval":"`+out.Record.ApprovalDigest+`"}]`))
	res := m5evidence.VerifyResolution(mapFS(files), x.policy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	// the audit refuses, on its own, what the run would have refused: a package a lax controller resolved on unmarked evidence
	lax := newWorld(t)
	laxOut := lax.uncertain(e2eName)
	laxFiles, _ := lax.resolve(laxOut, "EFFECTED", observation(`[{"display-name":"vcn-main"}]`))
	strict := lax.policy()
	strict.Judge = j
	refused(t, m5evidence.VerifyResolution(mapFS(laxFiles), strict), m5evidence.ReasonEvidenceRejected)
}
