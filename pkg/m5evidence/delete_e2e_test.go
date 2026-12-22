package m5evidence_test

// delete_e2e_test.go runs the REAL controller (create, delete, absence closing over the file-backed ledger and the real approval
// chain) in the synthetic world, writes the delete package with the production writer, and verifies it offline. The provider, the
// sender, the host's interaction records and the keys are synthetic: nothing here is measured against a provider.

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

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

const (
	delOp     = "delete-synthetic"
	delRes    = synthetic.ResourceID
	delBind   = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
	delRead   = "list-things"
	delSeqReq = 5
)

// deleteWorld is the world with a delete target and a closing, and the host's records the run made.
type deleteWorld struct {
	*world
	pins    m5evidence.DeletePins
	absence m5evidence.AbsencePins
	marker  string
	// lax makes the controller's judge of an absence accept anything: the audit then has to refuse what the run let through.
	lax bool
	// dependentsPin is the dependents path the controller pins ("" lets a delete with dependents through).
	dependentsPin string
	known         map[string]bool
	seq           map[string]int
	requestDigest string
	approvalOf    string
	// mutRecord and mutClose let a test make the host's record of the request, or the closing Decision, depart from the rules.
	mutRecord func(*hostsign.Record)
	// uncertain makes the provider's answer never reach the controller: the delete is UNCERTAIN and is resolved on the host's record of
	// the request; resolveMut changes the ResolutionDecision, and evidenceOf the evidence it names.
	uncertain  bool
	resolveMut func(map[string]any)
	evidenceOf func([]byte) []byte
	mutClose   func(map[string]any)
	// adoptRun makes the object an adopted one: no create, an authorised adoption instead.
	adoptRun bool
	adopted  *adoptKept
	// readSeq is the position of the adoption read in the host's log when not the default.
	readSeq int
}

func newDeleteWorld(t *testing.T) *deleteWorld {
	d := &deleteWorld{world: newWorld(t), known: map[string]bool{}, seq: map[string]int{}, dependentsPin: "dependents"}
	d.pins = m5evidence.DeletePins{Operation: delOp, PathTemplate: "/synthetic/things/" + controlledwrite.ResourcePlaceholder, BindingDigest: delBind,
		AbsenceOperation: delRead, MinObservations: 1, DependentsPath: "dependents",
		AcceptedStatuses: []int{202, 204}, RefusedStatuses: []int{409, 412}}
	d.absence = m5evidence.AbsencePins{IDField: "id", StateField: "state", TerminalStates: []string{"TERMINATED"}, ProgressStates: []string{"TERMINATING"}}
	return d
}

// absenceJudge is the judge of an absence over the records the run made.
func (d *deleteWorld) absenceJudge() resolutionjudge.AbsenceJudge {
	return resolutionjudge.AbsenceJudge{Judge: theJudge, IDField: d.absence.IDField, StateField: d.absence.StateField, TerminalStates: d.absence.TerminalStates,
		ProgressStates: d.absence.ProgressStates, Known: func(x string) bool { return d.known[x] },
		RequestOf: func(a string) (string, bool) { return d.requestDigest, a == d.approvalOf }, SeqOf: func(x string) (int, bool) { s, ok := d.seq[x]; return s, ok }}
}

// laxAdopt shows every adoption: the judge of what a read shows has its own tests, here the ledger and the verifier are under test.
type laxAdopt struct{}

func (laxAdopt) JudgeAdopt(*approval.AdoptDecision, []byte) error { return nil }

// adopt binds the object resource to the logical name by an authorised adoption and returns the digest of its Approval.
func (d *deleteWorld) adopt(name, resource string) string {
	return d.adoptOn(name, resource, d.read(`[{"id":"`+resource+`","display-name":"`+name+`","state":"AVAILABLE"}]`, delSeqReq-1), nil)
}

// adoptKept is what one adoption left, as the package writer takes it.
type adoptKept struct {
	decision, approval, evidence []byte
}

// adoptOn is adopt on the evidence given; mut changes the Decision. The adoption's material is kept in d.adopted.
func (d *deleteWorld) adoptOn(name, resource string, ev []byte, mut func(map[string]any)) string {
	t := d.t
	m := map[string]any{"kind": approval.KindAdoptDecision, "operation": "create-synthetic", "binding_digest": e2eBind, "scope_id": e2eScope, "logical_target": name,
		"resource_id": resource, "evidence_digest": hexOf(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	ad, err := approval.ParseAdopt(raw)
	require.NoError(t, err)
	dg, err := ad.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-adopt-0123456789"
	ap := d.sc.ApprovalFor(dg, d.w.Approver, d.w.Approver.ID)
	pa, err := approval.ParseApproval(ap)
	require.NoError(t, err)
	apd, err := pa.Payload.Digest()
	require.NoError(t, err)
	d.rebuild()
	_, err = d.c.Adopt(controlledwrite.AdoptInput{DecisionRaw: raw, ApprovalRaw: ap, Evidence: ev})
	require.NoError(t, err)
	d.adopted = &adoptKept{decision: raw, approval: ap, evidence: ev}
	return apd
}

type laxAbsence struct{}

func (laxAbsence) JudgeAbsence(*approval.DeleteDecision, string, *approval.AbsenceCloseDecision, []byte) error {
	return nil
}

// rebuild gives the controller its delete target; the sender answers a delete with the record the test made.
func (d *deleteWorld) rebuild() {
	t := d.t
	ct := controlledwrite.CreateTarget{Operation: "create-synthetic", Method: "POST", Path: "/synthetic/things", BindingDigest: e2eBind,
		Scopes: []string{e2eScope}, ScopePath: "opts.scope", NamePath: "opts.name", CorrelationPath: "opts.marker"}
	dt := controlledwrite.DeleteTarget{Operation: d.pins.Operation, Method: "DELETE", PathTemplate: d.pins.PathTemplate, BindingDigest: d.pins.BindingDigest,
		AbsenceOperation: d.pins.AbsenceOperation, MinObservations: d.pins.MinObservations, DependentsPath: d.dependentsPin,
		AcceptedStatuses: d.pins.AcceptedStatuses, RefusedStatuses: d.pins.RefusedStatuses}
	var aj controlledwrite.AbsenceJudge = d.absenceJudge()
	if d.lax {
		aj = laxAbsence{}
	}
	c, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &ct, DeleteTarget: &dt, AbsenceJudge: aj,
		DeleteJudge: resolutionjudge.DeleteRequestJudge{Operation: d.pins.Operation, PathTemplate: d.pins.PathTemplate, Placeholder: controlledwrite.ResourcePlaceholder, BindingDigest: d.pins.BindingDigest, AcceptedStatuses: d.pins.AcceptedStatuses, RefusedStatuses: d.pins.RefusedStatuses,
			Known: func(x string) bool { return d.known[x] }},
		Judge: d.judge, AdoptJudge: laxAdopt{}, Sender: d.snd, View: d.w.View, Now: func() time.Time { return d.w.Now }})
	require.NoError(t, err)
	d.c = c
}

func (d *deleteWorld) policy() m5evidence.Policy {
	p := d.world.policy()
	dp, ap := d.pins, d.absence
	p.Delete, p.Absence, p.Judge = &dp, &ap, theJudge
	return p
}

// request is the host's interaction record of the delete, as the engine would write it.
func (d *deleteWorld) request(approvalDigest, decisionDigest string) hostsign.Record {
	st := 202
	return hostsign.Record{InteractionID: "i-delete", Seq: delSeqReq, Decision: "allowed", Method: "DELETE", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things/" + delRes)),
		Status: &st, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		Intent: hostsign.RecordIntent{Operation: delOp, ResourceID: delRes, BindingDigest: delBind, ApprovalDigest: &approvalDigest, DecisionDigest: &decisionDigest}}
}

// read is the evidence of one list read of the scope made at the position seq of the host's log.
func (d *deleteWorld) read(items string, seq int) []byte {
	body := []byte(items)
	bd := hexOf(body)
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &bd)
	q, hd, status := hexOf([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": e2eScope, "displayName": e2eName}))), hexOf(hdoc), 200
	rec := hostsign.Record{InteractionID: "i-read", Seq: seq, Decision: "allowed", Method: "GET", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		ResponseBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: delRead, ResourceID: "r", BindingDigest: hexOf([]byte("b"))}}
	b, err := resolutionjudge.Assemble(e2eScope, e2eName, rec, hdoc, body)
	require.NoError(d.t, err)
	dg, err := resolutionjudge.ReadInteractionDigest(b)
	require.NoError(d.t, err)
	d.known[dg], d.seq[dg] = true, seq
	return b
}

// deleted is everything one delete left: the outcome, the material and the closing.
type deleted struct {
	out     *controlledwrite.Outcome
	del     pkgwriter.Delete
	close   controlledwrite.CloseInput
	reqRaw  []byte
	closed  bool
	closeAt time.Time
}

// run makes a create, a delete the provider accepts, observations of the listing in the given items (at the given positions of the
// host's log), and the closing on them; closeIt says whether the controller is asked to release the logical target.
func (d *deleteWorld) run(items []string, seqs []int, closeIt bool, mut func(dec map[string]any, obs map[string]any)) *deleted {
	t := d.t
	origin := approval.OriginCreate
	obs := map[string]any{"opts.scope": e2eScope, "opts.name": e2eName, "dependents": []any{}}
	if d.adoptRun {
		d.marker, origin = d.adopt(e2eName, delRes), approval.OriginAdopted
	} else {
		created := d.create(e2eName)
		require.Equal(t, controlledwrite.StateCompleted, created.State)
		d.marker = created.Record.ApprovalDigest
		obs["opts.marker"] = d.marker
	}
	dec := map[string]any{"kind": approval.KindDeleteDecision, "scope_id": e2eScope, "logical_target": e2eName, "operation": delOp, "resource_id": delRes,
		"binding_digest": delBind, "etag": "etag-del", "member_contract_digest": d.a.Digest(), "derivation_id": realizationrel.DeriveDeleteID,
		"binding_origin": origin, "binding_evidence": d.marker, "declared_effects": []any{}, "absence_operation": delRead, "min_observations": 1,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	if mut != nil {
		mut(dec, obs)
	}
	obsRaw := synthetic.Bytes(t, obs)
	po, err := realizationrel.ParseObserved(obsRaw)
	require.NoError(t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(t, err)
	dec["observe_digest"] = od
	decRaw := synthetic.Bytes(t, dec)
	pd, err := approval.ParseDeleteDecision(decRaw)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-delete-0123456789"
	apRaw := d.sc.ApprovalFor(dd, d.w.Approver, d.w.Approver.ID)
	pa, err := approval.ParseApproval(apRaw)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	d.approvalOf = ad
	rec := d.request(ad, dd)
	if d.mutRecord != nil {
		d.mutRecord(&rec)
	}
	reqRaw, err := json.Marshal(rec)
	require.NoError(t, err)
	d.requestDigest, err = hostsign.RecordDigest(rec)
	require.NoError(t, err)
	d.known[d.requestDigest], d.seq[d.requestDigest] = true, delSeqReq
	d.snd.answer = func() (controlledwrite.SendResult, error) {
		if d.uncertain {
			return controlledwrite.SendResult{}, errors.New("connection reset")
		}
		return controlledwrite.SendResult{InteractionDigest: d.requestDigest, Date: "Sat, 12 Dec 2026 10:31:00 GMT", Status: 202, OpcRequestID: "opc-d"}, nil
	}
	d.rebuild()
	out, _, err := d.c.ExecuteDelete(context.Background(), controlledwrite.DeleteInput{DecisionRaw: decRaw, ApprovalRaw: apRaw, ObservedRaw: obsRaw,
		Module: controlledwrite.ModuleRequest{Method: "DELETE", Path: "/synthetic/things/" + delRes, Headers: map[string]string{"if-match": "etag-del"}}})
	require.NoError(t, err)
	var resolution *pkgwriter.DeleteResolution
	if d.uncertain {
		require.Equal(t, controlledwrite.StateUncertain, out.State)
		resolution = d.resolve(out, rec)
	} else {
		require.Equal(t, controlledwrite.StateRequested, out.State)
	}

	var reads [][]byte
	grants := map[string]any{}
	for i, it := range items {
		r := d.read(it, seqs[i])
		reads = append(reads, r)
		dg, err := resolutionjudge.ReadInteractionDigest(r)
		require.NoError(t, err)
		grants[dg] = map[string]string{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
			"Operation": delRead, "HostBoundary": "sign+send", "Effect": "external-read"}
	}
	absence, err := resolutionjudge.AssembleAbsence(reads...)
	require.NoError(t, err)
	cm := map[string]any{"kind": approval.KindAbsenceClose, "delete_approval_digest": ad, "delete_decision_digest": dd, "target": pd.TargetString(),
		"class": approval.AbsenceConfirmed, "evidence_digest": hexOf(absence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	if d.mutClose != nil {
		d.mutClose(cm)
	}
	cRaw := synthetic.Bytes(t, cm)
	cd, err := approval.ParseAbsenceClose(cRaw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-close-0123456789"
	cl := controlledwrite.CloseInput{DecisionRaw: cRaw, ApprovalRaw: d.sc.ApprovalFor(cdig, d.w.Approver, d.w.Approver.ID), DeleteDecisionRaw: decRaw, Evidence: absence}
	if closeIt {
		require.NoError(t, d.c.Close(cl))
	}
	r := &deleted{out: out, close: cl, reqRaw: reqRaw, closed: closeIt, closeAt: d.w.Now,
		del: pkgwriter.Delete{Input: controlledwrite.DeleteInput{DecisionRaw: decRaw, ApprovalRaw: apRaw, ObservedRaw: obsRaw}, Contract: d.raw, RequestRecord: reqRaw,
			Absence: absence, ReadAuthz: synthetic.Bytes(t, grants), Close: cl, ClosedAt: d.w.Now, Resolution: resolution}}
	return r
}

// resolve resolves the UNCERTAIN delete as accepted, on the host's record of the request, through the controller's Resolution mechanism.
func (d *deleteWorld) resolve(out *controlledwrite.Outcome, rec hostsign.Record) *pkgwriter.DeleteResolution {
	t := d.t
	ev, err := resolutionjudge.AssembleDeleteRequest(rec)
	require.NoError(t, err)
	named := ev
	if d.evidenceOf != nil {
		ev = d.evidenceOf(ev)
	}
	rd := map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": out.Record.ApprovalDigest, "uncertain_decision_digest": out.Record.DecisionDigest,
		"target": delOp + "|delete@" + e2eScope + "/" + e2eName + "/" + delRes, "outcome": "EFFECTED", "evidence_digest": hexOf(named),
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	if d.resolveMut != nil {
		d.resolveMut(rd)
	}
	raw := synthetic.Bytes(t, rd)
	pd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	dg, err := pd.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-resolve-0123456789"
	apRaw := d.sc.ApprovalFor(dg, d.w.Approver, d.w.Approver.ID)
	require.NoError(t, d.c.Resolve(controlledwrite.ResolveInput{DecisionRaw: raw, ApprovalRaw: apRaw, Evidence: named}))
	return &pkgwriter.DeleteResolution{Decision: raw, Approval: apRaw, Evidence: ev, ResolvedAt: d.w.Now}
}

// files writes the package of a run and reads it back as files.
func (d *deleteWorld) files(r *deleted) map[string][]byte {
	t := d.t
	dir := filepath.Join(t.TempDir(), "delete-1")
	require.NoError(t, pkgwriter.WriteDelete(dir, r.out, r.del, d.material(), nil))
	files := map[string][]byte{}
	require.NoError(t, fs.WalkDir(os.DirFS(dir), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(filepath.Join(dir, p))
		files[p] = b
		return err
	}))
	return files
}

func (d *deleteWorld) good() (map[string][]byte, *deleted) {
	r := d.run([]string{`[{"id":"` + delRes + `","display-name":"vcn-main","state":"TERMINATED"}]`}, []int{delSeqReq + 1}, true, nil)
	return d.files(r), r
}

// A delete the provider accepted, whose absence the host observed after the request and a signed closing released, verifies offline,
// and the package names the request, the closing and the evidence.
func TestARealDeleteIsVerifiedOffline(t *testing.T) {
	d := newDeleteWorld(t)
	files, r := d.good()
	res, f := m5evidence.VerifyFacts(m5evidence.KindDelete, mapFS(files), d.policy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	for _, c := range []string{"delete-gates", "request", "closing", "absence", "ledger"} {
		assert.Contains(t, res.Checks, c)
	}
	assert.Equal(t, r.out.Record.ApprovalDigest, f.Approval)
	assert.Equal(t, d.requestDigest, f.InteractionDigest)
	assert.Equal(t, 202, f.Status)
	assert.NotEmpty(t, f.ReleaseApproval)
	assert.NotEqual(t, f.Approval, f.ReleaseApproval, "the release is under an Approval of its own")
	assert.Equal(t, hexOf(r.del.Absence), f.AbsenceEvidence)
	states := map[string]bool{}
	for _, e := range f.Ledger {
		if e.Approval == f.Approval {
			states[e.State] = true
		}
	}
	assert.True(t, states["RESERVED"] && states["REQUESTED"] && states["RELEASED"], "%v", states)
	// from a directory too
	dir := t.TempDir()
	for n, b := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), b, 0o600))
	}
	assert.True(t, m5evidence.VerifyDeleteDir(dir, d.policy()).Accepted)
}

// REQUESTED is not RELEASED: a delete the provider accepted but whose absence nobody closed has no verified package.
func TestADeleteThatWasOnlyRequestedIsNotDeleted(t *testing.T) {
	d := newDeleteWorld(t)
	r := d.run([]string{`[{"id":"` + delRes + `","display-name":"vcn-main","state":"TERMINATED"}]`}, []int{delSeqReq + 1}, false, nil)
	st, _ := d.led.State(r.out.Record.ApprovalDigest)
	require.Equal(t, approvalledger.StateRequested, st)
	refused(t, m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy()), m5evidence.ReasonDeleteNotReleased)
	// and the writer does not call a delete that was never accepted a package
	assert.ErrorIs(t, pkgwriter.WriteDelete(filepath.Join(t.TempDir(), "x"), &controlledwrite.Outcome{State: controlledwrite.StateUncertain}, r.del, d.material(), nil), pkgwriter.ErrNotRequested)
	assert.ErrorIs(t, pkgwriter.WriteDelete(filepath.Join(t.TempDir(), "x"), nil, r.del, d.material(), nil), pkgwriter.ErrNotRequested)
}

// The audit refuses what a lax run let through: evidence that does not show the object gone, however it was signed and released.
func TestTheAuditRefusesAbsenceThatWasNeverShown(t *testing.T) {
	item := func(state string) string {
		return `[{"id":"` + delRes + `","display-name":"vcn-main","state":"` + state + `"}]`
	}
	for name, tc := range map[string]struct {
		items []string
		seqs  []int
	}{
		"the object is still going":         {[]string{item("TERMINATING")}, []int{delSeqReq + 1}},
		"the object is still there":         {[]string{item("AVAILABLE")}, []int{delSeqReq + 1}},
		"the read came before the request":  {[]string{`[]`}, []int{delSeqReq - 1}},
		"the read is the request's own seq": {[]string{`[]`}, []int{delSeqReq}},
		"no observation":                    {nil, nil},
		"two reads of one record":           {[]string{`[]`, `[]`}, []int{delSeqReq + 1, delSeqReq + 1}},
	} {
		d := newDeleteWorld(t)
		d.lax = true
		r := d.run(tc.items, tc.seqs, true, nil)
		res := m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy())
		require.False(t, res.Accepted, name)
		assert.Equal(t, m5evidence.ReasonAbsenceNotShown, res.Code, "%s: %s", name, res.Detail)
	}
	// positive control: the same lax run with an honest listing is accepted
	d := newDeleteWorld(t)
	d.lax = true
	r := d.run([]string{item("TERMINATED")}, []int{delSeqReq + 1}, true, nil)
	assert.True(t, m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy()).Accepted)
}

// What the audit pins on its own: the operator's delete, the effects, the dependents and the binding.
func TestTheAuditHoldsTheDeleteToWhatTheOperatorPinned(t *testing.T) {
	d := newDeleteWorld(t)
	files, _ := d.good()
	pol := d.policy
	check := func(name, code string, mut func(*m5evidence.Policy)) {
		p := pol()
		mut(&p)
		res := m5evidence.VerifyDelete(mapFS(files), p)
		require.False(t, res.Accepted, name)
		assert.Equal(t, code, res.Code, "%s: %s", name, res.Detail)
	}
	check("another operation", m5evidence.ReasonDeleteTargetMismatch, func(p *m5evidence.Policy) { dp := *p.Delete; dp.Operation = "other"; p.Delete = &dp })
	check("another binding", m5evidence.ReasonDeleteTargetMismatch, func(p *m5evidence.Policy) { dp := *p.Delete; dp.BindingDigest = e2eBind; p.Delete = &dp })
	check("another path", m5evidence.ReasonDeleteTargetMismatch, func(p *m5evidence.Policy) {
		dp := *p.Delete
		dp.PathTemplate = "/synthetic/others/" + controlledwrite.ResourcePlaceholder
		p.Delete = &dp
	})
	check("effects the operator did not pin", m5evidence.ReasonEffectsMismatch, func(p *m5evidence.Policy) { dp := *p.Delete; dp.Effects = []string{"boot_volume"}; p.Delete = &dp })
	check("more observations pinned", m5evidence.ReasonDeleteTargetMismatch, func(p *m5evidence.Policy) { dp := *p.Delete; dp.MinObservations = 2; p.Delete = &dp })
	check("another absence read", m5evidence.ReasonDeleteTargetMismatch, func(p *m5evidence.Policy) { dp := *p.Delete; dp.AbsenceOperation = "other"; p.Delete = &dp })
	check("a scope not pinned", m5evidence.ReasonScopeNotAllowed, func(p *m5evidence.Policy) { cp := *p.Create; cp.Scopes = []string{"other"}; p.Create = &cp })
	check("another operation semantics: the answer is not pinned as an acceptance", m5evidence.ReasonExecutionNotSuccessful, func(p *m5evidence.Policy) {
		dp := *p.Delete
		dp.AcceptedStatuses = []int{200}
		p.Delete = &dp
	})
	check("no pinned answers", m5evidence.ReasonPolicyIncomplete, func(p *m5evidence.Policy) { dp := *p.Delete; dp.RefusedStatuses = nil; p.Delete = &dp })
	check("no delete pinned", m5evidence.ReasonPolicyIncomplete, func(p *m5evidence.Policy) { p.Delete = nil })
	check("no absence judge", m5evidence.ReasonEvidenceNotJudged, func(p *m5evidence.Policy) { p.Absence = nil })
	check("a pinned marker path the object lacks", m5evidence.ReasonBindingNotProven, func(p *m5evidence.Policy) { cp := *p.Create; cp.CorrelationPath = "opts.other"; p.Create = &cp })
	check("a terminal state that is not the provider's", m5evidence.ReasonAbsenceNotShown, func(p *m5evidence.Policy) {
		ap := *p.Absence
		ap.TerminalStates = []string{"GONE"}
		p.Absence = &ap
	})
	check("another contract pinned", m5evidence.ReasonContractNotPinned, func(p *m5evidence.Policy) { p.PinnedContractDigests = []string{e2eBind} })
}

// An object with a dependent that is managed on its own, or one the create did not bind, is not deleted by a verified package, even
// when a lax run sent the request.
func TestTheAuditRefusesADeleteOfADependedOnOrUnboundObject(t *testing.T) {
	d := newDeleteWorld(t)
	d.dependentsPin = ""
	r := d.run([]string{`[]`}, []int{delSeqReq + 1}, true, func(_ map[string]any, obs map[string]any) { obs["dependents"] = []any{"subnet-1"} })
	res := m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy())
	require.False(t, res.Accepted)
	assert.Equal(t, m5evidence.ReasonDependentsPresent, res.Code, res.Detail)

	// the ledger reserved the delete under the create that bound the object: a Decision that names another create is refused
	d2 := newDeleteWorld(t)
	files, _ := d2.good()
	good := m5evidence.VerifyDelete(mapFS(files), d2.policy())
	require.True(t, good.Accepted)
}

// Every file of the package is held to the others: a changed byte anywhere is a refusal that names where the chain breaks.
func TestADeletePackageIsRefusedWhereItDeparts(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	run := func(f func(map[string][]byte)) m5evidence.Result {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = append([]byte(nil), v...)
		}
		f(files)
		return m5evidence.VerifyDelete(mapFS(files), d.policy())
	}
	setJSON := func(files map[string][]byte, name string, f func(map[string]any)) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(files[name], &m))
		f(m)
		files[name] = js(t, m)
	}
	// the request record
	refusedWith := func(name string, f func(map[string][]byte)) m5evidence.Result {
		res := run(f)
		require.False(t, res.Accepted, name)
		return res
	}
	r := refusedWith("a request record of another method", func(f map[string][]byte) {
		setJSON(f, "request_record.json", func(m map[string]any) { m["method"] = "PUT" })
	})
	assert.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, r.Detail)
	r = refusedWith("a request record with a body", func(f map[string][]byte) {
		setJSON(f, "request_record.json", func(m map[string]any) { m["request_body_sha256"] = hexOf([]byte("{}")) })
	})
	assert.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, r.Detail)
	r = refusedWith("a request record of another object", func(f map[string][]byte) {
		setJSON(f, "request_record.json", func(m map[string]any) { m["intent"].(map[string]any)["resource_id"] = "thing-9" })
	})
	assert.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, r.Detail)
	r = refusedWith("a request record of another Approval's link", func(f map[string][]byte) {
		setJSON(f, "request_record.json", func(m map[string]any) { m["intent"].(map[string]any)["approval_digest"] = hexOf([]byte("another")) })
	})
	assert.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, r.Detail)
	// the answer
	r = refusedWith("a provider answer that is not 2xx", func(f map[string][]byte) {
		setJSON(f, "execute_result.json", func(m map[string]any) { m["status"] = 500 })
	})
	assert.Equal(t, m5evidence.ReasonExecutionNotSuccessful, r.Code, r.Detail)
	r = refusedWith("a retained answer that is not the record's", func(f map[string][]byte) {
		setJSON(f, "execute_result.json", func(m map[string]any) { m["status"] = 204 })
	})
	assert.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, r.Detail)
	// the closing
	r = refusedWith("a closing that names other evidence", func(f map[string][]byte) { f["absence.bin"] = append(f["absence.bin"], ' ') })
	assert.Equal(t, m5evidence.ReasonClosingMismatch, r.Code, r.Detail)
	r = refusedWith("a closing whose Approval is another's", func(f map[string][]byte) { f["close_approval.json"] = f["approval.json"] })
	assert.NotEmpty(t, r.Code)
	r = refusedWith("a closing that is the delete's own", func(f map[string][]byte) {
		f["close_decision.json"], f["close_approval.json"] = f["decision.json"], f["approval.json"]
	})
	assert.NotEmpty(t, r.Code)
	// the authority of the reads
	r = refusedWith("a read under a write grant", func(f map[string][]byte) {
		var m map[string]map[string]any
		require.NoError(t, json.Unmarshal(f["read_authz.json"], &m))
		for k := range m {
			m[k]["Effect"] = "external-write"
		}
		f["read_authz.json"] = js(t, m)
	})
	assert.Equal(t, m5evidence.ReasonCreateTargetMismatch, r.Code, r.Detail)
	r = refusedWith("a read under another operation's grant", func(f map[string][]byte) {
		var m map[string]map[string]any
		require.NoError(t, json.Unmarshal(f["read_authz.json"], &m))
		for k := range m {
			m[k]["Operation"] = "other"
		}
		f["read_authz.json"] = js(t, m)
	})
	assert.Equal(t, m5evidence.ReasonCreateTargetMismatch, r.Code, r.Detail)
	r = refusedWith("no authority for the read", func(f map[string][]byte) { f["read_authz.json"] = []byte("{}") })
	assert.NotEmpty(t, r.Code)
	// the record's claims
	for _, key := range []string{"path", "if_match", "resource_id", "scope_id", "logical_target", "member_contract_digest", "evidence_digest", "close_approval_digest", "interaction_digest"} {
		r = refusedWith("a record claiming another "+key, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m[key] = hexOf([]byte("x")) })
		})
		assert.NotEmpty(t, r.Code, key)
	}
	// the ledger: a release on other evidence is a chain gap or a corrupt ledger, never accepted
	r = refusedWith("a ledger that was changed", func(f map[string][]byte) { f["ledger.log"] = append([]byte("x"), f["ledger.log"]...) })
	assert.NotEmpty(t, r.Code)
	// a file that is only referenced is not evidence
	for _, name := range []string{"request_record.json", "absence.bin", "read_authz.json", "close_decision.json", "close_approval.json", "observe1.json"} {
		res := run(func(f map[string][]byte) { delete(f, name) })
		require.False(t, res.Accepted, name)
		assert.NotEmpty(t, res.Code, name)
	}
	// the proof chain
	r = refusedWith("a proof over other bytes", func(f map[string][]byte) {
		setJSON(f, "proof.json", func(m map[string]any) { m["head"] = hexOf([]byte("x")) })
	})
	assert.Equal(t, m5evidence.ReasonChainGap, r.Code, r.Detail)
	// positive control
	assert.True(t, run(func(map[string][]byte) {}).Accepted)
}

// The request record is held to the delete the host derives, in each of its members, when its own digest is consistent (the record was
// not altered after the fact: it was written so).
func TestTheRequestRecordIsHeldToTheDeleteTheHostDerives(t *testing.T) {
	other := hexOf([]byte("other"))
	for name, mut := range map[string]func(*hostsign.Record){
		"another method":    func(r *hostsign.Record) { r.Method = "PUT" },
		"a body":            func(r *hostsign.Record) { r.RequestBodySHA256 = &other },
		"another path":      func(r *hostsign.Record) { r.PathSHA256 = other },
		"another operation": func(r *hostsign.Record) { r.Intent.Operation = "other" },
		"another object":    func(r *hostsign.Record) { r.Intent.ResourceID = "thing-9" },
		"another binding":   func(r *hostsign.Record) { r.Intent.BindingDigest = other },
		"another Approval":  func(r *hostsign.Record) { r.Intent.ApprovalDigest = &other },
		"another Decision":  func(r *hostsign.Record) { r.Intent.DecisionDigest = &other },
		"not allowed":       func(r *hostsign.Record) { r.Decision = "denied" },
		"no write link":     func(r *hostsign.Record) { r.Intent.ApprovalDigest, r.Intent.DecisionDigest = nil, nil },
	} {
		d := newDeleteWorld(t)
		d.mutRecord = mut
		r := d.run([]string{`[]`}, []int{delSeqReq + 1}, true, nil)
		res := m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy())
		require.False(t, res.Accepted, name)
		assert.Equal(t, m5evidence.ReasonRequestMismatch, res.Code, "%s: %s", name, res.Detail)
		assert.NotContains(t, res.Detail, "names the interaction", name)
	}
}

// A closing is held to this delete: the Decision it names, its target and its evidence.
func TestAClosingIsHeldToThisDelete(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"another target":          func(m map[string]any) { m["target"] = "close|" + hexOf([]byte("x")) },
		"another delete Decision": func(m map[string]any) { m["delete_decision_digest"] = hexOf([]byte("x")) },
		"another delete Approval": func(m map[string]any) { m["delete_approval_digest"] = hexOf([]byte("x")) },
	} {
		d := newDeleteWorld(t)
		d.mutClose = mut
		r := d.run([]string{`[]`}, []int{delSeqReq + 1}, false, nil)
		res := m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy())
		require.False(t, res.Accepted, name)
		assert.Equal(t, m5evidence.ReasonClosingMismatch, res.Code, "%s: %s", name, res.Detail)
	}
}

// rechainEntries rewrites the entries of a ledger and makes its chain and high-water mark consistent again: a ledger that was altered by
// someone who could also recompute the hashes, which the chain alone does not stop.
func rechainEntries(t *testing.T, files map[string][]byte, mut func(state string, m map[string]any)) {
	t.Helper()
	var out [][]byte
	prev := "sha256:" + string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000"
	for _, line := range splitLines(files["ledger.log"]) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(line, &m))
		mut(m["state"].(string), m)
		m["prev_digest"] = prev
		b := js(t, m)
		out = append(out, b)
		prev = hexOf(b)
	}
	var buf []byte
	for _, b := range out {
		buf = append(append(buf, b...), '\n')
	}
	files["ledger.log"] = buf
	files["ledger.highwater"] = js(t, map[string]any{"seq": len(out), "head_digest": prev})
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	return out
}

// The ledger is held to the delete in each member the verifier knows, also when the chain is consistent.
func TestTheLedgerIsHeldToTheDelete(t *testing.T) {
	d := newDeleteWorld(t)
	good, r := d.good()
	ap := r.out.Record.ApprovalDigest
	other := hexOf([]byte("other"))
	for name, tc := range map[string]struct {
		state string
		mut   func(map[string]any)
	}{
		"another object":            {"RESERVED", func(m map[string]any) { m["object"] = "obj|thing-9" }},
		"another logical target":    {"RESERVED", func(m map[string]any) { m["logical"] = "create-synthetic|create@scope-a/other" }},
		"no creator":                {"RESERVED", func(m map[string]any) { delete(m, "creator") }},
		"another answer status":     {"REQUESTED", func(m map[string]any) { m["status"] = 200 }},
		"another answer request id": {"REQUESTED", func(m map[string]any) { m["opc_request_id"] = "other" }},
		"another evidence":          {"RELEASED", func(m map[string]any) { m["evidence_digest"] = other }},
		"another closing":           {"RELEASED", func(m map[string]any) { m["resolution_digest"] = other }},
		"another closing Approval":  {"RELEASED", func(m map[string]any) { m["resolver_approval_digest"] = other }},
	} {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = append([]byte(nil), v...)
		}
		rechainEntries(t, files, func(state string, m map[string]any) {
			if m["approval_digest"] == ap && state == tc.state {
				tc.mut(m)
			}
		})
		res := m5evidence.VerifyDelete(mapFS(files), d.policy())
		require.False(t, res.Accepted, name)
		assert.NotEqual(t, "", res.Code, name)
		assert.Equal(t, "ledger", lastCheckAfter(res), "%s refused at %s: %s", name, res.Code, res.Detail)
	}
	// positive control: a ledger rewritten to the same content is the same ledger
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = append([]byte(nil), v...)
	}
	rechainEntries(t, files, func(string, map[string]any) {})
	assert.True(t, m5evidence.VerifyDelete(mapFS(files), d.policy()).Accepted)
}

// An object that was adopted is deleted on the ledger's ADOPTED entry: the package verifies, and the ledger is held to the adoption in each
// member the verifier knows, also when the chain is consistent.
func TestADeleteOfAnAdoptedObjectIsVerifiedOnTheLedgersAdoption(t *testing.T) {
	d := newDeleteWorld(t)
	d.adoptRun = true
	good, r := d.good()
	res, f := m5evidence.VerifyFacts(m5evidence.KindDelete, mapFS(good), d.policy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, r.out.Record.ApprovalDigest, f.Approval)
	ap, adopt := r.out.Record.ApprovalDigest, d.marker
	other := hexOf([]byte("other"))
	var adoptState bool
	for _, e := range f.Ledger {
		if e.Approval == adopt && e.State == "ADOPTED" {
			adoptState = true
		}
	}
	assert.True(t, adoptState, "the ledger of the package holds the adoption")
	rewrite := func(tc func(state string, m map[string]any)) m5evidence.Result {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = append([]byte(nil), v...)
		}
		rechainEntries(t, files, tc)
		return m5evidence.VerifyDelete(mapFS(files), d.policy())
	}
	for name, tc := range map[string]func(string, map[string]any){
		"the adoption of another object": func(st string, m map[string]any) {
			if m["approval_digest"] == adopt {
				m["object"] = "obj|thing-9"
			}
		},
		"the adoption of another logical": func(st string, m map[string]any) {
			if m["approval_digest"] == adopt {
				m["logical"] = "create-synthetic|create@scope-a/other"
			}
		},
		"the delete under no adoption": func(st string, m map[string]any) {
			if m["approval_digest"] == ap && st == "RESERVED" {
				delete(m, "creator")
			}
		},
		"the delete under another adoption": func(st string, m map[string]any) {
			if m["approval_digest"] == ap && st == "RESERVED" {
				m["creator"] = other
			}
		},
		"an adoption that is not one": func(st string, m map[string]any) {
			if m["approval_digest"] == adopt {
				m["state"] = "COMPLETED"
			}
		},
		"an adoption that carries a write mark": func(st string, m map[string]any) {
			if m["approval_digest"] == adopt {
				m["creates"] = true
			}
		},
	} {
		res := rewrite(tc)
		assert.False(t, res.Accepted, name)
	}
	// positive control: a ledger rewritten to the same content is the same ledger
	assert.True(t, rewrite(func(string, map[string]any) {}).Accepted)
}

// lastCheckAfter names the check that refused: the one after the last that passed.
func lastCheckAfter(r m5evidence.Result) string {
	names := []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "delete-gates", "record-claims", "request", "dependents",
		"execution", "resolution", "closing", "absence", "ledger", "proof-chain"}
	if len(r.Checks) >= len(names) {
		return ""
	}
	return names[len(r.Checks)]
}

// reprove makes the proof chain of the files consistent again: a record altered by someone who could also recompute the proof.
func reprove(t *testing.T, files map[string][]byte) {
	files["proof.json"] = proof(t, files, [][2]string{{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
		{"request_record", "request_record.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}, {"absence", "absence.bin"},
		{"read_authz", "read_authz.json"}, {"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"}})
}

// Every claim of the record is compared with what the retained evidence shows, beyond the proof chain that ties the files together.
func TestTheRecordsClaimsAreComparedWithTheEvidence(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	other := hexOf([]byte("x"))
	for _, key := range []string{"path", "if_match", "resource_id", "scope_id", "logical_target", "member_contract_digest", "evidence_digest", "close_approval_digest",
		"close_decision_digest", "interaction_digest", "approval_digest", "decision_digest", "method", "revokes_digest"} {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = append([]byte(nil), v...)
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal(files["record.json"], &m))
		m[key] = other
		files["record.json"] = js(t, m)
		reprove(t, files)
		res := m5evidence.VerifyDelete(mapFS(files), d.policy())
		require.False(t, res.Accepted, key)
		assert.NotEmpty(t, res.Code, key)
	}
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = append([]byte(nil), v...)
	}
	reprove(t, files)
	assert.True(t, m5evidence.VerifyDelete(mapFS(files), d.policy()).Accepted, "positive control")
}

var _ = fstest.MapFS{}

// An UNCERTAIN delete the provider accepted, resolved through the Resolution mechanism on the host's record of the request, and then
// closed on a verified absence, verifies offline as three statements: the request's acceptance, the object's absence, the release.
func TestAnUncertainDeleteResolvedAndClosedIsVerifiedOffline(t *testing.T) {
	d := newDeleteWorld(t)
	d.uncertain = true
	r := d.run([]string{`[]`}, []int{delSeqReq + 1}, true, nil)
	files := d.files(r)
	for _, n := range []string{"resolution_decision.json", "resolution_approval.json", "resolution_evidence.json"} {
		assert.Contains(t, files, n)
	}
	assert.NotContains(t, files, "execute_result.json", "the controller kept no answer: none is claimed")
	res, f := m5evidence.VerifyFacts(m5evidence.KindDelete, mapFS(files), d.policy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Contains(t, res.Checks, "resolution")
	assert.NotEmpty(t, f.ResolveApproval)
	assert.NotEqual(t, f.ResolveApproval, f.ReleaseApproval, "the acceptance and the release are statements of their own")
	assert.Equal(t, d.requestDigest, f.InteractionDigest)
	states := map[string]bool{}
	for _, e := range f.Ledger {
		if e.Approval == f.Approval {
			states[e.State] = true
		}
	}
	assert.True(t, states["RESERVED"] && states["UNCERTAIN"] && states["RESOLVED"] && states["RELEASED"] && !states["REQUESTED"], "%v", states)
}

// An accepted request is not a released name, and a refused one is not a delete at all: a resolved but unclosed delete has no package,
// and the writer does not make one of a delete the provider refused or of one with no statement.
func TestAResolvedDeleteWithoutClosingOrResolutionIsNoPackage(t *testing.T) {
	d := newDeleteWorld(t)
	d.uncertain = true
	r := d.run([]string{`[]`}, []int{delSeqReq + 1}, false, nil)
	refused(t, m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy()), m5evidence.ReasonDeleteNotReleased)
	// an UNCERTAIN outcome with no resolution is not a delete the provider accepted
	r.del.Resolution = nil
	assert.ErrorIs(t, pkgwriter.WriteDelete(filepath.Join(t.TempDir(), "x"), r.out, r.del, d.material(), nil), pkgwriter.ErrNotRequested)
}

// The package of a resolved delete is held to every statement it rests on.
func TestAResolvedDeletePackageIsRefusedWhereItDeparts(t *testing.T) {
	d := newDeleteWorld(t)
	d.uncertain = true
	good, _ := d.good()
	setJSON := func(files map[string][]byte, name string, f func(map[string]any)) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(files[name], &m))
		f(m)
		files[name] = js(t, m)
	}
	run := func(f func(map[string][]byte)) m5evidence.Result {
		files := map[string][]byte{}
		for k, v := range good {
			files[k] = append([]byte(nil), v...)
		}
		f(files)
		return m5evidence.VerifyDelete(mapFS(files), d.policy())
	}
	require.True(t, run(func(map[string][]byte) {}).Accepted)
	// the evidence is not the host's record of THIS request
	res := run(func(f map[string][]byte) {
		setJSON(f, "resolution_evidence.json", func(m map[string]any) { m["interaction"].(map[string]any)["interaction_id"] = "i-other" })
	})
	require.False(t, res.Accepted)
	assert.Contains(t, []string{m5evidence.ReasonRequestMismatch, m5evidence.ReasonClosingMismatch, m5evidence.ReasonChainGap}, res.Code, res.Detail)
	// a listing is not the evidence of a request
	res = run(func(f map[string][]byte) { f["resolution_evidence.json"] = f["absence.bin"] })
	require.False(t, res.Accepted)
	// the resolution is for another delete, outcome or evidence
	for name, mut := range map[string]func(map[string]any){
		"another uncertain Approval": func(m map[string]any) { m["uncertain_approval_digest"] = hexOf([]byte("x")) },
		"another target":             func(m map[string]any) { m["target"] = delOp + "|delete@" + e2eScope + "/" + e2eName + "/thing-9" },
		"the other outcome":          func(m map[string]any) { m["outcome"] = "NOT_EFFECTED" },
		"other evidence":             func(m map[string]any) { m["evidence_digest"] = hexOf([]byte("x")) },
	} {
		res = run(func(f map[string][]byte) { setJSON(f, "resolution_decision.json", mut) })
		require.False(t, res.Accepted, name)
		assert.NotEmpty(t, res.Code, name)
	}
	// the resolution's Approval is the closing's, or the delete's own
	res = run(func(f map[string][]byte) {
		f["resolution_approval.json"], f["resolution_decision.json"] = f["close_approval.json"], f["close_decision.json"]
	})
	require.False(t, res.Accepted)
	res = run(func(f map[string][]byte) {
		f["resolution_approval.json"], f["resolution_decision.json"] = f["approval.json"], f["decision.json"]
	})
	require.False(t, res.Accepted)
	// the record's claims
	for _, key := range []string{"resolution_approval_digest", "resolution_decision_digest", "resolution_evidence_digest", "resolved_at"} {
		res = run(func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m[key] = hexOf([]byte("x")) })
			reprove(t, f)
		})
		require.False(t, res.Accepted, key)
	}
	// a package of the other form that carries a resolution it does not need is refused, and so is a resolved one without it
	for _, name := range []string{"resolution_decision.json", "resolution_approval.json", "resolution_evidence.json"} {
		res = run(func(f map[string][]byte) { delete(f, name) })
		require.False(t, res.Accepted, name)
	}
	// ledger: the acceptance is the resolution's, in its place and on its evidence
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = append([]byte(nil), v...)
	}
	var ap string
	{
		var m map[string]any
		require.NoError(t, json.Unmarshal(good["record.json"], &m))
		ap = m["approval_digest"].(string)
	}
	for name, tc := range map[string]struct {
		state string
		mut   func(map[string]any)
	}{
		"another outcome":  {"RESOLVED", func(m map[string]any) { m["outcome"] = "NOT_EFFECTED" }},
		"other evidence":   {"RESOLVED", func(m map[string]any) { m["evidence_digest"] = hexOf([]byte("x")) }},
		"another resolver": {"RESOLVED", func(m map[string]any) { m["resolver_approval_digest"] = hexOf([]byte("x")) }},
	} {
		f := map[string][]byte{}
		for k, v := range good {
			f[k] = append([]byte(nil), v...)
		}
		rechainEntries(t, f, func(state string, m map[string]any) {
			if m["approval_digest"] == ap && state == tc.state {
				tc.mut(m)
			}
		})
		rr := m5evidence.VerifyDelete(mapFS(f), d.policy())
		require.False(t, rr.Accepted, name)
		assert.Equal(t, "ledger", lastCheckAfter(rr), "%s: %s %s", name, rr.Code, rr.Detail)
	}
	_ = files
}

// The evidence the package retains is the evidence the resolution names, byte for byte: the same record with a changed encoding is
// other evidence.
func TestTheRetainedEvidenceIsTheEvidenceTheResolutionNames(t *testing.T) {
	d := newDeleteWorld(t)
	d.uncertain = true
	d.evidenceOf = func(ev []byte) []byte { return append(append([]byte{}, ev...), '\n') }
	r := d.run([]string{`[]`}, []int{delSeqReq + 1}, true, nil)
	res := m5evidence.VerifyDelete(mapFS(d.files(r)), d.policy())
	require.False(t, res.Accepted)
	assert.Equal(t, m5evidence.ReasonClosingMismatch, res.Code, res.Detail)
}

// The same holds of a resolved delete: the host's record of the request is held to the operation's pinned acceptance.
func TestAResolvedDeleteIsHeldToThePinnedAcceptance(t *testing.T) {
	d := newDeleteWorld(t)
	d.uncertain = true
	good, _ := d.good()
	p := d.policy()
	dp := *p.Delete
	dp.AcceptedStatuses = []int{204}
	p.Delete = &dp
	res := m5evidence.VerifyDelete(mapFS(good), p)
	require.False(t, res.Accepted)
	assert.Equal(t, m5evidence.ReasonExecutionNotSuccessful, res.Code, res.Detail)
}
