package controlledwrite_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
)

// createWorld is the synthetic world plus a create target, a scripted sender and a scripted evidence judge.
type createWorld struct {
	*env
	ct     controlledwrite.CreateTarget
	sent   []controlledwrite.SendRequest
	answer func() (controlledwrite.SendResult, error)
	judge  *scriptedJudge
	n      int
}

// scriptedJudge is an EvidenceJudge whose answer a test sets; it records what it was asked.
type scriptedJudge struct {
	err   error
	asked int
}

// Judge returns the scripted answer.
func (j *scriptedJudge) Judge(*approval.ResolutionDecision, []byte) error { j.asked++; return j.err }

func newCreateWorld(t *testing.T) *createWorld {
	e := newEnv(t)
	cw := &createWorld{env: e, judge: &scriptedJudge{}}
	cw.ct = controlledwrite.CreateTarget{Operation: "create-synthetic", Method: "POST", Path: "/synthetic/things", BindingDigest: "sha256:" + strings.Repeat("8", 64),
		Scopes: []string{"scope-a"}, ScopePath: "opts.scope", NamePath: "opts.name"}
	cw.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}
	cw.rebuildCreate(cw.judge)
	return cw
}

func (cw *createWorld) rebuildCreate(j controlledwrite.EvidenceJudge) {
	cw.t.Helper()
	cfg := controlledwrite.Config{
		Contract: cw.a, Ledger: cw.led, Target: cw.sc.Target, CreateTarget: &cw.ct, Judge: j,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			cw.sent = append(cw.sent, r)
			return cw.answer()
		}),
		View: cw.w.View, Now: func() time.Time { return cw.env.now },
	}
	c, err := controlledwrite.New(cfg)
	require.NoError(cw.t, err)
	cw.c = c
}

// scsMembers is the desired state of a create: scope, logical name and a size.
func scsMembers(scope, name string) map[string]any {
	return map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"opts.scope": map[string]any{"to": scope}, "opts.name": map[string]any{"to": name}, "capacity": map[string]any{"to": 10},
	}}
}

// createInput builds a valid create request for scope and name; tag distinguishes two Approvals of one Decision.
func (cw *createWorld) createInput(scope, name, tag string, mut func(map[string]any)) controlledwrite.CreateInput {
	t := cw.t
	scsRaw := synthetic.Bytes(t, scsMembers(scope, name))
	scs, err := realizationrel.ParseSCS(scsRaw)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	exp, err := realizationrel.DeriveCreate(cw.a, scs)
	require.NoError(t, err)
	dec := map[string]any{
		"kind": approval.KindCreateDecision, "scope_id": scope, "logical_target": name, "operation": cw.ct.Operation,
		"binding_digest": cw.ct.BindingDigest, "absence_digest": sha([]byte("absence-" + name)), "scs_digest": scsDigest,
		"member_contract_digest": cw.a.Digest(), "derivation_id": realizationrel.DeriveCreateID,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": cw.w.Current.Version,
	}
	if mut != nil {
		mut(dec)
	}
	decRaw := synthetic.Bytes(t, dec)
	cd, err := approval.ParseCreateDecision(decRaw)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	cw.sc.ApprovalNonce = "nonce-create-" + tag + "-0123456789"
	return controlledwrite.CreateInput{DecisionRaw: decRaw, ApprovalRaw: cw.sc.ApprovalFor(dd, cw.w.Approver, cw.w.Approver.ID), SCSRaw: scsRaw,
		Module: controlledwrite.ModuleRequest{Method: "POST", Path: "/synthetic/things", Headers: map[string]string{"content-type": "application/json"}, Body: exp.CanonicalBytes}}
}

func (cw *createWorld) create(in controlledwrite.CreateInput) (*controlledwrite.Outcome, *controlledwrite.CreateInfo, error) {
	return cw.c.ExecuteCreate(context.Background(), in)
}

func (cw *createWorld) mustCreate(in controlledwrite.CreateInput) *controlledwrite.Outcome {
	cw.t.Helper()
	out, info, err := cw.create(in)
	require.NoError(cw.t, err)
	require.NotNil(cw.t, info)
	return out
}

func (cw *createWorld) refusedCreate(in controlledwrite.CreateInput, code string) {
	cw.t.Helper()
	before := len(cw.sent)
	out, _, err := cw.create(in)
	require.Nil(cw.t, out)
	require.Equal(cw.t, code, controlledwrite.CodeOf(err), "%v", err)
	require.Equal(cw.t, before, len(cw.sent), "nothing may be sent on a refusal")
}

func TestCreateHappyPath(t *testing.T) {
	cw := newCreateWorld(t)
	out := cw.mustCreate(cw.createInput("scope-a", "vcn-main", "1", nil))
	require.True(t, out.Succeeded(), "%+v", out)
	require.Len(t, cw.sent, 1)
	s := cw.sent[0]
	assert.Equal(t, "POST", s.Method)
	assert.Equal(t, "/synthetic/things", s.Path)
	assert.Equal(t, map[string]string{"content-type": "application/json"}, s.Headers, "a create has no If-Match")
	assert.Contains(t, string(s.Body), `"name":"vcn-main"`)
	assert.Equal(t, 201, out.Record.Status)
	assert.Equal(t, controlledwrite.SendIntent{Operation: "create-synthetic", ResourceID: "vcn-main", BindingDigest: cw.ct.BindingDigest,
		ApprovalDigest: out.Record.ApprovalDigest, DecisionDigest: out.Record.DecisionDigest}, s.Intent,
		"the intent the send policy checks is the pinned operation, the logical target and the pinned binding, and the Approval and Decision of the write")
	assert.Equal(t, "", out.Record.IfMatch)
	st, _ := cw.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateCompleted, st)
	// the same logical target again, with a new Approval: refused, nothing sent
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "2", nil), approvalid.CodeTargetOccupied)
	// another logical name in the same scope is another target (positive control of the refusal above)
	require.True(t, cw.mustCreate(cw.createInput("scope-a", "vcn-other", "3", nil)).Succeeded())
}

// TestCreateScopeIsNotTheWholeCompartment: the Decision selects among pinned scopes and must agree with the desired state.
func TestCreateScopeBinding(t *testing.T) {
	cw := newCreateWorld(t)
	cw.refusedCreate(cw.createInput("scope-b", "vcn-main", "1", nil), controlledwrite.CodeScopeNotAllowed)
	// the Decision names a pinned scope but the desired state creates in another
	in := cw.createInput("scope-a", "vcn-main", "2", nil)
	in2 := cw.createInput("scope-b", "vcn-main", "2", func(d map[string]any) { d["scope_id"] = "scope-a" })
	in.SCSRaw, in.Module.Body = in2.SCSRaw, in2.Module.Body // desired state of scope-b, Decision of scope-a
	// the Decision's scs_digest is that of scope-a's state, so the swap is caught as a digest mismatch first
	cw.refusedCreate(in, approvalid.CodeSCSDigestMismatch)
	// a Decision that names the state of scope-b but claims scope-a: the scope member disagrees
	in3 := cw.createInput("scope-b", "vcn-main", "3", func(d map[string]any) { d["scope_id"] = "scope-a" })
	cw.refusedCreate(in3, controlledwrite.CodeScopeMismatch)
	// the logical target the Decision names is not the name the state carries
	in4 := cw.createInput("scope-a", "vcn-x", "4", func(d map[string]any) { d["logical_target"] = "vcn-y" })
	cw.refusedCreate(in4, controlledwrite.CodeLogicalTargetMismatch)
	// control: the same shapes with agreeing values are accepted
	require.True(t, cw.mustCreate(cw.createInput("scope-a", "vcn-main", "5", nil)).Succeeded())
	// the same logical name in a second pinned scope is another target
	cw.ct.Scopes = []string{"scope-a", "scope-b"}
	cw.rebuildCreate(cw.judge)
	require.True(t, cw.mustCreate(cw.createInput("scope-b", "vcn-main", "6", nil)).Succeeded())
}

func TestCreateEnvelopeAndBinding(t *testing.T) {
	cw := newCreateWorld(t)
	in := cw.createInput("scope-a", "vcn-main", "1", nil)
	bad := in
	bad.Module.Headers = map[string]string{"content-type": "application/json", "if-match": "x"}
	cw.refusedCreate(bad, controlledwrite.CodeHeaderForbidden)
	bad = in
	bad.Module.Path = "/synthetic/things/other"
	cw.refusedCreate(bad, controlledwrite.CodePathMismatch)
	bad = in
	bad.Module.Method = "PUT"
	cw.refusedCreate(bad, controlledwrite.CodeMethodMismatch)
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "2", func(d map[string]any) { d["derivation_id"] = realizationrel.DerivationID }), approvalid.CodeDerivationUnsupported)
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "3", func(d map[string]any) { d["operation"] = "update-synthetic" }), controlledwrite.CodeTargetMismatch)
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "4", func(d map[string]any) { d["binding_digest"] = sha([]byte("x")) }), controlledwrite.CodeTargetMismatch)
	// an update Decision is never a create: the Approval of one kind does not carry over
	upd := cw.sc.Input
	out, _, err := cw.create(controlledwrite.CreateInput{DecisionRaw: upd.DecisionRaw, ApprovalRaw: upd.ApprovalRaw, SCSRaw: upd.SCSRaw, Module: upd.Module})
	require.Nil(t, out)
	assert.Equal(t, approvalid.CodeDecisionMalformed, controlledwrite.CodeOf(err))
	// the writer key cannot approve a create
	w := cw.createInput("scope-a", "vcn-main", "5", nil)
	cd, _ := approval.ParseCreateDecision(w.DecisionRaw)
	dd, _ := cd.Digest()
	w.ApprovalRaw = cw.sc.ApprovalFor(dd, cw.w.Writer, cw.w.Writer.ID)
	cw.refusedCreate(w, approvalid.CodeApproverRole)
	// a controller without a create target performs no create
	plain, err := controlledwrite.New(controlledwrite.Config{Contract: cw.a, Ledger: cw.led, Target: cw.sc.Target, View: cw.w.View})
	require.NoError(t, err)
	_, _, err = plain.ExecuteCreate(context.Background(), in)
	assert.Equal(t, controlledwrite.CodeCreateNotConfigured, controlledwrite.CodeOf(err))
	// control: the unmodified request succeeds
	require.True(t, cw.mustCreate(in).Succeeded())
}

// uncertainCreate leaves an UNCERTAIN create and returns the Decision and Approval digests of it.
func (cw *createWorld) uncertainCreate(scope, name, tag string) (controlledwrite.CreateInput, *controlledwrite.Outcome) {
	cw.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	in := cw.createInput(scope, name, tag, nil)
	out := cw.mustCreate(in)
	require.Equal(cw.t, controlledwrite.StateUncertain, out.State)
	cw.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}
	return in, out
}

// resolutionInput builds a ResolutionDecision and its Approval for an uncertain write.
func (cw *createWorld) resolutionInput(out *controlledwrite.Outcome, target, outcome string, evidence []byte, tag string, signer synthetic.Key) controlledwrite.ResolveInput {
	t := cw.t
	rd := map[string]any{
		"kind": approval.KindResolutionDecision, "uncertain_approval_digest": out.Record.ApprovalDigest, "uncertain_decision_digest": out.Record.DecisionDigest,
		"target": target, "outcome": outcome, "evidence_digest": sha(evidence),
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": cw.w.Current.Version,
	}
	raw := synthetic.Bytes(t, rd)
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	dd, err := d.Digest()
	require.NoError(t, err)
	cw.sc.ApprovalNonce = "nonce-resolve-" + tag + "-0123456789"
	return controlledwrite.ResolveInput{DecisionRaw: raw, ApprovalRaw: cw.sc.ApprovalFor(dd, signer, signer.ID), Evidence: evidence}
}

const createTarget = "create-synthetic|create@scope-a/vcn-main"

// TestUncertainCreateIsNotDuplicated is the E2 core: an uncertain create blocks a new Approval, restart and time do not
// release it, and only evidence-bound resolution does, without making the used Approval usable.
func TestUncertainCreateIsNotDuplicated(t *testing.T) {
	cw := newCreateWorld(t)
	in, out := cw.uncertainCreate("scope-a", "vcn-main", "1")
	require.Len(t, cw.sent, 1)
	// a new Approval for the same create is refused: nothing is sent a second time
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "2", nil), approvalid.CodeTargetUncertain)
	// the used Approval itself is consumed
	cw.refusedCreate(in, approvalid.CodeAlreadyConsumed)
	// time passing does not release it
	cw.env.now = cw.env.now.Add(30 * time.Minute)
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "3", nil), approvalid.CodeTargetUncertain)
	// another logical target is not blocked (control)
	require.True(t, cw.mustCreate(cw.createInput("scope-a", "vcn-free", "4", nil)).Succeeded())

	evidence := []byte("work request wr-1: FAILED, no object")
	// no judge: the controller cannot tell what the evidence shows
	cw.rebuildCreate(nil)
	err := cw.c.Resolve(cw.resolutionInput(out, createTarget, "NOT_EFFECTED", evidence, "1", cw.w.Approver))
	assert.Equal(t, controlledwrite.CodeEvidenceUnavailable, controlledwrite.CodeOf(err))
	cw.rebuildCreate(cw.judge)
	// the evidence presented is not the evidence the Decision names
	r := cw.resolutionInput(out, createTarget, "NOT_EFFECTED", evidence, "2", cw.w.Approver)
	r.Evidence = []byte("other evidence")
	assert.Equal(t, controlledwrite.CodeEvidenceMismatch, controlledwrite.CodeOf(cw.c.Resolve(r)))
	// a judge that does not find the stated outcome in the evidence: the Approval alone does not resolve
	cw.judge.err = errors.New("the evidence shows the object")
	assert.Equal(t, controlledwrite.CodeEvidenceRejected, controlledwrite.CodeOf(cw.c.Resolve(cw.resolutionInput(out, createTarget, "NOT_EFFECTED", evidence, "3", cw.w.Approver))))
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "5", nil), approvalid.CodeTargetUncertain)
	cw.judge.err = nil
	// the writer key cannot approve a resolution
	assert.Equal(t, approvalid.CodeApproverRole, controlledwrite.CodeOf(cw.c.Resolve(cw.resolutionInput(out, createTarget, "NOT_EFFECTED", evidence, "4", cw.w.Writer))))
	// a target the operator did not pin
	assert.Equal(t, controlledwrite.CodeResolutionTargetMismatch, controlledwrite.CodeOf(cw.c.Resolve(cw.resolutionInput(out, "create-synthetic|create@scope-z/vcn-main", "NOT_EFFECTED", evidence, "6", cw.w.Approver))))
	// the uncertain write's target is not the one named: the ledger holds no such entry
	assert.Equal(t, approvalid.CodeBadRef, controlledwrite.CodeOf(cw.c.Resolve(cw.resolutionInput(out, "create-synthetic|create@scope-a/other", "NOT_EFFECTED", evidence, "7", cw.w.Approver))))
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "8", nil), approvalid.CodeTargetUncertain)

	// the resolution, with evidence, judged, approved
	good := cw.resolutionInput(out, createTarget, "NOT_EFFECTED", evidence, "9", cw.w.Approver)
	asked := cw.judge.asked
	require.NoError(t, cw.c.Resolve(good))
	assert.Equal(t, asked+1, cw.judge.asked, "the judge ran on this evidence")
	st, _ := cw.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateResolved, st)
	// the resolution is not repeatable, and the used Approval is still consumed
	assert.Equal(t, approvalid.CodeNotUncertain, controlledwrite.CodeOf(cw.c.Resolve(good)))
	cw.refusedCreate(in, approvalid.CodeAlreadyConsumed)
	// a NEW Approval may now create: nothing took effect
	require.True(t, cw.mustCreate(cw.createInput("scope-a", "vcn-main", "10", nil)).Succeeded())
}

// TestEffectedResolutionOccupiesTheTarget: if the evidence shows the object exists, the create must not be repeated.
func TestEffectedResolutionOccupiesTheTarget(t *testing.T) {
	cw := newCreateWorld(t)
	_, out := cw.uncertainCreate("scope-a", "vcn-main", "1")
	require.NoError(t, cw.c.Resolve(cw.resolutionInput(out, createTarget, "EFFECTED", []byte("the object exists"), "1", cw.w.Approver)))
	cw.refusedCreate(cw.createInput("scope-a", "vcn-main", "2", nil), approvalid.CodeTargetOccupied)
	require.True(t, cw.mustCreate(cw.createInput("scope-a", "vcn-new", "3", nil)).Succeeded()) // control
}

// TestUncertainUpdateNowBlocks: the update path keeps its invariants and gains the same block; it is a deliberate change.
func TestUncertainUpdateNowBlocks(t *testing.T) {
	e := newEnv(t)
	e.p.Fault = synthetic.FaultTransportAfterApply
	out, err := e.exec()
	require.NoError(t, err)
	require.Equal(t, controlledwrite.StateUncertain, out.State)
	// a fresh Decision and Approval for the same object
	e.sc.ApprovalNonce = "nonce-second-0123456789"
	e.sc.Resign()
	_, err = e.exec()
	assert.Equal(t, approvalid.CodeTargetUncertain, controlledwrite.CodeOf(err))
	assert.Equal(t, 1, len(e.p.Calls), "nothing was sent a second time")
}

// TestCreateWithACreateOnlyContract: under a KindContractV3 contract the scope and the logical name are create-only values: the
// create sets them, through the same sequence as any create, and the body that reaches the sender carries them.
func TestCreateWithACreateOnlyContract(t *testing.T) {
	cw := newCreateWorld(t)
	doc := synthetic.ContractDoc()
	doc["kind"] = realizationrel.KindContractV3
	for _, m := range doc["members"].([]any) {
		mm := m.(map[string]any)
		mm["create_only"] = []any{}
		if mm["body_member"] == "options" {
			mm["create_only"] = []any{"options.scope", "options.name"}
		}
	}
	a, _, _ := synthetic.PinnedContract(t, doc)
	cw.a = a
	cw.rebuildCreate(cw.judge)
	out := cw.mustCreate(cw.createInput("scope-a", "vcn-1", "v3", nil))
	require.True(t, out.Succeeded(), "%+v", out)
	require.Len(t, cw.sent, 1)
	assert.Contains(t, string(cw.sent[0].Body), `"scope":"scope-a"`)
	assert.Contains(t, string(cw.sent[0].Body), `"name":"vcn-1"`)
	// a create-only contract does not make the target any less occupied afterwards
	cw.refusedCreate(cw.createInput("scope-a", "vcn-1", "v3b", nil), approvalid.CodeTargetOccupied)
}
