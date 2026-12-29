package controlledwrite_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
)

// scriptedEnd is a judge of an ending that answers a scripted error.
type scriptedEnd struct {
	err   error
	asked int
}

func (j *scriptedEnd) JudgeExternalAbsence(*approval.ExternalAbsenceDecision, []byte) error {
	j.asked++
	return j.err
}

// endWorld is the adoption world with a judge of an ending.
type endWorld struct {
	*adoptWorld
	ej *scriptedEnd
}

func newEndWorld(t *testing.T) *endWorld {
	e := &endWorld{adoptWorld: newAdoptWorld(t), ej: &scriptedEnd{}}
	e.rebuildEnd()
	return e
}

func (e *endWorld) rebuildEnd() {
	e.t.Helper()
	dt := e.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: e.a, Ledger: e.led, Target: e.sc.Target, CreateTarget: &e.ct, DeleteTarget: &dt, Judge: e.judge, AbsenceJudge: e.absence, AdoptJudge: e.aj, BindJudge: e.bj,
		ExternalAbsenceJudge: e.ej,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			e.sent = append(e.sent, r)
			return e.answer()
		}),
		View: e.w.View, Now: func() time.Time { return e.env.now },
	})
	require.NoError(e.t, err)
	e.c = c
}

// endInput builds the ending of the binding held by the adoption ref, as it names object resource under logical name; mut changes the Decision.
func (e *endWorld) endInput(ref approvalid.Ref, name, resource, tag string, evidence []byte, mut func(map[string]any)) controlledwrite.EndInput {
	t := e.t
	m := map[string]any{"kind": approval.KindExternalAbsence, "binding_approval_digest": ref.ApprovalDigest, "binding_decision_digest": ref.DecisionDigest,
		"operation": e.ct.Operation, "scope_id": "scope-a", "logical_target": name, "resource_id": resource, "class": approval.AbsenceConfirmed,
		"evidence_digest": sha(evidence), "min_observations": 1, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	d, err := approval.ParseExternalAbsence(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	e.sc.ApprovalNonce = "nonce-end-" + tag + "-0123456789ab"
	return controlledwrite.EndInput{DecisionRaw: raw, ApprovalRaw: e.sc.ApprovalFor(dg, e.w.Approver, e.w.Approver.ID), Evidence: evidence}
}

func (e *endWorld) refusedEnd(in controlledwrite.EndInput, code string) {
	e.t.Helper()
	ref, err := e.c.EndBinding(in)
	require.Error(e.t, err)
	assert.Nil(e.t, ref)
	assert.Equal(e.t, code, controlledwrite.CodeOf(err))
	assert.Empty(e.t, e.sent, "an ending never reaches the provider")
}

// An ending is an authorised state transition and not a delete: every refusal leaves the binding standing, the success frees the logical target
// and the object, nothing reaches the provider, the old binding stays as history, and the same logical target is created again and bound to a
// new object.
func TestAnExternalEndingFreesAnAdoptedBindingForANewCreateAndSendsNothing(t *testing.T) {
	e := newEndWorld(t)
	ev := []byte("the host's reads: listed, then gone")
	ref, err := e.c.Adopt(e.adoptInput("vcn-ext", "thing-9", "1", ev, nil))
	require.NoError(t, err)
	stands := func(tag string) {
		e.t.Helper()
		e.refusedCreate(e.markedInput("vcn-ext", "c"+tag, nil), approvalid.CodeTargetOccupied)
		_, _, ok := e.led.Binding(ref.ApprovalDigest)
		require.True(t, ok, "the binding stands after a refused ending")
	}
	good := func(tag string) controlledwrite.EndInput { return e.endInput(*ref, "vcn-ext", "thing-9", tag, ev, nil) }

	// unauthorised: the writer key
	w := good("w")
	d, _ := approval.ParseExternalAbsence(w.DecisionRaw)
	dg, _ := d.Digest()
	w.ApprovalRaw = e.sc.ApprovalFor(dg, e.w.Writer, e.w.Writer.ID)
	e.refusedEnd(w, approvalid.CodeApproverRole)
	stands("w")
	// not for the pinned operation or scope
	e.refusedEnd(e.endInput(*ref, "vcn-ext", "thing-9", "o", ev, func(m map[string]any) { m["operation"] = "other" }), controlledwrite.CodeTargetMismatch)
	e.refusedEnd(e.endInput(*ref, "vcn-ext", "thing-9", "s", ev, func(m map[string]any) { m["scope_id"] = "scope-z" }), controlledwrite.CodeScopeMismatch)
	// not the binding the ledger holds: another object, another logical target, another Decision, an approval that holds none
	e.refusedEnd(e.endInput(*ref, "vcn-ext", "thing-8", "i", ev, nil), controlledwrite.CodeBindingMismatch)
	e.refusedEnd(e.endInput(*ref, "vcn-other", "thing-9", "l", ev, nil), controlledwrite.CodeBindingMismatch)
	e.refusedEnd(e.endInput(*ref, "vcn-ext", "thing-9", "d", ev, func(m map[string]any) { m["binding_decision_digest"] = sha([]byte("another")) }), controlledwrite.CodeBindingMismatch)
	e.refusedEnd(e.endInput(*ref, "vcn-ext", "thing-9", "n", ev, func(m map[string]any) { m["binding_approval_digest"] = sha([]byte("no such")) }), controlledwrite.CodeBindingMismatch)
	assert.Zero(t, e.ej.asked, "the judge is asked only about the binding the ledger holds")
	// evidence that is not the one named, a judge that does not show the object gone, a controller without a judge
	other := good("e")
	other.Evidence = []byte("another read")
	e.refusedEnd(other, controlledwrite.CodeEvidenceMismatch)
	e.ej.err = errors.New("the object is still listed")
	e.refusedEnd(good("j"), controlledwrite.CodeEndNotShown)
	e.ej.err = nil
	plain, err := controlledwrite.New(controlledwrite.Config{Contract: e.a, Ledger: e.led, Target: e.sc.Target, CreateTarget: &e.ct, View: e.w.View})
	require.NoError(t, err)
	_, err = plain.EndBinding(good("p"))
	assert.Equal(t, controlledwrite.CodeEndNotConfigured, controlledwrite.CodeOf(err))
	stands("all")

	// the ending
	first := good("1")
	end, err := e.c.EndBinding(first)
	require.NoError(t, err)
	assert.Empty(t, e.sent, "nothing is sent to the provider")
	st, _ := e.led.State(end.ApprovalDigest)
	assert.Equal(t, approvalledger.StateEnded, st)
	st, _ = e.led.State(ref.ApprovalDigest)
	assert.Equal(t, approvalledger.StateAdopted, st, "the adoption stays as history")
	// repeated, or a second ending of the same binding, is refused: the binding no longer stands, so no approval can end it again
	e.refusedEnd(first, controlledwrite.CodeBindingMismatch)
	e.refusedEnd(good("2"), controlledwrite.CodeBindingMismatch)
	// the delete semantics are unchanged: an ended adoption proves no binding to delete
	e.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	obs := func(o map[string]any) { delete(o, "opts.marker") }
	e.refusedDelete(e.deleteInput("vcn-ext", "thing-9", "d9", approval.OriginAdopted, ref.ApprovalDigest, nil, obs, nil), controlledwrite.CodeBindingNotProven)
	// the same logical role is a new life-cycle: a create is admissible, and it binds a new object
	out := e.mustCreate(e.markedInput("vcn-ext", "again", nil))
	require.True(t, out.Succeeded(), "%+v", out)
	e.bj.id = "thing-new"
	_, err = e.c.BindCreated(controlledwrite.BindInput{CreateApprovalDigest: out.Record.ApprovalDigest, Evidence: []byte("the new read")})
	require.NoError(t, err)
	obj, ok := e.led.BoundObject(out.Record.ApprovalDigest)
	require.True(t, ok)
	assert.Equal(t, controlledwrite.ObjectKey("thing-new"), obj)
	assert.Equal(t, e.ct.Operation+"|create@scope-a/vcn-ext", e.led.LogicalOf(controlledwrite.ObjectKey("thing-new")))
	assert.Empty(t, e.led.LogicalOf(controlledwrite.ObjectKey("thing-9")), "the old object is bound to nothing")
}

// A create that was bound to its object is ended the same way, and the object the ledger holds for it is the one the Decision must name.
func TestAnExternalEndingOfABoundCreateNamesTheObjectTheLedgerHolds(t *testing.T) {
	e := newEndWorld(t)
	made := e.mustCreate(e.markedInput("vcn-made", "1", nil))
	require.True(t, made.Succeeded(), "%+v", made)
	e.sent = nil
	mr := approvalid.Ref{ApprovalDigest: made.Record.ApprovalDigest, DecisionDigest: made.Record.DecisionDigest}
	ev := []byte("reads")
	// not bound yet: no binding is held, so there is nothing to end
	e.refusedEnd(e.endInput(mr, "vcn-made", "thing-made", "u", ev, nil), controlledwrite.CodeBindingMismatch)
	e.bj.id = "thing-made"
	_, err := e.c.BindCreated(controlledwrite.BindInput{CreateApprovalDigest: made.Record.ApprovalDigest, Evidence: []byte("read")})
	require.NoError(t, err)
	e.refusedEnd(e.endInput(mr, "vcn-made", "thing-other", "o", ev, nil), controlledwrite.CodeBindingMismatch)
	end, err := e.c.EndBinding(e.endInput(mr, "vcn-made", "thing-made", "ok", ev, nil))
	require.NoError(t, err)
	assert.Empty(t, e.sent)
	st, _ := e.led.State(end.ApprovalDigest)
	assert.Equal(t, approvalledger.StateEnded, st)
	again := e.mustCreate(e.markedInput("vcn-made", "2", nil))
	require.True(t, again.Succeeded(), "%+v", again)
}
