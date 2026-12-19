package controlledwrite_test

import (
	"context"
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
	"centralrelay/pkg/realizationrel"
)

// scriptedAdopt is a judge of an adoption that answers a scripted error.
type scriptedAdopt struct {
	err   error
	asked int
}

func (j *scriptedAdopt) JudgeAdopt(*approval.AdoptDecision, []byte) error {
	j.asked++
	return j.err
}

// scriptedBind is a judge of a create's object that answers a scripted id or error.
type scriptedBind struct {
	id    string
	err   error
	asked []string
}

func (j *scriptedBind) JudgeBind(target, approvalDigest string, _ []byte) (string, error) {
	j.asked = append(j.asked, target+" "+approvalDigest)
	return j.id, j.err
}

// adoptWorld is the delete world with an adoption judge and a binding judge.
type adoptWorld struct {
	*deleteWorld
	aj *scriptedAdopt
	bj *scriptedBind
}

func newAdoptWorld(t *testing.T) *adoptWorld {
	d := newDeleteWorld(t)
	a := &adoptWorld{deleteWorld: d, aj: &scriptedAdopt{}, bj: &scriptedBind{}}
	a.rebuildAdopt()
	return a
}

func (a *adoptWorld) rebuildAdopt() {
	a.t.Helper()
	dt := a.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: a.a, Ledger: a.led, Target: a.sc.Target, CreateTarget: &a.ct, DeleteTarget: &dt, Judge: a.judge, AbsenceJudge: a.absence, AdoptJudge: a.aj, BindJudge: a.bj,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			a.sent = append(a.sent, r)
			return a.answer()
		}),
		View: a.w.View, Now: func() time.Time { return a.env.now },
	})
	require.NoError(a.t, err)
	a.c = c
}

// rebuildAdoptWithoutBind is rebuildAdopt without a binding judge.
func (a *adoptWorld) rebuildAdoptWithoutBind() {
	a.t.Helper()
	dt := a.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: a.a, Ledger: a.led, Target: a.sc.Target, CreateTarget: &a.ct, DeleteTarget: &dt, Judge: a.judge, AbsenceJudge: a.absence, AdoptJudge: a.aj,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) { return a.answer() }),
		View:   a.w.View, Now: func() time.Time { return a.env.now },
	})
	require.NoError(a.t, err)
	a.c = c
}

// adoptInput builds an adoption of resource under name; mut changes the Decision.
func (a *adoptWorld) adoptInput(name, resource, tag string, evidence []byte, mut func(map[string]any)) controlledwrite.AdoptInput {
	t := a.t
	m := map[string]any{"kind": approval.KindAdoptDecision, "operation": a.ct.Operation, "binding_digest": a.ct.BindingDigest, "scope_id": "scope-a", "logical_target": name,
		"resource_id": resource, "evidence_digest": sha(evidence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": a.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	d, err := approval.ParseAdopt(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	a.sc.ApprovalNonce = "nonce-adopt-" + tag + "-0123456789"
	return controlledwrite.AdoptInput{DecisionRaw: raw, ApprovalRaw: a.sc.ApprovalFor(dg, a.w.Approver, a.w.Approver.ID), Evidence: evidence}
}

func (a *adoptWorld) refusedAdopt(in controlledwrite.AdoptInput, code string) {
	a.t.Helper()
	ref, err := a.c.Adopt(in)
	require.Error(a.t, err)
	assert.Nil(a.t, ref)
	assert.Equal(a.t, code, controlledwrite.CodeOf(err))
	assert.Empty(a.t, a.sent, "an adoption never reaches the provider")
}

// An adoption is an authorised binding, never a provider write: it occupies the logical target, refuses a conflicting, repeated or
// unauthorised one, and the delete of the adopted object rests on the ledger's ADOPTED entry.
func TestAnAdoptionIsAnAuthorisedBindingNotAWrite(t *testing.T) {
	a := newAdoptWorld(t)
	ev := []byte("host list read")
	good := func(tag string) controlledwrite.AdoptInput { return a.adoptInput("vcn-ext", "thing-9", tag, ev, nil) }

	// unauthorised: the writer key, a Decision of another target, another scope, another evidence, a judge that does not show the object
	w := good("w")
	d, _ := approval.ParseAdopt(w.DecisionRaw)
	dg, _ := d.Digest()
	w.ApprovalRaw = a.sc.ApprovalFor(dg, a.w.Writer, a.w.Writer.ID)
	a.refusedAdopt(w, approvalid.CodeApproverRole)
	a.refusedAdopt(a.adoptInput("vcn-ext", "thing-9", "o", ev, func(m map[string]any) { m["operation"] = "other" }), controlledwrite.CodeTargetMismatch)
	a.refusedAdopt(a.adoptInput("vcn-ext", "thing-9", "b", ev, func(m map[string]any) { m["binding_digest"] = sha([]byte("x")) }), controlledwrite.CodeTargetMismatch)
	a.refusedAdopt(a.adoptInput("vcn-ext", "thing-9", "s", ev, func(m map[string]any) { m["scope_id"] = "scope-z" }), controlledwrite.CodeScopeMismatch)
	other := good("e")
	other.Evidence = []byte("another read")
	a.refusedAdopt(other, controlledwrite.CodeEvidenceMismatch)
	a.aj.err = errors.New("not listed")
	a.refusedAdopt(good("j"), controlledwrite.CodeAdoptNotShown)
	a.aj.err = nil
	// a controller without an adoption judge or create target adopts nothing
	plain, err := controlledwrite.New(controlledwrite.Config{Contract: a.a, Ledger: a.led, Target: a.sc.Target, CreateTarget: &a.ct, View: a.w.View})
	require.NoError(t, err)
	_, err = plain.Adopt(good("p"))
	assert.Equal(t, controlledwrite.CodeAdoptNotConfigured, controlledwrite.CodeOf(err))
	// an update Decision is never an adoption
	_, err = a.c.Adopt(controlledwrite.AdoptInput{DecisionRaw: a.sc.Input.DecisionRaw, ApprovalRaw: a.sc.Input.ApprovalRaw, Evidence: ev})
	assert.Equal(t, approvalid.CodeDecisionMalformed, controlledwrite.CodeOf(err))

	// the adoption: nothing is sent, the binding is on the ledger
	first := good("1")
	ref, err := a.c.Adopt(first)
	require.NoError(t, err)
	assert.Empty(t, a.sent)
	st, _ := a.led.State(ref.ApprovalDigest)
	assert.Equal(t, approvalledger.StateAdopted, st)
	obj, logical, ok := a.led.Binding(ref.ApprovalDigest)
	require.True(t, ok)
	assert.Equal(t, controlledwrite.ObjectKey("thing-9"), obj)
	assert.Equal(t, a.ct.Operation+"|create@scope-a/vcn-ext", logical)
	// repeated, conflicting: the same Approval, the same binding again, the name for another object, the object under another name, a create of the name
	a.refusedAdopt(first, approvalid.CodeAlreadyConsumed)
	a.refusedAdopt(good("2"), approvalid.CodeTargetOccupied)
	a.refusedAdopt(a.adoptInput("vcn-ext", "thing-8", "3", ev, nil), approvalid.CodeTargetOccupied)
	a.refusedAdopt(a.adoptInput("vcn-other", "thing-9", "4", ev, nil), approvalid.CodeTargetOccupied)
	a.refusedCreate(a.markedInput("vcn-ext", "c", nil), approvalid.CodeTargetOccupied)

	// the delete: an adoption that is not on the ledger, one for another object, or none is not a proof; the right one is
	a.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	obs := func(o map[string]any) { delete(o, "opts.marker") }
	a.refusedDelete(a.deleteInput("vcn-ext", "thing-9", "d1", approval.OriginAdopted, sha([]byte("no such adoption")), nil, obs, nil), controlledwrite.CodeBindingNotProven)
	a.refusedDelete(a.deleteInput("vcn-ext", "thing-8", "d2", approval.OriginAdopted, ref.ApprovalDigest, nil, obs, nil), controlledwrite.CodeBindingNotProven)
	a.refusedDelete(a.deleteInput("vcn-other", "thing-9", "d3", approval.OriginAdopted, ref.ApprovalDigest, nil, obs, nil), controlledwrite.CodeBindingNotProven)
	in := a.deleteInput("vcn-ext", "thing-9", "d4", approval.OriginAdopted, ref.ApprovalDigest, nil, obs, nil)
	out, _, err := a.del(in)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	a.sent = nil
	// accepted is not the end: the name stays occupied and the object bound until the closing
	a.refusedAdopt(good("5"), approvalid.CodeTargetOccupied)
	require.NoError(t, a.c.Close(a.closeInput(in, "a", []byte("e"), nil)))
	st, _ = a.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)
	_, err = a.c.Adopt(good("6")) // freed: a new Approval binds it again
	require.NoError(t, err)
}

// A binding is not a statement about the object's state: an object that is not what a desired state asks for is adopted all the same.
func TestAnAdoptionSaysNothingOfTheObjectsState(t *testing.T) {
	a := newAdoptWorld(t)
	_ = realizationrel.KindSCS
	ref, err := a.c.Adopt(a.adoptInput("vcn-drift", "thing-d", "1", []byte("read of a drifted object"), nil))
	require.NoError(t, err)
	require.NotNil(t, ref)
	_ = context.Background
}

// A logical name that a CIC create occupies is not adopted, and one an adoption occupies is not created: one occupation model for both.
func TestACreatedNameIsNotAdoptedAndAnAdoptedNameIsNotCreated(t *testing.T) {
	a := newAdoptWorld(t)
	out := a.mustCreate(a.markedInput("vcn-made", "1", nil))
	require.True(t, out.Succeeded(), "%+v", out)
	a.sent = nil
	a.refusedAdopt(a.adoptInput("vcn-made", "thing-7", "m", []byte("read"), nil), approvalid.CodeTargetOccupied)
	a.bj.id = "thing-made"
	_, err := a.c.BindCreated(controlledwrite.BindInput{CreateApprovalDigest: out.Record.ApprovalDigest, Evidence: []byte("read")})
	require.NoError(t, err)
	_, err = a.c.Adopt(a.adoptInput("vcn-taken", "thing-6", "t", []byte("read"), nil))
	require.NoError(t, err)
	a.refusedCreate(a.markedInput("vcn-taken", "2", nil), approvalid.CodeTargetOccupied)
}
