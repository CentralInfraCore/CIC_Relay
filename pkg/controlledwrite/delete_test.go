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

// scriptedAbsence is an AbsenceJudge whose answer a test sets; it records what it was asked.
type scriptedAbsence struct {
	err   error
	asked int
}

func (j *scriptedAbsence) JudgeAbsence(*approval.DeleteDecision, string, *approval.AbsenceCloseDecision, []byte) error {
	j.asked++
	return j.err
}

// deleteWorld is the create world with a delete target and a scripted judge of absence.
type deleteWorld struct {
	*createWorld
	dt      controlledwrite.DeleteTarget
	absence *scriptedAbsence
}

func newDeleteWorld(t *testing.T) *deleteWorld {
	cw := newCreateWorld(t)
	cw.ct.CorrelationPath = "opts.marker"
	d := &deleteWorld{createWorld: cw, absence: &scriptedAbsence{}}
	d.dt = controlledwrite.DeleteTarget{Operation: "delete-synthetic", Method: "DELETE", PathTemplate: "/synthetic/things/" + controlledwrite.ResourcePlaceholder,
		BindingDigest: sha([]byte("delete-binding")), AbsenceOperation: "list-things", MinObservations: 1, DependentsPath: "dependents",
		AcceptedStatuses: []int{202, 204}, RefusedStatuses: []int{409, 412}}
	d.rebuildDelete()
	return d
}

// withDeleteJudge gives the controller the judge of an UNCERTAIN delete (nil takes it away).
func (d *deleteWorld) withDeleteJudge(j controlledwrite.EvidenceJudge) {
	d.t.Helper()
	dt := d.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, DeleteTarget: &dt, Judge: d.judge, DeleteJudge: j, AbsenceJudge: d.absence,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			d.sent = append(d.sent, r)
			return d.answer()
		}),
		View: d.w.View, Now: func() time.Time { return d.env.now },
	})
	require.NoError(d.t, err)
	d.c = c
}

func (d *deleteWorld) rebuildDelete() {
	d.t.Helper()
	dt := d.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, DeleteTarget: &dt, Judge: d.judge, AbsenceJudge: d.absence,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			d.sent = append(d.sent, r)
			return d.answer()
		}),
		View: d.w.View, Now: func() time.Time { return d.env.now },
	})
	require.NoError(d.t, err)
	d.c = c
}

// observedOf is the observed projection of a bound object.
func observedOf(name, marker string) map[string]any {
	return map[string]any{"opts.scope": "scope-a", "opts.name": name, "opts.marker": marker, "dependents": []any{}}
}

// deleteInput builds a valid delete of the object resource that is bound to name, with the origin and its evidence; mut changes the
// Decision, obs the observed projection, mod the module's request.
func (d *deleteWorld) deleteInput(name, resource, tag, origin, evidence string, mut func(map[string]any), obs func(map[string]any), mod func(*controlledwrite.ModuleRequest)) controlledwrite.DeleteInput {
	t := d.t
	o := observedOf(name, evidence)
	if obs != nil {
		obs(o)
	}
	obsRaw := synthetic.Bytes(t, o)
	po, err := realizationrel.ParseObserved(obsRaw)
	require.NoError(t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(t, err)
	dec := map[string]any{
		"kind": approval.KindDeleteDecision, "scope_id": "scope-a", "logical_target": name, "operation": d.dt.Operation, "resource_id": resource,
		"binding_digest": d.dt.BindingDigest, "observe_digest": od, "etag": "etag-del", "member_contract_digest": d.a.Digest(), "derivation_id": realizationrel.DeriveDeleteID,
		"binding_origin": origin, "binding_evidence": evidence, "declared_effects": []any{}, "absence_operation": "list-things", "min_observations": 1,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version,
	}
	if mut != nil {
		mut(dec)
	}
	decRaw := synthetic.Bytes(t, dec)
	dd, err := approval.ParseDeleteDecision(decRaw)
	require.NoError(t, err)
	dg, err := dd.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-delete-" + tag + "-0123456789"
	in := controlledwrite.DeleteInput{DecisionRaw: decRaw, ApprovalRaw: d.sc.ApprovalFor(dg, d.w.Approver, d.w.Approver.ID), ObservedRaw: obsRaw,
		Module: controlledwrite.ModuleRequest{Method: "DELETE", Path: "/synthetic/things/" + resource, Headers: map[string]string{"if-match": "etag-del"}}}
	if mod != nil {
		mod(&in.Module)
	}
	return in
}

func (d *deleteWorld) del(in controlledwrite.DeleteInput) (*controlledwrite.Outcome, *controlledwrite.DeleteInfo, error) {
	return d.c.ExecuteDelete(context.Background(), in)
}

func (d *deleteWorld) refusedDelete(in controlledwrite.DeleteInput, code string) {
	d.t.Helper()
	before := len(d.sent)
	out, _, err := d.del(in)
	require.Nil(d.t, out)
	require.Equal(d.t, code, controlledwrite.CodeOf(err), "%v", err)
	require.Equal(d.t, before, len(d.sent), "nothing may be sent on a refusal")
}

// createdVCN makes a create under the marker and returns the digest that is the marker.
func (d *deleteWorld) createdVCN(name, tag string) string {
	d.t.Helper()
	out := d.mustCreate(d.markedInput(name, tag, nil))
	require.True(d.t, out.Succeeded(), "%+v", out)
	return out.Record.ApprovalDigest
}

// closeInput builds the closing of the delete approved by delApproval with decision raw delDec, on the evidence.
func (d *deleteWorld) closeInput(delIn controlledwrite.DeleteInput, tag string, evidence []byte, mut func(map[string]any)) controlledwrite.CloseInput {
	t := d.t
	dd, err := approval.ParseDeleteDecision(delIn.DecisionRaw)
	require.NoError(t, err)
	ddig, err := dd.Digest()
	require.NoError(t, err)
	pa, err := approval.ParseApproval(delIn.ApprovalRaw)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	m := map[string]any{"kind": approval.KindAbsenceClose, "delete_approval_digest": ad, "delete_decision_digest": ddig, "target": dd.TargetString(), "class": approval.AbsenceConfirmed,
		"evidence_digest": sha(evidence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	cd, err := approval.ParseAbsenceClose(raw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-close-" + tag + "-0123456789"
	return controlledwrite.CloseInput{DecisionRaw: raw, ApprovalRaw: d.sc.ApprovalFor(cdig, d.w.Approver, d.w.Approver.ID), DeleteDecisionRaw: delIn.DecisionRaw, Evidence: evidence}
}

// The whole delete: the create that bound the object, the delete the Decision names, the provider's acceptance that is not the end,
// the closing that is, and only then the logical target is free again.
func TestADeleteIsRequestedNotCompletedAndTheNameIsFreedOnlyByTheClosing(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.sent = nil
	d.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 202, OpcRequestID: "opc-d", InteractionDigest: sha([]byte("rec-d"))}, nil
	}
	in := d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil)
	out, info, err := d.del(in)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	assert.False(t, out.Succeeded(), "the provider's acceptance is not a completed write")
	assert.Equal(t, "thing-1", info.ResourceID)
	require.Len(t, d.sent, 1)
	s := d.sent[0]
	assert.Equal(t, "DELETE", s.Method)
	assert.Equal(t, "/synthetic/things/thing-1", s.Path)
	assert.Equal(t, map[string]string{"if-match": "etag-del"}, s.Headers, "the host's headers: the condition and nothing else")
	assert.Empty(t, s.Body)
	assert.Equal(t, "delete-synthetic", s.Intent.Operation)
	assert.Equal(t, "thing-1", s.Intent.ResourceID)
	assert.Equal(t, out.Record.ApprovalDigest, s.Intent.ApprovalDigest)
	st, _ := d.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateRequested, st)

	// nothing is free: not the name, not the object
	d.refusedCreate(d.markedInput("vcn-main", "2", nil), approvalid.CodeTargetOccupied)
	again := d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil)
	d.refusedDelete(again, approvalid.CodeTargetOccupied)

	// the closing: evidence that is not the Decision's, a judge that is not satisfied, and a closing of a delete that is not this one
	ev := []byte(`{"absence":"shown"}`)
	assertClose := func(in controlledwrite.CloseInput, code string) {
		t.Helper()
		err := d.c.Close(in)
		require.Error(t, err)
		assert.Equal(t, code, controlledwrite.CodeOf(err), "%v", err)
		st, _ := d.led.State(out.Record.ApprovalDigest)
		assert.Equal(t, approvalledger.StateRequested, st, "nothing was released")
	}
	assertClose(d.closeInput(in, "a", []byte("other evidence"), func(m map[string]any) { m["evidence_digest"] = sha(ev) }), controlledwrite.CodeEvidenceMismatch)
	d.absence.err = errors.New("the listing still shows it")
	assertClose(d.closeInput(in, "b", ev, nil), controlledwrite.CodeAbsenceNotShown)
	d.absence.err = nil
	assertClose(d.closeInput(in, "c", ev, func(m map[string]any) { m["delete_decision_digest"] = sha([]byte("another")) }), controlledwrite.CodeTargetMismatch)
	assertClose(d.closeInput(in, "d", ev, func(m map[string]any) { m["target"] = "delete-synthetic|delete@scope-a/vcn-main/thing-2" }), controlledwrite.CodeTargetMismatch)
	d.refusedCreate(d.markedInput("vcn-main", "3", nil), approvalid.CodeTargetOccupied)

	require.NoError(t, d.c.Close(d.closeInput(in, "e", ev, nil)))
	st, _ = d.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)
	// the closing approval is consumed
	assert.Error(t, d.c.Close(d.closeInput(in, "e", ev, nil)))
	d.sent = nil
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 201}, nil }
	require.True(t, d.mustCreate(d.markedInput("vcn-main", "4", nil)).Succeeded(), "the logical target is free again")
}

// No judge, no closing: without evidence that shows the absence nothing is released, whoever signed.
func TestNoJudgeOfAbsenceReleasesNothing(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 204}, nil }
	in := d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil)
	_, _, err := d.del(in)
	require.NoError(t, err)
	d.absence = nil
	c, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, DeleteTarget: &d.dt, Sender: senderFunc(func(controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, nil
	}),
		View: d.w.View, Now: func() time.Time { return d.env.now }})
	require.NoError(t, err)
	err = c.Close(d.closeInput(in, "a", []byte("e"), nil))
	assert.Equal(t, controlledwrite.CodeAbsenceNotShown, controlledwrite.CodeOf(err))
	d.refusedCreate(d.markedInput("vcn-main", "2", nil), approvalid.CodeTargetOccupied)
}

// What the Decision must be, and what the host must be shown, before anything is reserved or sent.
func TestADeleteIsRefusedBeforeAnythingIsReservedOrSent(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.sent = nil
	good := func(tag string, mut func(map[string]any), obs func(map[string]any), mod func(*controlledwrite.ModuleRequest)) controlledwrite.DeleteInput {
		return d.deleteInput("vcn-main", "thing-1", tag, approval.OriginCreate, marker, mut, obs, mod)
	}
	for name, tc := range map[string]struct {
		in   controlledwrite.DeleteInput
		code string
	}{
		"another operation":            {good("a", func(m map[string]any) { m["operation"] = "update-synthetic" }, nil, nil), controlledwrite.CodeTargetMismatch},
		"another binding":              {good("b", func(m map[string]any) { m["binding_digest"] = sha([]byte("x")) }, nil, nil), controlledwrite.CodeTargetMismatch},
		"a scope not pinned":           {good("c", func(m map[string]any) { m["scope_id"] = "scope-z" }, nil, nil), controlledwrite.CodeScopeNotAllowed},
		"effects the contract lacks":   {good("d", func(m map[string]any) { m["declared_effects"] = []any{"boot_volume"} }, nil, nil), controlledwrite.CodeEffectsMismatch},
		"another absence read":         {good("e", func(m map[string]any) { m["absence_operation"] = "list-others" }, nil, nil), controlledwrite.CodeTargetMismatch},
		"another derivation":           {good("f", func(m map[string]any) { m["derivation_id"] = realizationrel.DerivationID }, nil, nil), approvalid.CodeDerivationUnsupported},
		"another contract":             {good("g", func(m map[string]any) { m["member_contract_digest"] = sha([]byte("c")) }, nil, nil), ""},
		"a state that is not digested": {good("h", func(m map[string]any) { m["observe_digest"] = sha([]byte("o")) }, nil, nil), approvalid.CodeObserveDigestUnbound},
		"another name observed":        {good("i", nil, func(o map[string]any) { o["opts.name"] = "other" }, nil), controlledwrite.CodeLogicalTargetMismatch},
		"another scope observed":       {good("j", nil, func(o map[string]any) { o["opts.scope"] = "scope-b" }, nil), controlledwrite.CodeScopeMismatch},
		"another create's marker":      {good("k", nil, func(o map[string]any) { o["opts.marker"] = sha([]byte("m")) }, nil), controlledwrite.CodeBindingNotProven},
		"no marker observed":           {good("l", nil, func(o map[string]any) { delete(o, "opts.marker") }, nil), controlledwrite.CodeBindingNotProven},
		"dependents of the object":     {good("m", nil, func(o map[string]any) { o["dependents"] = []any{"subnet-1"} }, nil), controlledwrite.CodeDependentsPresent},
		"a PUT instead":                {good("n", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Method = "PUT" }), controlledwrite.CodeMethodMismatch},
		"another object's path":        {good("o", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Path = "/synthetic/things/thing-2" }), controlledwrite.CodePathMismatch},
		"a body":                       {good("p", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Body = []byte("{}") }), controlledwrite.CodeBodyForbidden},
		"a content-type":               {good("q", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Headers["content-type"] = "application/json" }), controlledwrite.CodeHeaderForbidden},
		"no if-match":                  {good("r", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Headers = map[string]string{} }), controlledwrite.CodeIfMatchMissing},
		"another etag":                 {good("s", nil, nil, func(r *controlledwrite.ModuleRequest) { r.Headers["if-match"] = "etag-other" }), controlledwrite.CodeIfMatchMismatch},
	} {
		out, _, err := d.del(tc.in)
		require.Nil(t, out, name)
		require.Error(t, err, name)
		if tc.code != "" {
			assert.Equal(t, tc.code, controlledwrite.CodeOf(err), "%s: %v", name, err)
		}
		assert.Empty(t, d.sent, name)
	}
	// an object that is not the create's: the origin says create, the evidence is another approval
	other := d.deleteInput("vcn-main", "thing-1", "t", approval.OriginCreate, sha([]byte("someone-else")), nil, func(o map[string]any) { o["opts.marker"] = sha([]byte("someone-else")) }, nil)
	d.refusedDelete(other, approvalid.CodeBadRef)
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	out, _, err := d.del(good("z", nil, nil, nil))
	require.NoError(t, err, "positive control")
	assert.Equal(t, controlledwrite.StateRequested, out.State)
}

// An unknown outcome of a delete blocks the object for every operation, across a restart of the ledger, and nothing resolves it by
// time or by another approval.
func TestAnUncertainDeleteBlocksTheObjectForEveryOperation(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	out, _, err := d.del(d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateUncertain, out.State)
	d.sent = nil
	d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil), approvalid.CodeTargetUncertain)
	// an update of the same object (the scenario's resource) is refused by the object lock, whatever its operation
	require.Equal(t, synthetic.ResourceID, "thing-1")
	_, err = d.exec()
	assert.Equal(t, approvalid.CodeTargetUncertain, controlledwrite.CodeOf(err), "%v", err)
	assert.Empty(t, d.sent)
	d.refusedCreate(d.markedInput("vcn-main", "5", nil), approvalid.CodeTargetOccupied)
}

// The other way round: an unresolved UNCERTAIN update blocks a delete of the same object.
func TestAnUncertainUpdateBlocksADeleteOfTheSameObject(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	out, err := d.exec()
	require.NoError(t, err)
	require.Equal(t, controlledwrite.StateUncertain, out.State)
	d.sent = nil
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil), approvalid.CodeTargetUncertain)
}

// A provider that did not accept the delete leaves the object and the name as they were; a delete the host refused before the
// transport frees the object for a new Approval.
func TestADeleteTheProviderDidNotAcceptReleasesNothing(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 412}, nil }
	in := d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil)
	out, _, err := d.del(in)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateCompleted, out.State)
	assert.True(t, out.Conflict)
	assert.False(t, out.Succeeded())
	err = d.c.Close(d.closeInput(in, "a", []byte("e"), nil))
	assert.Equal(t, approvalid.CodeNotUncertain, controlledwrite.CodeOf(err), "%v", err)
	d.refusedCreate(d.markedInput("vcn-main", "2", nil), approvalid.CodeTargetOccupied)
	// the object is free for a new Approval, with the etag the operator observes again
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	out, _, err = d.del(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
}

func TestTheDeleteTargetIsPinnedBeforeTheControllerStarts(t *testing.T) {
	d := newDeleteWorld(t)
	for name, mut := range map[string]func(*controlledwrite.DeleteTarget){
		"not DELETE":        func(x *controlledwrite.DeleteTarget) { x.Method = "POST" },
		"no placeholder":    func(x *controlledwrite.DeleteTarget) { x.PathTemplate = "/synthetic/things" },
		"no absence read":   func(x *controlledwrite.DeleteTarget) { x.AbsenceOperation = "" },
		"no observation":    func(x *controlledwrite.DeleteTarget) { x.MinObservations = 0 },
		"the update's name": func(x *controlledwrite.DeleteTarget) { x.Operation = d.sc.Target.Operation },
		"the create's name": func(x *controlledwrite.DeleteTarget) { x.Operation = d.ct.Operation },
		"effects unsorted":  func(x *controlledwrite.DeleteTarget) { x.Effects = []string{"b", "a"} },
		"a bad binding":     func(x *controlledwrite.DeleteTarget) { x.BindingDigest = "x" },
	} {
		dt := d.dt
		mut(&dt)
		_, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, DeleteTarget: &dt, View: d.w.View})
		assert.Error(t, err, name)
	}
	_, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, DeleteTarget: &d.dt, View: d.w.View})
	assert.Error(t, err, "a delete target needs a create target")
	// a controller without a delete target performs none
	plain, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, View: d.w.View})
	require.NoError(t, err)
	_, _, err = plain.ExecuteDelete(context.Background(), d.deleteInput("vcn-main", "thing-1", "z", approval.OriginAdopted, sha([]byte("e")), nil, nil, nil))
	assert.Equal(t, controlledwrite.CodeDeleteNotConfigured, controlledwrite.CodeOf(err))
	_ = strings.TrimSpace
}

// A Decision may ask for more observations of the absence than the operator pinned, never fewer.
func TestADecisionAsksForNoFewerObservationsThanTheOperatorPinned(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.sent = nil
	d.dt.MinObservations = 2
	d.rebuildDelete()
	d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil), controlledwrite.CodeTargetMismatch)
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	more := d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, func(m map[string]any) { m["min_observations"] = 3 }, nil, nil)
	out, _, err := d.del(more)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
}

// uncertainDelete leaves an UNCERTAIN delete of thing-1 and returns its input and outcome.
func (d *deleteWorld) uncertainDelete(marker string) (controlledwrite.DeleteInput, *controlledwrite.Outcome) {
	d.t.Helper()
	d.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	in := d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil)
	out, _, err := d.del(in)
	require.NoError(d.t, err)
	require.Equal(d.t, controlledwrite.StateUncertain, out.State)
	d.sent = nil
	return in, out
}

const deleteTargetString = "delete-synthetic|delete@scope-a/vcn-main/thing-1"

// An UNCERTAIN delete is resolved through the Resolution mechanism, by evidence of what became of the request, and that is its own
// statement: accepted does not mean gone, and the logical target stays held until a signed closing on verified absence frees it.
func TestAnUncertainDeleteResolvedAsAcceptedIsNotYetGone(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	in, out := d.uncertainDelete(marker)
	j := &scriptedJudge{}
	d.withDeleteJudge(j)
	ev := []byte("the host's record of the DELETE: 202")
	require.NoError(t, d.c.Resolve(d.resolutionInput(out, deleteTargetString, "EFFECTED", ev, "d1", d.w.Approver)))
	assert.Equal(t, 1, j.asked, "the delete judge, not the create judge, was asked")
	assert.Equal(t, 0, d.judge.asked)
	st, _ := d.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateResolved, st)
	// accepted is not gone: the object is held for every operation and the name is still taken
	d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil), approvalid.CodeTargetOccupied)
	_, err := d.exec()
	assert.Error(t, err)
	d.refusedCreate(d.markedInput("vcn-main", "5", nil), approvalid.CodeTargetOccupied)
	// only a verified absence under a signed closing frees the name, as for a delete that was never uncertain
	require.NoError(t, d.c.Close(d.closeInput(in, "a", []byte("absence"), nil)))
	st, _ = d.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)
	d.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}
	require.True(t, d.mustCreate(d.markedInput("vcn-main", "6", nil)).Succeeded())
}

// The judge's refusal, a missing judge and a target that is not the pinned delete's leave the delete blocked: with no evidence of what
// became of the request, nothing is decided, and the absence of the object is not that evidence.
func TestAnUncertainDeleteStaysBlockedWithoutEvidenceOfTheRequest(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	_, out := d.uncertainDelete(marker)
	ev := []byte("absent now")
	blocked := func(label string) {
		st, _ := d.led.State(out.Record.ApprovalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, label)
		d.refusedDelete(d.deleteInput("vcn-main", "thing-1", label, approval.OriginCreate, marker, nil, nil, nil), approvalid.CodeTargetUncertain)
	}
	// no judge for deletes: the create judge, which a listing may satisfy, is never asked
	d.judge.err = nil
	err := d.c.Resolve(d.resolutionInput(out, deleteTargetString, "EFFECTED", ev, "x1", d.w.Approver))
	assert.Equal(t, controlledwrite.CodeEvidenceUnavailable, controlledwrite.CodeOf(err), "%v", err)
	assert.Equal(t, 0, d.judge.asked)
	blocked("a")
	// a judge that finds the evidence does not show it
	d.withDeleteJudge(&scriptedJudge{err: errors.New("no record of the request")})
	err = d.c.Resolve(d.resolutionInput(out, deleteTargetString, "EFFECTED", ev, "x2", d.w.Approver))
	assert.Equal(t, controlledwrite.CodeEvidenceRejected, controlledwrite.CodeOf(err), "%v", err)
	blocked("b")
	// evidence that is not the evidence the Decision names
	d.withDeleteJudge(&scriptedJudge{})
	rin := d.resolutionInput(out, deleteTargetString, "EFFECTED", ev, "x3", d.w.Approver)
	rin.Evidence = []byte("other")
	assert.Equal(t, controlledwrite.CodeEvidenceMismatch, controlledwrite.CodeOf(d.c.Resolve(rin)))
	blocked("c")
	// a delete of a scope or operation the operator did not pin
	for _, tg := range []string{"delete-synthetic|delete@scope-z/vcn-main/thing-1", "other-op|delete@scope-a/vcn-main/thing-1"} {
		err = d.c.Resolve(d.resolutionInput(out, tg, "EFFECTED", ev, "x4", d.w.Approver))
		assert.Equal(t, controlledwrite.CodeResolutionTargetMismatch, controlledwrite.CodeOf(err), tg)
	}
	blocked("d")
	// an Approval of the wrong role
	assert.Error(t, d.c.Resolve(d.resolutionInput(out, deleteTargetString, "EFFECTED", ev, "x5", d.w.Writer)))
	blocked("e")
}

// A request the provider definitely refused frees the object for a new Approval, and only that: the logical target stays taken, because
// nothing was removed.
func TestAnUncertainDeleteResolvedAsRefusedFreesTheObjectNotTheName(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	_, out := d.uncertainDelete(marker)
	d.withDeleteJudge(&scriptedJudge{})
	require.NoError(t, d.c.Resolve(d.resolutionInput(out, deleteTargetString, "NOT_EFFECTED", []byte("412"), "n1", d.w.Approver)))
	st, _ := d.led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateResolved, st)
	d.refusedCreate(d.markedInput("vcn-main", "5", nil), approvalid.CodeTargetOccupied)
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	nout, _, err := d.del(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, nout.State)
}

// What the provider's answer means is the pinned semantics of the delete operation, not the class of the status: an answer the operation
// pins as neither acceptance nor refusal leaves the delete UNCERTAIN and its object blocked, whatever its class.
func TestOnlyThePinnedAnswersDecideADelete(t *testing.T) {
	for status, want := range map[int]string{202: controlledwrite.StateRequested, 204: controlledwrite.StateRequested, 409: controlledwrite.StateCompleted,
		412: controlledwrite.StateCompleted, 200: controlledwrite.StateUncertain, 201: controlledwrite.StateUncertain, 404: controlledwrite.StateUncertain,
		400: controlledwrite.StateUncertain, 403: controlledwrite.StateUncertain} {
		d := newDeleteWorld(t)
		marker := d.createdVCN("vcn-main", "1")
		st := status
		d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: st}, nil }
		out, _, err := d.del(d.deleteInput("vcn-main", "thing-1", "1", approval.OriginCreate, marker, nil, nil, nil))
		require.NoError(t, err)
		assert.Equal(t, want, out.State, "status %d", status)
		if want == controlledwrite.StateUncertain {
			assert.Equal(t, status, out.Record.Status, "the answer the controller saw is kept in the outcome")
			d.sent = nil
			d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, nil, nil), approvalid.CodeTargetUncertain)
		}
	}
}

// The delete target is refused at start-up without the pinned answers, or with pins that overlap or are out of order.
func TestTheDeleteTargetNeedsItsPinnedAnswers(t *testing.T) {
	for name, mut := range map[string]func(*controlledwrite.DeleteTarget){
		"no accepted":  func(x *controlledwrite.DeleteTarget) { x.AcceptedStatuses = nil },
		"no refused":   func(x *controlledwrite.DeleteTarget) { x.RefusedStatuses = nil },
		"overlap":      func(x *controlledwrite.DeleteTarget) { x.RefusedStatuses = []int{202, 412} },
		"unsorted":     func(x *controlledwrite.DeleteTarget) { x.AcceptedStatuses = []int{204, 202} },
		"duplicate":    func(x *controlledwrite.DeleteTarget) { x.AcceptedStatuses = []int{202, 202} },
		"out of range": func(x *controlledwrite.DeleteTarget) { x.RefusedStatuses = []int{99} },
	} {
		d := newDeleteWorld(t)
		mut(&d.dt)
		dt := d.dt
		_, err := controlledwrite.New(controlledwrite.Config{Contract: d.a, Ledger: d.led, Target: d.sc.Target, CreateTarget: &d.ct, DeleteTarget: &dt, View: d.w.View})
		assert.Error(t, err, name)
	}
}

// F-04 (independent review), measured at the delete gate: what the dependents pin does with the observed state it is given. Dependents listed
// are refused and an empty list is allowed (the pinned mechanism works). The field being ABSENT is allowed too: the gate does not tell "the host
// read no dependents" from "nothing read dependents", so a kind whose observation carries no dependents read is not protected by this pin. This
// test states that limit; closing it needs a producer of the dependents read (a companion observation), which is a decision of the owner.
func TestTheDependentsPinProtectsOnlyWhereTheObservationCarriesTheList(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	// negative control: a listed dependent is refused before anything is sent
	sentBefore := len(d.sent)
	d.refusedDelete(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, func(o map[string]any) { o["dependents"] = []any{"subnet-1"} }, nil), controlledwrite.CodeDependentsPresent)
	assert.Len(t, d.sent, sentBefore)
	// measured limit: the same observation without the dependents field is not refused for it
	out, _, err := d.del(d.deleteInput("vcn-main", "thing-1", "3", approval.OriginCreate, marker, nil, func(o map[string]any) { delete(o, "dependents") }, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State, "an absent dependents list is not read as unproven")
}
