package controlledwrite_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
)

// releaseLedger is a ledger that also records the releases asked of it; the real ledger's own rules are its own tests'.
type releaseLedger struct {
	controlledwrite.Ledger
	refs     []approvalid.Ref
	closings []approvalledger.Closing
	fail     error
}

func (l *releaseLedger) Release(ref approvalid.Ref, c approvalledger.Closing) error {
	if l.fail != nil {
		return l.fail
	}
	l.refs, l.closings = append(l.refs, ref), append(l.closings, c)
	return nil
}

// judgeOfState is a judge that answers as told and records what it was asked.
type judgeOfState struct {
	err    error
	asked  int
	update string
}

func (j *judgeOfState) JudgeUpdateState(_ *approval.Decision, updateApproval string, _ *realizationrel.SCS, _ []byte) error {
	j.asked++
	j.update = updateApproval
	return j.err
}

type closeRig struct {
	e        *env
	led      *releaseLedger
	judge    *judgeOfState
	evidence []byte
	c        *controlledwrite.Controller
}

func newCloseRig(t *testing.T) *closeRig {
	t.Helper()
	e := newEnv(t)
	r := &closeRig{e: e, led: &releaseLedger{Ledger: e.led}, judge: &judgeOfState{}, evidence: []byte("the state after the update")}
	r.build(r.led, r.judge)
	return r
}

func (r *closeRig) build(l controlledwrite.Ledger, j controlledwrite.UpdateStateJudge) {
	r.e.t.Helper()
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: r.e.a, Ledger: l, Target: r.e.sc.Target, Sender: r.e.p, UpdateStateJudge: j,
		View: func() (approval.View, error) {
			if r.e.view != nil {
				return r.e.view()
			}
			return r.e.w.View()
		},
		Now: func() time.Time { return r.e.now },
	})
	require.NoError(r.e.t, err)
	r.c = c
}

// input is the closing of the scenario's update; mut changes the closing decision before it is signed.
func (r *closeRig) input(mut func(map[string]any)) controlledwrite.CloseUpdateInput {
	t := r.e.t
	ud, err := approval.ParseDecision(r.e.sc.Input.DecisionRaw)
	require.NoError(t, err)
	udig, err := ud.Digest()
	require.NoError(t, err)
	m := map[string]any{"kind": approval.KindUpdateClose, "update_approval_digest": r.e.approvalDigest(), "update_decision_digest": udig,
		"target": ud.TargetString(), "evidence_digest": sha(r.evidence), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z",
		"bundle_version": r.e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	cd, err := approval.ParseUpdateClose(raw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	r.e.sc.ApprovalNonce = "nonce-close-0123456789ab"
	return controlledwrite.CloseUpdateInput{DecisionRaw: raw, ApprovalRaw: r.e.sc.ApprovalFor(cdig, r.e.w.Approver, r.e.w.Approver.ID),
		UpdateDecisionRaw: r.e.sc.Input.DecisionRaw, SCSRaw: r.e.sc.Input.SCSRaw, Evidence: r.evidence}
}

func (r *closeRig) refused(in controlledwrite.CloseUpdateInput, code string) {
	r.e.t.Helper()
	err := r.c.CloseUpdate(in)
	require.Error(r.e.t, err)
	require.Equal(r.e.t, code, controlledwrite.CodeOf(err), "%v", err)
	require.Empty(r.e.t, r.led.refs, "a refused closing releases nothing")
}

// The closing releases the object of the update it names, once the three statements hold, and the ledger is told the evidence, the closing
// decision and the closing approval.
func TestAnUpdateIsReleasedOnlyByAClosingThatShowsTheStateItAskedFor(t *testing.T) {
	r := newCloseRig(t)
	upd := r.e.approvalDigest()
	in := r.input(nil)
	require.NoError(t, r.c.CloseUpdate(in))
	require.Equal(t, 1, r.judge.asked)
	require.Equal(t, upd, r.judge.update)
	require.Len(t, r.led.refs, 1)
	ud, err := approval.ParseDecision(r.e.sc.Input.DecisionRaw)
	require.NoError(t, err)
	udig, err := ud.Digest()
	require.NoError(t, err)
	require.Equal(t, approvalid.Ref{ApprovalDigest: upd, DecisionDigest: udig, Target: ud.TargetString()}, r.led.refs[0])
	cd, err := approval.ParseUpdateClose(in.DecisionRaw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	require.Equal(t, sha(r.evidence), r.led.closings[0].EvidenceDigest)
	require.Equal(t, cdig, r.led.closings[0].ClosingDigest)
	require.NotEmpty(t, r.led.closings[0].ClosingApprovalDigest)
	require.NotEqual(t, upd, r.led.closings[0].ClosingApprovalDigest, "the closing has an Approval of its own")
}

func TestAClosingIsRefusedWhenItIsNotConfiguredOrNotAuthorised(t *testing.T) {
	r := newCloseRig(t)
	in := r.input(nil)
	r.build(struct{ controlledwrite.Ledger }{r.e.led}, r.judge) // a ledger that cannot release
	require.Equal(t, controlledwrite.CodeUpdateNotConfigured, controlledwrite.CodeOf(r.c.CloseUpdate(in)))
	r.build(r.led, nil) // no judge
	r.refused(in, controlledwrite.CodeUpdateNotConfigured)
	r.build(r.led, r.judge)
	r.e.view = func() (approval.View, error) { return approval.View{}, errors.New("no bundle") }
	r.refused(in, approvalid.CodeHistoricalBundleUnavailable)
	r.e.view = nil
	other := in
	other.ApprovalRaw = r.e.sc.ApprovalFor(func() string {
		cd, _ := approval.ParseUpdateClose(in.DecisionRaw)
		d, _ := cd.Digest()
		return d
	}(), r.e.w.Other, r.e.w.Other.ID)
	err := r.c.CloseUpdate(other)
	require.Error(t, err, "an Approval of a key without the role is no authorisation")
	require.Empty(t, r.led.refs)
	r.e.now = time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	require.Error(t, r.c.CloseUpdate(in), "a closing past its window")
	require.Empty(t, r.led.refs)
	r.e.now = r.e.w.Now
	require.NoError(t, r.c.CloseUpdate(in), "the same closing is accepted in its window")
	require.Equal(t, 1, r.judge.asked)
}

func TestAClosingMustNameTheDecisionTheChangeSetAndTheEvidenceItWasGiven(t *testing.T) {
	r := newCloseRig(t)
	good := r.input(nil)

	in := r.input(func(m map[string]any) { m["update_decision_digest"] = sha([]byte("another")) })
	r.refused(in, controlledwrite.CodeTargetMismatch)

	in = r.input(nil)
	in.UpdateDecisionRaw = []byte(`{"kind":"nonsense"}`)
	require.Error(t, r.c.CloseUpdate(in))
	require.Empty(t, r.led.refs)

	in = r.input(nil)
	in.SCSRaw = []byte(`{"kind":"nonsense"}`)
	require.Error(t, r.c.CloseUpdate(in))
	require.Empty(t, r.led.refs)

	in = r.input(nil)
	other := map[string]any{"kind": realizationrel.KindSCS, "changes": map[string]any{"tags.env": map[string]any{"from": "drift", "to": "dev"}},
		"preserve": map[string]any{"tags.team": "net", "tags.extra": "x", "tags.stamp": "t1"}}
	in.SCSRaw = synthetic.Bytes(t, other)
	r.refused(in, approvalid.CodeSCSDigestMismatch)

	in = r.input(nil)
	in.Evidence = []byte("other evidence")
	r.refused(in, controlledwrite.CodeEvidenceMismatch)

	r.judge.err = errors.New("the evidence shows another state")
	r.refused(good, controlledwrite.CodeUpdateStateNotShown)
	r.judge.err = nil

	r.led.fail = errors.New("the ledger refuses")
	err := r.c.CloseUpdate(good)
	require.Error(t, err)
	require.Empty(t, r.led.refs)
	r.led.fail = nil

	// a Decision of another operation than the pinned one is no update of this controller
	r.e.sc.Decision["target"] = map[string]any{"operation": "another-operation", "resource_id": synthetic.ResourceID, "binding_digest": r.e.sc.Target.BindingDigest}
	r.e.sc.SignDecision()
	in = r.input(nil)
	r.refused(in, controlledwrite.CodeTargetMismatch)
}
