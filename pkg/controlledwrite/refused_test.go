package controlledwrite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
)

const refusedDigest = "sha256:8888888888888888888888888888888888888888888888888888888888888888"

// notSent is a sender error with the proof that nothing was handed to the transport.
type notSent struct {
	code, digest string
	proven       bool
}

func (e *notSent) Error() string                   { return "refused " + e.code }
func (e *notSent) NotSent() (string, string, bool) { return e.code, e.digest, e.proven }

// failingSender answers every send with err and counts the calls.
type failingSender struct {
	err   error
	calls int
}

func (s *failingSender) Send(context.Context, controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	s.calls++
	return controlledwrite.SendResult{}, s.err
}

// TestRefusedBeforeTheTransportIsNotUncertain: a send error that proves it was decided before the transport is a REFUSED write:
// the Approval is consumed for good, the target is free, nothing needs resolving. Anything that does not prove it stays UNCERTAIN.
func TestRefusedBeforeTheTransportIsNotUncertain(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"proven before the transport", &notSent{"POLICY_BINDING", refusedDigest, true}, controlledwrite.StateRefused},
		{"not proven", &notSent{"POLICY_BINDING", refusedDigest, false}, controlledwrite.StateUncertain},
		{"proven but no interaction digest", &notSent{"POLICY_BINDING", "", true}, controlledwrite.StateUncertain},
		{"proven but a malformed digest", &notSent{"POLICY_BINDING", "x", true}, controlledwrite.StateUncertain},
		{"proven but no code", &notSent{"", refusedDigest, true}, controlledwrite.StateUncertain},
		{"an ordinary error", errors.New("reset"), controlledwrite.StateUncertain},
	}
	for _, c := range cases {
		t.Run("update/"+c.name, func(t *testing.T) {
			e := newEnv(t)
			s := &failingSender{err: c.err}
			e.sender = s
			e.rebuild()
			out, err := e.exec()
			require.NoError(t, err)
			assert.Equal(t, c.want, out.State)
			assert.Equal(t, 1, s.calls)
			st, _ := e.led.State(e.approvalDigest())
			assert.Equal(t, c.want, st)
			// the Approval is consumed whichever it is: it can never be used again
			_, err2 := e.exec()
			require.Error(t, err2)
			assert.Equal(t, 1, s.calls, "no second send")
		})
	}
	t.Run("a wrapped proof is found", func(t *testing.T) {
		e := newEnv(t)
		e.sender = &failingSender{err: errors.Join(errors.New("ctx"), &notSent{"EGRESS_BLOCKED", refusedDigest, true})}
		e.rebuild()
		out, err := e.exec()
		require.NoError(t, err)
		assert.Equal(t, controlledwrite.StateRefused, out.State)
	})
	t.Run("a ledger that cannot record refusals keeps the write UNCERTAIN", func(t *testing.T) {
		e := newEnv(t)
		e.sender = &failingSender{err: &notSent{"POLICY_BINDING", refusedDigest, true}}
		c, err := controlledwrite.New(controlledwrite.Config{Contract: e.a, Ledger: ledgerOnly{e.led}, Target: e.sc.Target, Sender: e.sender,
			View: e.w.View, Now: func() time.Time { return e.now }})
		require.NoError(t, err)
		out, err := c.Execute(context.Background(), e.sc.Input)
		require.NoError(t, err)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
	})
}

// ledgerOnly hides the optional refusal method of a ledger.
type ledgerOnly struct{ controlledwrite.Ledger }

// refusalFailsLedger accepts a refusal in the interface and fails to record it.
type refusalFailsLedger struct{ *approvalledger.Ledger }

func (refusalFailsLedger) MarkRefused(approvalid.Ref, string, string) error {
	return errors.New("disk full")
}

// TestRefusalThatCannotBeRecordedIsAnError: the refusal is proven but the ledger cannot write it: the write is reported
// UNCERTAIN with an error, never as refused, and never silently.
func TestRefusalThatCannotBeRecordedIsAnError(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		e := newEnv(t)
		c, err := controlledwrite.New(controlledwrite.Config{Contract: e.a, Ledger: refusalFailsLedger{e.led}, Target: e.sc.Target,
			Sender: &failingSender{err: &notSent{"POLICY_BINDING", refusedDigest, true}}, View: e.w.View, Now: func() time.Time { return e.now }})
		require.NoError(t, err)
		out, err := c.Execute(context.Background(), e.sc.Input)
		require.Error(t, err)
		require.NotNil(t, out)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
	})
	t.Run("create", func(t *testing.T) {
		cw := newCreateWorld(t)
		c, err := controlledwrite.New(controlledwrite.Config{Contract: cw.a, Ledger: refusalFailsLedger{cw.led}, Target: cw.sc.Target, CreateTarget: &cw.ct, Judge: cw.judge,
			Sender: &failingSender{err: &notSent{"POLICY_BINDING", refusedDigest, true}}, View: cw.w.View, Now: func() time.Time { return cw.env.now }})
		require.NoError(t, err)
		out, _, err := c.ExecuteCreate(context.Background(), cw.createInput("scope-a", "vcn-1", "r1", nil))
		require.Error(t, err)
		require.NotNil(t, out)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
	})
}

// TestCreateRefusedBeforeTheTransportFreesTheLogicalTarget: a refused create is not UNCERTAIN, so the logical target is free:
// a new Approval for the same name can create it. Contrast with TestUncertainCreateIsNotDuplicated.
func TestCreateRefusedBeforeTheTransportFreesTheLogicalTarget(t *testing.T) {
	cw := newCreateWorld(t)
	cw.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, &notSent{"POLICY_BINDING", refusedDigest, true}
	}
	out := cw.mustCreate(cw.createInput("scope-a", "vcn-1", "r1", nil))
	assert.Equal(t, controlledwrite.StateRefused, out.State)
	cw.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}
	second := cw.mustCreate(cw.createInput("scope-a", "vcn-1", "r2", nil))
	assert.True(t, second.Succeeded(), "%+v", second)
	// and it is occupied now: a third create of the same name is refused
	cw.refusedCreate(cw.createInput("scope-a", "vcn-1", "r3", nil), approvalid.CodeTargetOccupied)
}
