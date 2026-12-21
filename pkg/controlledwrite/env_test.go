package controlledwrite_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
)

// env is one synthetic world wired exactly as the relay wires it: the trust bundle is admitted through Admit, the retained
// bytes store and Commit, the View comes from ViewFrom, the ledger is the real file-backed one and the sender is the SYNTHETIC
// provider.
type env struct {
	t   *testing.T
	w   *synthetic.World
	p   *synthetic.Provider
	a   *realizationrel.Admitted
	led *approvalledger.Ledger
	sc  *synthetic.Scenario
	c   *controlledwrite.Controller
	now time.Time
	// sender is what the controller sends through; the provider by default.
	sender controlledwrite.Sender
	// view overrides the world's view when set.
	view func() (approval.View, error)
}

// newEnv builds the world at bundle version 5 with the standard scenario and a controller around the synthetic provider.
func newEnv(t *testing.T) *env {
	t.Helper()
	w := synthetic.NewWorld(t)
	w.MustAdmit(w.BundleJSON(5, nil, -1))
	p := synthetic.NewProvider()
	a, _, _ := synthetic.PinnedContract(t, synthetic.ContractDoc())
	led, err := approvalledger.Open(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = led.Close() })
	e := &env{t: t, w: w, p: p, a: a, led: led, now: w.Now, sender: p}
	e.sc = synthetic.NewScenario(w, p, a)
	e.rebuild()
	return e
}

// rebuild creates the controller from the env's current settings.
func (e *env) rebuild() {
	e.t.Helper()
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: e.a, Ledger: e.led, Target: e.sc.Target, Sender: e.sender,
		View: func() (approval.View, error) {
			if e.view != nil {
				return e.view()
			}
			return e.w.View()
		},
		Now: func() time.Time { return e.now },
	})
	require.NoError(e.t, err)
	e.c = c
}

// exec runs the scenario's current input.
func (e *env) exec() (*controlledwrite.Outcome, error) {
	return e.c.Execute(context.Background(), e.sc.Input)
}

// approvalDigest is the digest of the scenario's current Approval.
func (e *env) approvalDigest() string { return e.sc.ApprovalDigest() }

// mustSucceed runs the scenario and requires a confirmed write.
func (e *env) mustSucceed() *controlledwrite.Outcome {
	e.t.Helper()
	out, err := e.exec()
	require.NoError(e.t, err)
	require.True(e.t, out.Succeeded(), "outcome %+v", out)
	return out
}

// requireRefused requires a denial with the primary code, nothing sent and nothing in the ledger for the Approval.
func (e *env) requireRefused(code string) *controlledwrite.Denial {
	e.t.Helper()
	before := len(e.p.Calls)
	out, err := e.exec()
	require.Nil(e.t, out, "a refused execution has no outcome")
	require.Error(e.t, err)
	require.Equal(e.t, code, controlledwrite.CodeOf(err), "%v", err)
	d, ok := err.(*controlledwrite.Denial)
	require.True(e.t, ok)
	require.Equal(e.t, before, len(e.p.Calls), "nothing may be sent on a refusal")
	if digest := e.safeApprovalDigest(); digest != "" {
		_, present := e.led.State(digest)
		require.False(e.t, present, "a refusal before the reservation leaves no ledger entry")
	}
	return d
}

// safeApprovalDigest is the Approval digest, or "" when the scenario's Approval does not parse (a deliberate test input).
func (e *env) safeApprovalDigest() string {
	ap, err := approval.ParseApproval(e.sc.Input.ApprovalRaw)
	if err != nil {
		return ""
	}
	d, err := ap.Payload.Digest()
	if err != nil {
		return ""
	}
	return d
}
