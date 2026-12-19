package cabinet

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestACaptureTakesOneRequestAndOnlyOne(t *testing.T) {
	c := &ProposalCapture{}
	_, ok := c.Result()
	assert.False(t, ok, "nothing taken")
	assert.True(t, c.Take([]byte(`{"a":1}`)))
	r, ok := c.Result()
	require.True(t, ok)
	assert.Equal(t, `{"a":1}`, string(r.Raw))
	assert.False(t, c.Take([]byte(`{"a":2}`)), "a second request is refused")
	r, ok = c.Result()
	assert.False(t, ok, "more than one request offered is no proposal")
	assert.Equal(t, `{"a":1}`, string(r.Raw), "the first is the one kept")
	ctx, c2 := WithProposalCapture(context.Background())
	got, found := ProposalCaptureFrom(ctx)
	assert.True(t, found)
	assert.Same(t, c2, got)
	_, found = ProposalCaptureFrom(context.Background())
	assert.False(t, found)
}

func TestAProposalIsOneRequestTheModuleHandedTheHost(t *testing.T) {
	for name, c := range map[string]struct {
		takes   int
		errJSON string
		want    string
	}{
		"one request and an answer": {1, "null", ""},
		"no request":                {0, "null", "exactly one request"},
		"two requests":              {2, "null", "exactly one request"},
		"an error of the module":    {1, `{"code":"trap"}`, "returned an error"},
	} {
		mod, b := writeProfileModule(t, []string{"describe", "observe", "invoke", "create_synthetic", "list_things"})
		host := new(MockCicWasmHost)
		svc := dispatchSvc(true, mod, host, b)
		WithEffectPolicy(EffectLocal, EffectExternalRead, EffectExternalWrite)(svc)
		host.On("Call", mock.Anything, "create_synthetic", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			if cp, ok := ProposalCaptureFrom(args.Get(0).(context.Context)); ok {
				for i := 0; i < c.takes; i++ {
					cp.Take([]byte(`{"v":1}`))
				}
			}
		}).Return(`{"status":"ok"}`, c.errJSON)
		p, err := ProposeOperation(context.Background(), svc, mod.ID(), "create_synthetic", []byte(`{}`))
		if c.want == "" {
			require.NoError(t, err, name)
			assert.Equal(t, `{"v":1}`, string(p.Request.Raw), name)
			assert.Equal(t, `{"status":"ok"}`, string(p.Response), name)
			assert.Equal(t, "create_synthetic", p.Grant.Operation, name)
			continue
		}
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.want, name)
		assert.Nil(t, p, name)
	}
}

func TestAProposalIsAskedOnlyOfACabinetThatCanRunIt(t *testing.T) {
	_, err := ProposeOperation(context.Background(), cabinetWithoutProposals{}, "m", "op", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot run a proposal")
}

// cabinetWithoutProposals is a Cabinet that is not an OperationProposer.
type cabinetWithoutProposals struct{ Cabinet }

// A module's local operation answers what it answers: its own error is an error, and a send or read operation is not run as a local one.
func TestALocalOperationReturnsWhatTheModuleAnswersAndOnlyThat(t *testing.T) {
	mod, b := writeProfileModule(t, []string{"describe", "observe", "invoke", "create_synthetic", "list_things"})
	host := new(MockCicWasmHost)
	svc := dispatchSvc(true, mod, host, b)
	WithEffectPolicy(EffectLocal, EffectExternalRead, EffectExternalWrite)(svc)
	host.On("Call", mock.Anything, "describe", mock.Anything, mock.Anything).Return(`{"status":"ok"}`, "null").Once()
	r, err := RunLocalOperation(context.Background(), svc, mod.ID(), "describe", []byte(`{}`))
	require.NoError(t, err)
	assert.Equal(t, `{"status":"ok"}`, string(r.Response))
	assert.Equal(t, "none", r.Grant.HostBoundary)
	assert.Equal(t, EffectLocal, r.Grant.Effect)

	host.On("Call", mock.Anything, "describe", mock.Anything, mock.Anything).Return(`{"status":"ok"}`, `{"code":"trap"}`).Once()
	r, err = RunLocalOperation(context.Background(), svc, mod.ID(), "describe", []byte(`{}`))
	require.Error(t, err, "an error of the module is not an answer")
	assert.Nil(t, r)

	for _, op := range []string{"create_synthetic", "list_things"} {
		_, err = RunLocalOperation(context.Background(), svc, mod.ID(), op, []byte(`{}`))
		require.Error(t, err, op)
		assert.Contains(t, err.Error(), CodeBindingModuleUnauthorized, op)
	}
	host.AssertNumberOfCalls(t, "Call", 2)

	_, err = RunLocalOperation(context.Background(), cabinetWithoutProposals{}, "m", "op", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot run a local operation")
}
