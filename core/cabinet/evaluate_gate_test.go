package cabinet

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var evalEnvelope = "sha256:" + strings.Repeat("12", 32) // the envelope fakeSource reports

// grantPolicy admits a policy that grants binding:evaluate to exactly the given modules.
func grantPolicy(t *testing.T, modules ...evalpolicy.Module) *evalpolicy.Policy {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"kind": evalpolicy.Kind, "version": evalpolicy.Version,
		"binding_modules": append([]evalpolicy.Module{}, modules...), "contracts": []any{}})
	require.NoError(t, err)
	p, err := evalpolicy.Admit(raw, []string{evalpolicy.Digest(raw)})
	require.NoError(t, err)
	return p
}

type evalFixture struct {
	svc    *cabinetService
	host   *MockCicWasmHost
	module evalpolicy.Module
	arts   []*ProofArtifactV2
}

// newEvalFixture is a profile-bound module whose "describe" operation declares the evaluate host boundary.
func newEvalFixture(t *testing.T) *evalFixture {
	t.Helper()
	mod, b := profiledModule(t, []string{"describe"})
	b.EnvelopeDigest = evalEnvelope
	for i := range b.Profile.Operations {
		if b.Profile.Operations[i].Name == "describe" {
			b.Profile.Operations[i].HostBoundary = HostBoundaryEvaluate
		}
	}
	gateModuleID = mod.ID()
	f := &evalFixture{host: new(MockCicWasmHost), module: evalpolicy.Module{EnvelopeDigest: evalEnvelope, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest}}
	f.svc = dispatchSvc(true, mod, f.host, b)
	WithEffectPolicy(EffectLocal)(f.svc)
	WithTraceV2(fakeSource{}, func(_ context.Context, a *ProofArtifactV2) { f.arts = append(f.arts, a) })(f.svc)
	return f
}

func (f *evalFixture) run(t *testing.T, ctx context.Context) error {
	t.Helper()
	wf, err := NewWorkflow(ctx, WorkflowIdentity{Version: "1.0"}, WorkflowConfig{Name: "wf.eval", Steps: []string{gateModuleID + ".describe(input)"}}, WorkflowSigning{})
	require.NoError(t, err)
	f.svc.workflows.Put(wf)
	_, err = f.svc.Setx(ctx, &SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"k": "v"}})
	return err
}

func authenticatedCtx() context.Context {
	return WithPrincipal(context.Background(), Principal{ID: "binder-1", Method: "bearer", Type: PrincipalTypeService})
}

func TestAGrantedEvaluateStepFailsUnlessItsEvaluationSucceeds(t *testing.T) {
	f := newEvalFixture(t)
	p := grantPolicy(t, f.module)
	WithEvaluatorPolicy(p)(f.svc)
	var scope *evalhost.Scope
	f.host.On("Call", mock.Anything, "describe", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		ctx := a.Get(0).(context.Context)
		got, ok := EvaluationScopeFrom(ctx)
		require.True(t, ok)
		scope = got
		id, ok := ExecutionIDFrom(ctx)
		require.True(t, ok)
		assert.Equal(t, id, got.ExecutionID)
	}).Return(`{"data":"d"}`, "null").Once()

	// the guest reports success but never asked: the step fails (WP4-FAIL-1)
	requireGateError(t, f.run(t, authenticatedCtx()), RejectionPhaseDispatch, evalhost.CodeMissing)
	require.NotNil(t, scope)
	assert.Same(t, p, scope.Policy)
	assert.Equal(t, "describe", scope.Operation)
	assert.Equal(t, f.module.EnvelopeDigest, scope.EnvelopeDigest)
	assert.Equal(t, f.module.ProfileDigest, scope.ProfileDigest)
	assert.Equal(t, 0, scope.StepIndex)
	assert.NotEmpty(t, scope.WorkflowID)
	require.Len(t, f.arts, 1)
	assert.Equal(t, f.arts[0].Steps[0].InputDigest, scope.InputDigest)
	assert.Equal(t, AuthorizationAllowed, f.arts[0].Steps[0].Outcome.Authorization)
	assert.Equal(t, ExecutionFailed, f.arts[0].Steps[0].Outcome.Execution)
}

func TestAnEvaluateStepIsRefusedBeforeExecutionWithoutEveryCondition(t *testing.T) {
	other := evalpolicy.Module{EnvelopeDigest: "sha256:" + strings.Repeat("99", 32), ProfileID: "cic:other@1.0.0", ProfileDigest: "sha256:" + strings.Repeat("98", 32)}
	for name, c := range map[string]struct {
		arrange func(t *testing.T, f *evalFixture)
		ctx     context.Context
		reason  string
	}{
		"no evaluator policy":          {func(*testing.T, *evalFixture) {}, authenticatedCtx(), reasonNoEvaluatorPolicy},
		"no principal":                 {func(t *testing.T, f *evalFixture) { WithEvaluatorPolicy(grantPolicy(t, f.module))(f.svc) }, context.Background(), reasonNoPrincipal},
		"policy grants another module": {func(t *testing.T, f *evalFixture) { WithEvaluatorPolicy(grantPolicy(t, other))(f.svc) }, authenticatedCtx(), reasonNotGranted},
		"another profile of the same envelope": {func(t *testing.T, f *evalFixture) {
			m := f.module
			m.ProfileDigest = other.ProfileDigest
			WithEvaluatorPolicy(grantPolicy(t, m))(f.svc)
		}, authenticatedCtx(), reasonNotGranted},
		"no executed identity": {func(t *testing.T, f *evalFixture) {
			WithEvaluatorPolicy(grantPolicy(t, f.module))(f.svc)
			f.svc.traceV2.source = fakeSource{noIdentity: true}
		}, authenticatedCtx(), reasonNotAuthenticated},
		"identity under another envelope": {func(t *testing.T, f *evalFixture) {
			WithEvaluatorPolicy(grantPolicy(t, f.module))(f.svc)
			f.svc.traceV2.source = envelopeSource{trust: TrustStateAuthenticated, envelope: other.EnvelopeDigest}
		}, authenticatedCtx(), reasonNotAuthenticated},
		"identity not authenticated": {func(t *testing.T, f *evalFixture) {
			WithEvaluatorPolicy(grantPolicy(t, f.module))(f.svc)
			f.svc.traceV2.source = envelopeSource{trust: TrustStateTransitional, envelope: evalEnvelope}
		}, authenticatedCtx(), reasonNotAuthenticated},
		"no recording": {func(t *testing.T, f *evalFixture) {
			WithEvaluatorPolicy(grantPolicy(t, f.module))(f.svc)
			f.svc.traceV2 = nil
		}, authenticatedCtx(), reasonNotRecorded},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEvalFixture(t)
			c.arrange(t, f)
			mod, _ := f.svc.GetModule(gateModuleID)
			b, err := f.svc.profileBindingFor(mod)
			require.NoError(t, err)
			ctx := c.ctx
			if f.svc.traceV2 != nil {
				ctx = newExecution(ctx)
			}
			op, _ := b.Operation("describe")
			granted, reason := f.svc.grantEvaluation(ctx, mod, b, op)
			assert.Nil(t, granted)
			assert.Equal(t, c.reason, reason)

			requireGateError(t, f.run(t, c.ctx), RejectionPhasePolicy, CodeBindingModuleUnauthorized)
			f.host.AssertNotCalled(t, "Call", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// envelopeSource reports an executed identity with the given trust state and envelope.
type envelopeSource struct {
	fakeSource
	trust, envelope string
}

func (s envelopeSource) ExecutedIdentity(m *ModuleDescriptor, dispatched string) (ExecutedIdentityV2, bool) {
	id, ok := s.fakeSource.ExecutedIdentity(m, dispatched)
	id.TrustState, id.EnvelopeDigest = s.trust, &s.envelope
	return id, ok
}

func TestAnOrdinaryStepIsNotGrantedAnEvaluation(t *testing.T) {
	svc, host, _, _ := gateSvc(t, []string{EffectLocal})
	WithEvaluatorPolicy(grantPolicy(t))(svc)
	host.On("Call", mock.Anything, "describe", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		scope, ok := EvaluationScopeFrom(a.Get(0).(context.Context))
		require.True(t, ok, "a recorded step has a scope, so that even a refused call can be recorded")
		assert.Nil(t, scope.Policy)
		assert.Empty(t, scope.Failure())
	}).Return(`{"data":"d"}`, "null").Once()
	_, err := runWith(t, svc, "describe", map[string]any{"k": "v"})
	require.NoError(t, err)
	host.AssertExpectations(t)
}

func TestAnUnrecordedStepHasNoScope(t *testing.T) {
	assert.Nil(t, evaluationScope(context.Background(), "x", nil, gateEnvelope{}))
	_, ok := EvaluationScopeFrom(withEvaluationScope(context.Background(), nil))
	assert.False(t, ok)
	assert.NoError(t, evaluationFailure(nil))
}

func TestTheEvaluateBoundaryHasALocalEffectOnly(t *testing.T) {
	op := AbiOperation{Name: "bind", HostBoundary: HostBoundaryEvaluate, Effect: EffectLocal,
		RequestSchema: AbiSchemaRef{ID: "a", Digest: evalEnvelope}, ResponseSchema: AbiSchemaRef{ID: "b", Digest: evalEnvelope}}
	require.NoError(t, validateOperationShape(op))
	for _, effect := range []string{EffectExternalRead, EffectExternalWrite} {
		bad := op
		bad.Effect = effect
		assert.ErrorContains(t, validateOperationShape(bad), `requires effect "local"`)
	}
}
