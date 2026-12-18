package cabinet

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A run that failed after a native component was called that acts outside the process is indeterminate, whichever
// component it was; a run that failed before the call, or that only computed, keeps its own error.
func TestAFailedRunAfterANativeEffectIsIndeterminate(t *testing.T) {
	ctx := context.Background()
	calls := map[string]int{}
	mods := NewMemModuleStore()
	for _, name := range []string{"http", "cic.artifact.sign", "core.test"} {
		m, err := NewModuleDescriptor(ctx, BaseBlock{Name: name, Version: "1.0"}, "native", nil, nil, nil)
		require.NoError(t, err)
		m.NativeImpl = NativeFunctions{
			"run": func(_ context.Context, in interface{}) (interface{}, error) { calls[name]++; return in, nil },
			"fail": func(_ context.Context, _ interface{}) (interface{}, error) {
				calls[name]++
				return nil, errors.New("boom")
			},
		}
		mods.Put(m)
	}
	svc, err := NewCabinetService(ctx, NewMemSchemaStore(), mods, NewMemWorkflowStore(),
		WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 1}, WithNativeHTTP())
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	run := func(name string, steps ...string) error {
		wf, err := NewWorkflow(ctx, WorkflowIdentity{Version: "1.0"}, WorkflowConfig{Name: name, Steps: steps}, WorkflowSigning{})
		require.NoError(t, err)
		require.NoError(t, svc.PutWorkflow(wf))
		caller := WithPrincipal(ctx, Principal{ID: "operator-1", Method: "bearer", Type: PrincipalTypeService})
		_, err = svc.Setx(caller, &SetPayload{WorkflowID: wf.ID(), Payload: map[string]any{"a": "b"}})
		return err
	}
	const fail = "core.test@1.0.fail(a) -> z"
	for i, component := range []string{"http", "cic.artifact.sign"} {
		effect := component + "@1.0"
		for name, steps := range map[string][]string{
			"a later step fails": {effect + ".run(input) -> a", fail},
			"the call fails":     {effect + ".fail(input) -> a"},
		} {
			err := run("wf."+component+"."+name[:5], steps...)
			var lost *EvidenceRequiredError
			require.ErrorAs(t, err, &lost, "%d %s: %s: %v", i, component, name, err)
			assert.True(t, lost.Indeterminate, component)
			assert.Equal(t, ProofErrEvidenceNotStored, lost.ErrorCode)
		}
		before := calls[component]
		err := run("wf."+component+".before", "core.test@1.0.fail(input) -> a", effect+".run(a) -> b")
		require.Error(t, err)
		assert.False(t, IsEvidenceRequired(err), "%s: %v", component, err)
		assert.Equal(t, before, calls[component], "never called")
	}
	err = run("wf.computed", "core.test@1.0.run(input) -> a", fail)
	require.Error(t, err)
	assert.False(t, IsEvidenceRequired(err), "%v", err)
}
