package cabinet

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The native git operation runs for nobody, and no step before it runs either; a workflow without it is not touched.
func TestNativeGit_RefusedBeforeAnyStep(t *testing.T) {
	ctx := context.Background()
	runs := map[string]int{}
	mods := NewMemModuleStore()
	for _, name := range []string{"first", "cic.pipeline.start"} {
		m, err := NewModuleDescriptor(ctx, BaseBlock{Name: name, Version: "1.0"}, "native", nil, nil, nil)
		require.NoError(t, err)
		m.NativeImpl = NativeFunctions{"run": func(_ context.Context, in interface{}) (interface{}, error) {
			runs[name]++
			return in, nil
		}}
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
		_, err = svc.Setx(caller, &SetPayload{WorkflowID: wf.ID(), Payload: map[string]any{"repo_url": "x"}})
		return err
	}

	err = run("wf.clone", "first@1.0.run(input) -> a", "cic.pipeline.start@1.0.run(a) -> b")
	var gate *ProfileGateError
	require.ErrorAs(t, err, &gate)
	assert.Equal(t, CodeNativeGitRefused, gate.Code)
	assert.Equal(t, RejectionPhasePolicy, gate.Phase)
	assert.Empty(t, runs, "neither the operation nor the step before it ran")

	require.NoError(t, run("wf.other", "first@1.0.run(input) -> a"))
	assert.Equal(t, map[string]int{"first": 1}, runs)
}
