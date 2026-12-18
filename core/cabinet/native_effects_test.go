package cabinet

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A native component runs only when it is known to have no effect outside the process, or is the signing component. An
// unclassified one is refused; one that runs programs cannot be declared harmless. No step before it runs either.
func TestNativeEffects_OnlyAClassifiedComponentRuns(t *testing.T) {
	ctx := context.Background()
	operator := WithPrincipal(ctx, Principal{ID: "operator-1", Method: "bearer", Type: PrincipalTypeService})
	declareAll := WithEffectFreeNative("nobody.classified@1.0", "ci.build@1.0", "cic.pipeline.test@1.0",
		"cic.pipeline.validate@1.0", "cic.pipeline.release@1.0", "cic.repo.build@1.0")
	for name, c := range map[string]struct {
		id   string
		opts []CabinetOption
		runs bool
	}{
		"unclassified":                      {"nobody.classified@1.0", nil, false},
		"declared by its registering code":  {"nobody.classified@1.0", []CabinetOption{declareAll}, true},
		"the signing component":             {SigningComponent, nil, true},
		"a built-in computation":            {"core.test@1.0", nil, true},
		"make, even if declared harmless":   {"ci.build@1.0", []CabinetOption{declareAll}, false},
		"pipeline test, declared":           {"cic.pipeline.test@1.0", []CabinetOption{declareAll}, false},
		"pipeline validate, declared":       {"cic.pipeline.validate@1.0", []CabinetOption{declareAll}, false},
		"pipeline release, declared":        {"cic.pipeline.release@1.0", []CabinetOption{declareAll}, false},
		"repository build, declared":        {"cic.repo.build@1.0", []CabinetOption{declareAll}, false},
		"make under a local effect policy":  {"ci.build@1.0", []CabinetOption{WithEffectPolicy(EffectLocal)}, false},
		"make on a relay requiring records": {"ci.build@1.0", []CabinetOption{WithEvidenceRequired(true)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			runs := map[string]int{}
			mods := NewMemModuleStore()
			for _, id := range []string{"first@1.0", c.id} {
				n, v, _ := strings.Cut(id, "@")
				m, err := NewModuleDescriptor(ctx, BaseBlock{Name: n, Version: v}, "native", nil, nil, nil)
				require.NoError(t, err)
				m.NativeImpl = NativeFunctions{"run": func(_ context.Context, in interface{}) (interface{}, error) {
					runs[id]++
					return in, nil
				}}
				mods.Put(m)
			}
			svc, err := NewCabinetService(ctx, NewMemSchemaStore(), mods, NewMemWorkflowStore(),
				WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 1}, c.opts...)
			require.NoError(t, err)
			t.Cleanup(func() { svc.Close(ctx) })
			wf, err := NewWorkflow(ctx, WorkflowIdentity{Version: "1.0"}, WorkflowConfig{Name: "wf.native",
				Steps: []string{"first@1.0.run(input) -> a", c.id + ".run(a)"}}, WorkflowSigning{})
			require.NoError(t, err)
			require.NoError(t, svc.PutWorkflow(wf))
			_, err = svc.Setx(operator, &SetPayload{WorkflowID: wf.ID(), Payload: map[string]any{"k": "v"}})
			if c.runs {
				require.NoError(t, err)
				assert.Equal(t, 1, runs[c.id])
				return
			}
			var gate *ProfileGateError
			require.ErrorAs(t, err, &gate)
			assert.Equal(t, CodeNativeEffectRefused, gate.Code)
			assert.Empty(t, runs, "neither it nor an earlier step ran")
		})
	}
}
