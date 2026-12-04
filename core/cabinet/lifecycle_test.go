package cabinet

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// wasm builds a module with the CIC ABI exports and, if initType is 0 (() -> ()) or 1 ((i32) -> ()), an "_initialize" with
// the given instructions. It imports env.touch, which the initialization may call (function index 0).
func lifecycleWasm(initType int, instructions ...byte) []byte {
	return abiWasm(1, initType, instructions, nil)
}

// abiWasm is lifecycleWasm with the declared initial memory pages and the instructions of Call open too.
func abiWasm(pages, initType int, instructions, call []byte) []byte {
	vec := func(items ...[]byte) []byte {
		out := []byte{byte(len(items))}
		for _, i := range items {
			out = append(out, i...)
		}
		return out
	}
	section := func(id byte, body []byte) []byte { return append([]byte{id, byte(len(body))}, body...) }
	name := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	body := func(b ...byte) []byte { return append([]byte{byte(len(b))}, b...) }
	exports := [][]byte{append(name("memory"), 0x02, 0), append(name("allocate"), 0x00, 1), append(name("deallocate"), 0x00, 2), append(name("Call"), 0x00, 3)}
	funcs, bodies := []byte{3, 2, 3, 4}, [][]byte{body(0x00, 0x42, 0x00, 0x0b), body(0x00, 0x0b), body(append(append([]byte{0x00}, call...), 0x42, 0x00, 0x0b)...)}
	if initType >= 0 {
		exports = append(exports, append(name("_initialize"), 0x00, 4))
		funcs = []byte{4, 2, 3, 4, byte(initType)}
		bodies = append(bodies, body(append(append([]byte{0x00}, instructions...), 0x0b)...))
	}
	m := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	m = append(m, section(1, vec([]byte{0x60, 0, 0}, []byte{0x60, 1, 0x7f, 0}, []byte{0x60, 1, 0x7e, 1, 0x7e},
		[]byte{0x60, 2, 0x7e, 0x7e, 0}, []byte{0x60, 6, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 1, 0x7e}))...)
	m = append(m, section(2, vec(append(append(name("env"), name("touch")...), 0x00, 0)))...)
	m = append(m, section(3, funcs)...)
	initial := []byte{1, 0x00}
	for pages >= 0x80 {
		initial, pages = append(initial, byte(pages)|0x80), pages>>7
	}
	m = append(m, section(5, append(initial, byte(pages)))...)
	m = append(m, section(7, vec(exports...))...)
	return append(m, section(10, vec(bodies...))...)
}

type touched struct {
	contexts []context.Context
}

// lifecycleHostFor instantiates wasm in a runtime whose env.touch refuses an initialization as every host function must.
func lifecycleHostFor(t *testing.T, wasm []byte) (*CicWasmHost, *touched) {
	t.Helper()
	ctx := context.Background()
	r := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(true))
	t.Cleanup(func() { _ = r.Close(ctx) })
	seen := &touched{}
	_, err := r.NewHostModuleBuilder("env").NewFunctionBuilder().WithFunc(func(c context.Context, _ api.Module) {
		RefusedDuringInitialize(c)
		seen.contexts = append(seen.contexts, c)
	}).Export("touch").Instantiate(ctx)
	require.NoError(t, err)
	instance, err := r.InstantiateWithConfig(ctx, wasm, wazero.NewModuleConfig().WithName("m").WithStartFunctions())
	require.NoError(t, err)
	h, err := newCicWasmHost(ctx, instance, time.Second, nil)
	require.NoError(t, err)
	h.identity = InstanceIdentity{Name: "m", Artifact: "a", Serial: 1}
	return h, seen
}

func initCode(t *testing.T, err error) string {
	t.Helper()
	var ie *initializeError
	require.ErrorAs(t, err, &ie)
	return ie.code
}

var spin = []byte{0x03, 0x40, 0x0c, 0x00, 0x0b} // loop br 0 end

func TestAnInstanceIsInitializedOnce(t *testing.T) {
	h, _ := lifecycleHostFor(t, lifecycleWasm(0))
	require.NoError(t, h.Initialize(context.Background(), 0))
	assert.Equal(t, CodeInitializeFailed, initCode(t, h.Initialize(context.Background(), 0)))
}

func TestEveryRefusedInitializationLeavesTheInstanceUnusable(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		wasm  []byte
		ctx   context.Context
		limit time.Duration
		code  string
	}{
		"no export":              {lifecycleWasm(-1), context.Background(), 0, CodeInitializeExportMissing},
		"a parameter":            {lifecycleWasm(1), context.Background(), 0, CodeInitializeExportInvalid},
		"a trap":                 {lifecycleWasm(0, 0x00), context.Background(), 0, CodeInitializeFailed},
		"the profile's limit":    {lifecycleWasm(0, spin...), context.Background(), 30 * time.Millisecond, CodeInitializeFailed},
		"the instance's timeout": {lifecycleWasm(0, spin...), context.Background(), time.Hour, CodeInitializeFailed},
		"the caller cancels":     {lifecycleWasm(0, spin...), cancelled, 0, CodeInitializeFailed},
		"a host call":            {lifecycleWasm(0, 0x10, 0x00), context.Background(), 0, CodeInitializeHostCall},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := lifecycleHostFor(t, c.wasm)
			start := time.Now()
			assert.Equal(t, c.code, initCode(t, h.Initialize(c.ctx, c.limit)))
			if c.limit > 0 && c.limit < time.Second {
				assert.Less(t, time.Since(start), 700*time.Millisecond, "the smaller bound applies")
			}
			_, errJSON := h.Call(context.Background(), "op", "a", "{}")
			assert.Contains(t, errJSON, "can not be used")
			assert.Error(t, h.Initialize(context.Background(), 0))
		})
	}
}

// the initialization sees nothing of the caller's context: no identity, no principal, no execution
func TestTheInitializationContextCarriesNoAuthority(t *testing.T) {
	h, seen := lifecycleHostFor(t, lifecycleWasm(0, 0x10, 0x00))
	caller := newExecution(WithPrincipal(WithInstanceIdentity(context.Background(), h.identity), Principal{ID: "p", Method: "m", Type: PrincipalTypeService}))
	require.Error(t, h.Initialize(caller, 0))
	require.Len(t, seen.contexts, 1)
	c := seen.contexts[0]
	_, hasIdentity := InstanceIdentityFrom(c)
	_, hasPrincipal := PrincipalFrom(c)
	_, hasExecution := ExecutionIDFrom(c)
	_, hasScope := EvaluationScopeFrom(c)
	assert.Equal(t, []bool{false, false, false, false}, []bool{hasIdentity, hasPrincipal, hasExecution, hasScope})
	assert.False(t, RefusedDuringInitialize(context.Background()))
}

type plainHost struct{}

type failingHost struct{ err error }

func (f failingHost) Initialize(context.Context, time.Duration) error { return f.err }

func TestTheGateDecidesWhetherAHostIsInitialized(t *testing.T) {
	ctx := context.Background()
	assert.NoError(t, initializeInstance(ctx, plainHost{}, nil))
	assert.NoError(t, initializeInstance(ctx, plainHost{}, &profileGate{}))
	asked := &profileGate{initialize: true}
	assert.NoError(t, initializeInstance(ctx, failingHost{}, asked))
	for name, host := range map[string]any{"can not": plainHost{}, "another error": failingHost{context.Canceled}} {
		requireGateError(t, initializeInstance(ctx, host, asked), RejectionPhaseDispatch, CodeInitializeFailed)
		_ = name
	}
	requireGateError(t, initializeInstance(ctx, failingHost{&initializeError{CodeInitializeHostCall, "x"}}, asked), RejectionPhaseDispatch, CodeInitializeHostCall)
}

func TestTheProfileLifecycleIsAClosedForm(t *testing.T) {
	base := func(lifecycle string) []byte {
		doc := map[string]any{"kind": "AbiProfile", "profile_version": 1, "profile_id": "cic:p@1.0.0", "required_host_capabilities": []any{},
			"operations": []any{map[string]any{"name": "bind", "host_boundary": "evaluate", "effect": "local",
				"request_schema": map[string]any{"id": "a", "digest": evalEnvelope}, "response_schema": map[string]any{"id": "b", "digest": evalEnvelope}}}}
		if lifecycle != "" {
			doc["lifecycle"] = json.RawMessage(lifecycle)
		}
		b, err := json.Marshal(doc)
		require.NoError(t, err)
		return b
	}
	p, err := ParseProfile(base(""))
	require.NoError(t, err)
	assert.Nil(t, p.Lifecycle)
	p, err = ParseProfile(base(`{"initialize":"wasi-reactor@1"}`))
	require.NoError(t, err)
	copied := p.snapshot()
	p.Lifecycle.Initialize = "changed"
	assert.Equal(t, LifecycleWASIReactor, copied.Lifecycle.Initialize, "the binding holds its own copy")
	for _, bad := range []string{`{}`, `{"initialize":"_start"}`, `{"initialize":"wasi-reactor@1","start":"x"}`, `"wasi-reactor@1"`, `null`} {
		_, err := ParseProfile(base(bad))
		assert.Error(t, err, bad)
	}
}
