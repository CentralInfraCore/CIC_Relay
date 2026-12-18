package main

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

// The native HTTP capability runs only with the operator's permission, an authenticated caller, no evidence recording and
// nothing that restricts effects; in every refused case the actuator is never reached and no earlier step has run.
func TestNativeHTTP_RunsOnlyWithoutAnyUnmetCondition(t *testing.T) {
	ctx := context.Background()
	operator := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	allow := cabinet.WithNativeHTTP()
	for name, c := range map[string]struct {
		opts    []cabinet.CabinetOption
		caller  context.Context
		runs    bool
		refusal string
	}{
		"by default":                         {nil, operator, false, "has not permitted"},
		"permitted":                          {[]cabinet.CabinetOption{allow}, operator, true, ""},
		"permitted, anonymous":               {[]cabinet.CabinetOption{allow}, ctx, false, "unauthorized"},
		"permitted, an incomplete principal": {[]cabinet.CabinetOption{allow}, cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "x"}), false, "unauthorized"},
		"permitted under a read policy":      {[]cabinet.CabinetOption{allow, cabinet.WithEffectPolicy(cabinet.EffectLocal, cabinet.EffectExternalRead)}, operator, false, "effect policy"},
		"permitted under a write policy":     {[]cabinet.CabinetOption{allow, cabinet.WithEffectPolicy(cabinet.EffectExternalWrite)}, operator, false, "effect policy"},
		"permitted under an empty policy":    {[]cabinet.CabinetOption{allow, cabinet.WithEffectPolicy()}, operator, false, "effect policy"},
	} {
		t.Run(name, func(t *testing.T) {
			mods := cabinet.NewMemModuleStore()
			first, sent := 0, 0
			add := func(id, fn string, ran *int) {
				n, v, _ := strings.Cut(id, "@")
				m, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: n, Version: v}, "native", nil, nil, nil)
				require.NoError(t, err)
				m.NativeImpl = cabinet.NativeFunctions{fn: func(context.Context, interface{}) (interface{}, error) {
					*ran++
					return map[string]any{"ok": true}, nil
				}}
				mods.Put(m)
			}
			add("core.first@1.0", "process", &first)
			add(cabinet.NativeHTTPComponent, "request", &sent)
			svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
				cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5},
				append([]cabinet.CabinetOption{cabinet.WithEffectFreeNative("core.first@1.0")}, c.opts...)...)
			require.NoError(t, err)
			t.Cleanup(func() { svc.Close(ctx) })
			wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.native.http",
				Steps: []string{"core.first@1.0.process(input) -> a", cabinet.NativeHTTPComponent + ".request(a)"}}, cabinet.WorkflowSigning{})
			require.NoError(t, err)
			require.NoError(t, svc.PutWorkflow(wf))
			_, err = svc.Setx(c.caller, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"method": "DELETE"}})
			if c.runs {
				require.NoError(t, err)
				assert.Equal(t, 1, sent)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.refusal)
			assert.Zero(t, sent, "the actuator was not reached")
			assert.Zero(t, first, "no earlier step ran")
		})
	}
}

// A relay that records or requires evidence does not run the native capability, permitted or not: it records no
// interaction, so the evidence of the execution could not show what it sent.
func TestNativeHTTP_IsRefusedWhereEvidenceIsRecordedOrRequired(t *testing.T) {
	ctx := context.Background()
	sink := func(context.Context, *cabinet.ProofArtifactV2) error { return nil }
	for name, evidence := range map[string]cabinet.CabinetOption{
		"ProofTrace V2 recording": cabinet.WithTraceV2(newTraceSource(newIdentityRegistry(), "prod", nil), sink),
		"a recorder":              cabinet.WithRecorder(&countingRecorder{}),
		"evidence required":       cabinet.WithEvidenceRequired(true),
	} {
		t.Run(name, func(t *testing.T) {
			mods := cabinet.NewMemModuleStore()
			m, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "http", Version: "1.0"}, "native", nil, nil, nil)
			require.NoError(t, err)
			sent := 0
			m.NativeImpl = cabinet.NativeFunctions{"request": func(context.Context, interface{}) (interface{}, error) {
				sent++
				return map[string]any{"ok": true}, nil
			}}
			mods.Put(m)
			svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
				cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5}, cabinet.WithNativeHTTP(), evidence)
			require.NoError(t, err)
			t.Cleanup(func() { svc.Close(ctx) })
			wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"},
				cabinet.WorkflowConfig{Name: "wf.native.evidence", Steps: []string{"http@1.0.request(input)"}}, cabinet.WorkflowSigning{})
			require.NoError(t, err)
			require.NoError(t, svc.PutWorkflow(wf))
			_, err = svc.Setx(cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService}),
				&cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"method": "DELETE"}})
			require.Error(t, err)
			assert.Contains(t, err.Error(), cabinet.CodeNativeHTTPRefused)
			assert.Contains(t, err.Error(), "evidence is recorded or required")
			assert.Zero(t, sent, "the actuator was not reached")
		})
	}
}

type countingRecorder struct{ records int }

func (r *countingRecorder) Record(context.Context, string, interface{}) error {
	r.records++
	return nil
}

// An effect-bound component beside the native capability restricts the execution without any effect policy.
func TestNativeHTTP_IsRefusedBesideAProfileBoundComponent(t *testing.T) {
	ctx := context.Background()
	mods := cabinet.NewMemModuleStore()
	sent := 0
	for _, id := range []string{"http", "bound.mod"} {
		m, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: id, Version: "1.0"}, "native", nil, nil, nil)
		require.NoError(t, err)
		m.NativeImpl = cabinet.NativeFunctions{"request": func(context.Context, interface{}) (interface{}, error) {
			sent++
			return map[string]any{"ok": true}, nil
		}}
		mods.Put(m)
	}
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5}, cabinet.WithNativeHTTP(), cabinet.WithProfileRequiredModules("bound.mod@1.0"),
		cabinet.WithEffectFreeNative("bound.mod@1.0"))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.native.bound",
		Steps: []string{"http@1.0.request(input) -> a", "bound.mod@1.0.request(a)"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	_, err = svc.Setx(cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService}),
		&cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"k": "v"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "effect-bound component")
	assert.Zero(t, sent)
}

func TestNativeHTTPPermissionFromTheEnvironment(t *testing.T) {
	for value, want := range map[string]int{"": 0, "0": 0, "1": 1} {
		t.Setenv(allowNativeHTTPEnv, value)
		opts, err := nativeHTTPOptionFromEnv()
		require.NoError(t, err, value)
		assert.Len(t, opts, want, value)
	}
	for _, value := range []string{"true", "yes", " 1", "2"} {
		t.Setenv(allowNativeHTTPEnv, value)
		_, err := nativeHTTPOptionFromEnv()
		assert.Error(t, err, value)
	}
}
