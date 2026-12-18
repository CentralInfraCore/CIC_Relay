// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"centralrelay/core/cabinet"
	nexusgit "centralrelay/core/nexus/git"
	"centralrelay/pkg/hostsign"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
)

// The execution path regressions. Each one goes through the production host registration or through cabinet.Setx and
// measures the effect itself: the signer, the transport, the git operation, the native function.

const actuateModuleYAML = `
abi:
  imports:
    - module: cic-flow
      functions: [sign, actuate]
capability_manifest:
  egress:
    - host: "api.example.com"
      methods: [GET, DELETE]
  secrets:
    - handle: "oci/*"
      ops: [sign]
`

// runUnboundStep runs one step without an ABI profile binding whose guest calls cic-flow.<fn>, under callCtx, with the
// production host composition and a module holding every grant the call could need.
func runUnboundStep(t *testing.T, callCtx context.Context, fn, moduleYAML string, request any) (*stubDoer, *stubSigner) {
	t.Helper()
	ctx := context.Background()
	sg, doer := &stubSigner{sig: "RAW-SIGNATURE-b64"}, &stubDoer{resp: okResponse(200, `{"id":"x"}`, map[string]string{"etag": "e1"})}
	reg := sendRegistry(t, sg, doer)
	reqDoc, err := json.Marshal(request)
	require.NoError(t, err)
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "e2e.unbound", Version: "1.0"}, "wasm", nil, nil,
		callingGuestWasm("cic-flow", fn, string(reqDoc), `{"data":{"ok":true},"error":null}`))
	require.NoError(t, err)
	require.NoError(t, reg.stageVerified(mod.ID(), []byte(moduleYAML), mod.Checksum(), d64("12")))
	reg.commitGrant(mod.ID(), mod.Checksum())
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5, HostSetupFn: productionHostSetup(&countingGit{}, reg, nil), InstanceBinding: reg.bindingFor},
		cabinet.WithProtectedModules(protectedModuleIDs...))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.unbound", Steps: []string{mod.ID() + ".process(input)"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	_, err = svc.Setx(callCtx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"k": "v"}})
	require.NoError(t, err, "the guest ran: the refusal is the host call's answer")
	return doer, sg
}

// A step without a profile binding has no authority: whoever runs it, and whatever authority the caller's context claims,
// nothing is signed and nothing is sent.
func TestExecutionPaths_AnUnboundStepCausesNoProviderEffect(t *testing.T) {
	anonymous := context.Background()
	authenticated := cabinet.WithPrincipal(anonymous, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	claimed := func(ctx context.Context) context.Context {
		return hostsign.WithStepAuthority(ctx, hostsign.StepAuthority{Operation: "destroy", Effect: hostsign.EffectExternalWrite, HostBoundary: hostsign.BoundarySignSend})
	}
	callers := map[string]context.Context{
		"anonymous":                             anonymous,
		"authenticated":                         authenticated,
		"anonymous claiming a write authority":  claimed(anonymous),
		"authenticated claiming that authority": claimed(authenticated),
	}
	calls := map[string]struct {
		fn, yaml string
		request  any
	}{
		"send delete":      {"send", sendModuleYAML, sendReq("DELETE", "destroy")},
		"actuate delete":   {"actuate", actuateModuleYAML, map[string]any{"method": "DELETE", "url": "https://api.example.com/x"}},
		"sign given bytes": {"sign", actuateModuleYAML, map[string]any{"key_ref": "oci/default", "data_base64": "aGk="}},
	}
	for who, ctx := range callers {
		for what, c := range calls {
			t.Run(who+"/"+what, func(t *testing.T) {
				doer, sg := runUnboundStep(t, ctx, c.fn, c.yaml, c.request)
				assert.Nil(t, doer.gotReq, "nothing was sent")
				assert.Nil(t, sg.gotData, "nothing was signed")
			})
		}
	}
}

// countingGit counts the operations that reach the repository.
type countingGit struct{ n map[string]int }

func (g *countingGit) hit(op string) {
	if g.n == nil {
		g.n = map[string]int{}
	}
	g.n[op]++
}
func (g *countingGit) Clone(context.Context, string, string, string) error {
	g.hit("clone")
	return nil
}
func (g *countingGit) Fetch(context.Context, string, string) error    { g.hit("fetch"); return nil }
func (g *countingGit) Checkout(context.Context, string, string) error { g.hit("checkout"); return nil }
func (g *countingGit) Commit(context.Context, string, string, []string) (string, error) {
	g.hit("commit")
	return "abc", nil
}
func (g *countingGit) Status(context.Context, string) ([]nexusgit.StatusEntry, error) {
	g.hit("status")
	return nil, nil
}
func (g *countingGit) Push(context.Context, string, string, string) error { g.hit("push"); return nil }

// No git call of a guest reaches the repository, whatever the step may do: a step without the effect is refused for that,
// and a step with it is refused because the effect would not be recorded.
func TestExecutionPaths_NoGitCallReachesTheRepository(t *testing.T) {
	requests := map[string]string{
		"clone":    `{"repo_id":"r","url":"https://example.com/r.git","branch":"main"}`,
		"fetch":    `{"repo_id":"r","remote":"origin"}`,
		"checkout": `{"repo_id":"r","ref":"main"}`,
		"commit":   `{"repo_id":"r","message":"m","paths":["a"]}`,
		"status":   `{"repo_id":"r"}`,
		"push":     `{"repo_id":"r","remote":"origin","branch":"main"}`,
	}
	steps := map[string]struct {
		effect  string
		reaches []string
	}{
		"no authorized step": {"", nil},
		"a local step":       {hostsign.EffectLocal, nil},
		"a read step":        {hostsign.EffectExternalRead, []string{"clone", "fetch", "status"}},
		"a write step":       {hostsign.EffectExternalWrite, []string{"clone", "fetch", "checkout", "commit", "status"}},
	}
	for name, step := range steps {
		for op, request := range requests {
			t.Run(name+"/"+op, func(t *testing.T) {
				ctx := context.Background()
				if step.effect != "" {
					ctx = hostsign.WithStepAuthority(ctx, hostsign.StepAuthority{Operation: "git", Effect: step.effect})
				}
				ops := &countingGit{}
				rt := wazero.NewRuntime(ctx)
				defer rt.Close(ctx)
				require.NoError(t, registerGitHostFunctions(ctx, rt, ops, allowAll{}))
				id := inst("m", "artifact")
				out := runGuestIn(t, ctx, rt, "m", &id, op, request)
				assert.Empty(t, ops.n, "no operation reached git: %v", out)
				want := "git: the step's authority does not cover " + op
				switch {
				case op == "push":
					want = "git: " + gitPushDisabled
				case slices.Contains(step.reaches, op):
					want = "git: " + gitNotRecorded
				}
				assert.Equal(t, want, out["error"])
			})
		}
	}
}

// Every protected component runs for an authenticated principal only, whatever it is implemented with.
func TestExecutionPaths_AProtectedComponentNeedsAPrincipal(t *testing.T) {
	require.Contains(t, protectedModuleIDs, "http@1.0")
	for _, id := range protectedModuleIDs {
		t.Run(id, func(t *testing.T) {
			ctx := context.Background()
			name, version, found := strings.Cut(id, "@")
			require.True(t, found)
			mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: name, Version: version}, "native", nil, nil, nil)
			require.NoError(t, err)
			require.Equal(t, id, mod.ID())
			ran := 0
			mod.NativeImpl = cabinet.NativeFunctions{"process": func(context.Context, interface{}) (interface{}, error) {
				ran++
				return map[string]any{"ok": true}, nil
			}}
			mods := cabinet.NewMemModuleStore()
			mods.Put(mod)
			svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
				cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5}, cabinet.WithProtectedModules(protectedModuleIDs...), cabinet.WithNativeHTTP())
			require.NoError(t, err)
			t.Cleanup(func() { svc.Close(ctx) })
			wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"}, cabinet.WorkflowConfig{Name: "wf.e2e.protected", Steps: []string{id + ".process(input)"}}, cabinet.WorkflowSigning{})
			require.NoError(t, err)
			require.NoError(t, svc.PutWorkflow(wf))
			payload := &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"k": "v"}}
			for who, caller := range map[string]context.Context{
				"nobody":                       ctx,
				"a principal without identity": cabinet.WithPrincipal(ctx, cabinet.Principal{}),
				"a principal without a method": cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "x"}),
			} {
				_, err = svc.Setx(caller, payload)
				assert.True(t, cabinet.IsUnauthorized(err), "%s: got %v", who, err)
			}
			assert.Zero(t, ran, "the component did not run")
			_, err = svc.Setx(cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService}), payload)
			if id == cabinet.NativeGitComponent { // no principal permits it: its effect would not be recorded
				var gate *cabinet.ProfileGateError
				require.ErrorAs(t, err, &gate)
				assert.Equal(t, cabinet.CodeNativeGitRefused, gate.Code)
				assert.Zero(t, ran)
				return
			}
			if id != cabinet.SigningComponent && id != cabinet.NativeHTTPComponent { // a program on the host, unrecorded
				var gate *cabinet.ProfileGateError
				require.ErrorAs(t, err, &gate)
				assert.Equal(t, cabinet.CodeNativeEffectRefused, gate.Code)
				assert.Zero(t, ran)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, ran)
		})
	}
}
