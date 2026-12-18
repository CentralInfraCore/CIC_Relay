package main

import (
	"centralrelay/pkg/hostsign"
	"context"
	"encoding/json"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"centralrelay/core/cabinet"
	nexusgit "centralrelay/core/nexus/git"
)

// makeGitHostSetupFn returns a WasmManagerConfig.HostSetupFn that registers the
// typed git host module ("git") on the wazero runtime. A module that imports its
// functions still links; no call reaches a repository (gitNotRecorded says why).
func makeGitHostSetupFn(gitOps nexusgit.GitOps, authz gitAuthorizer) func(ctx context.Context, r wazero.Runtime) error {
	return func(ctx context.Context, r wazero.Runtime) error {
		return registerGitHostFunctions(ctx, r, gitOps, authz)
	}
}

// gitAuthorizer decides whether the calling module may perform op. A nil authorizer denies everything.
type gitAuthorizer interface {
	authorizeGit(instance cabinet.InstanceIdentity, op string, req gitAuthRequest) error
}

// gitHostFn is the uniform host-function ABI of the git module.
type gitHostFn = func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32

// refusedInInitialize wraps a host function that needs no authorization so that it, too, refuses a module that is
// initializing (WP4-LIFE-4).
func refusedInInitialize(module string, inner gitHostFn) gitHostFn {
	return func(ctx context.Context, mod api.Module, reqPtr, reqLen, outPtr, outLen uint32) int32 {
		if cabinet.RefusedDuringInitialize(ctx) {
			return gitWriteError(mod, outPtr, outLen, module+": no host operation during initialization")
		}
		return inner(ctx, mod, reqPtr, reqLen, outPtr, outLen)
	}
}

// authorized wraps a git host function so that it runs only if the *calling instance* is permitted.
// The caller's identity is the one the WasmManager attached to the call context when it created the
// instance (module ID, the artifact compiled for it, a per-instance serial). It is never read from the
// request, and a context without it is refused, so a call that does not come from a managed instance (a
// start section included: it runs under the same identity) can not borrow one. The instance name the
// runtime reports for the module must agree with the identity; a disagreement is refused as well.
func authorized(authz gitAuthorizer, op string, inner gitHostFn) gitHostFn {
	return func(ctx context.Context, mod api.Module, reqPtr, reqLen, outPtr, outLen uint32) int32 {
		if cabinet.RefusedDuringInitialize(ctx) {
			return gitWriteError(mod, outPtr, outLen, "git: no host operation during initialization")
		}
		var req gitAuthRequest
		if !gitReadJSON(mod, reqPtr, reqLen, &req) {
			return gitWriteError(mod, outPtr, outLen, "bad request JSON")
		}
		if authz == nil {
			return gitWriteError(mod, outPtr, outLen, "git: module has no verified git capability")
		}
		id, ok := cabinet.InstanceIdentityFrom(ctx)
		if !ok || id.Name != mod.Name() {
			return gitWriteError(mod, outPtr, outLen, "git: the caller is not an identified module instance")
		}
		if !stepAllowsGit(hostsign.StepAuthorityFrom(ctx), op) {
			return gitWriteError(mod, outPtr, outLen, "git: the step's authority does not cover "+op)
		}
		if err := authz.authorizeGit(id, op, req); err != nil {
			return gitWriteError(mod, outPtr, outLen, err.Error())
		}
		return inner(ctx, mod, reqPtr, reqLen, outPtr, outLen)
	}
}

// stepAllowsGit is the effect a git call needs of the step's authority: reading a remote or the operator's repository needs an
// external effect, changing the repository an external write. A call without an authorized step is refused.
func stepAllowsGit(a hostsign.StepAuthority, op string) bool {
	switch op {
	case "clone", "fetch", "status":
		return a.Effect == hostsign.EffectExternalRead || a.Effect == hostsign.EffectExternalWrite
	default:
		return a.Effect == hostsign.EffectExternalWrite
	}
}

// registerGitHostFunctions instantiates the "git" host module on the wazero runtime.
// Each exported function follows a uniform ABI:
//
//	(reqPtr i32, reqLen i32, outPtr i32, outLen i32) -> i32
//
// The caller passes a JSON-encoded request in WASM linear memory at (reqPtr, reqLen).
// The response JSON is written to (outPtr, outLen), and the return value is the number
// of bytes written, or -1 on error.
func registerGitHostFunctions(ctx context.Context, r wazero.Runtime, _ nexusgit.GitOps, authz gitAuthorizer) error {
	b := r.NewHostModuleBuilder("git")

	b.NewFunctionBuilder().
		WithFunc(authorized(authz, "clone", unrecordedGitFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("clone")

	b.NewFunctionBuilder().
		WithFunc(authorized(authz, "fetch", unrecordedGitFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("fetch")

	b.NewFunctionBuilder().
		WithFunc(authorized(authz, "checkout", unrecordedGitFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("checkout")

	b.NewFunctionBuilder().
		WithFunc(authorized(authz, "commit", unrecordedGitFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("commit")

	b.NewFunctionBuilder().
		WithFunc(refusedInInitialize("git", pushDisabledFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("push")

	b.NewFunctionBuilder().
		WithFunc(authorized(authz, "status", unrecordedGitFn)).
		WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
		WithResultNames("n").
		Export("status")

	_, err := b.Instantiate(ctx)
	return err
}

// gitNotRecorded is why no git operation runs for a guest. The call would have an external effect of which neither the
// interaction list nor the artifact holds a record, so a verifier would accept evidence that does not show it. Until the
// effect and its evidence are bound, every operation is refused, with no operator override.
const gitNotRecorded = "no git operation runs for a guest: its effect is not recorded as evidence (GIT_NOT_RECORDED)"

// unrecordedGitFn is the end of every git host function but push: the caller has been checked as before, and nothing is
// reached. ExecGitOps stays for the relay's own use of git.
func unrecordedGitFn(_ context.Context, mod api.Module, _, _, outPtr, outLen uint32) int32 {
	return gitWriteError(mod, outPtr, outLen, "git: "+gitNotRecorded)
}

// pushDisabledFn is the git.push host function: it exists so that a module that imports it still links, and
// it refuses every call. It does not read the request, does not consult the authorizer and never reaches
// GitOps.Push (gitPushDisabled says why).
func pushDisabledFn(_ context.Context, mod api.Module, _, _, outPtr, outLen uint32) int32 {
	return gitWriteError(mod, outPtr, outLen, "git: "+gitPushDisabled)
}

// --- ABI helpers ---

// gitReadJSON reads reqLen bytes from WASM memory at reqPtr and unmarshals into v.
func gitReadJSON(mod api.Module, reqPtr, reqLen uint32, v interface{}) bool {
	data, ok := mod.Memory().Read(reqPtr, reqLen)
	if !ok {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

// gitWriteJSON marshals v as JSON and writes it into WASM memory at (outPtr, outLen).
// Returns bytes written, or -1 if the buffer is too small.
func gitWriteJSON(mod api.Module, outPtr, outLen uint32, v interface{}) int32 {
	data, err := json.Marshal(v)
	if err != nil {
		return -1
	}
	if uint32(len(data)) > outLen {
		return -1
	}
	if !mod.Memory().Write(outPtr, data) {
		return -1
	}
	return int32(len(data))
}

// gitWriteError writes a JSON error response into WASM memory.
func gitWriteError(mod api.Module, outPtr, outLen uint32, msg string) int32 {
	return gitWriteJSON(mod, outPtr, outLen, map[string]string{"error": msg})
}
