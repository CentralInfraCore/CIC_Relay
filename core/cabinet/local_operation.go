package cabinet

import (
	"context"
	"encoding/json"
	"fmt"
)

// LocalResult is what a module's local operation answered.
type LocalResult struct {
	// Response is the module's answer as it wrote it, after the profile's response ceiling and schema.
	Response []byte
	// Grant is the authority the operation ran under.
	Grant OperationGrant
}

// LocalOperationRunner is implemented by a cabinet that can run a module's local operation.
type LocalOperationRunner interface {
	RunLocalOperation(ctx context.Context, moduleID, operation string, input []byte) (*LocalResult, error)
}

// RunLocalOperation asks the cabinet to run a module's local operation (host boundary none, effect local), such as the derivation of a
// plan. A cabinet that cannot runs nothing.
func RunLocalOperation(ctx context.Context, c Cabinet, moduleID, operation string, input []byte) (*LocalResult, error) {
	r, ok := c.(LocalOperationRunner)
	if !ok {
		return nil, fmt.Errorf("%w: this cabinet cannot run a local operation", ErrInvalid)
	}
	return r.RunLocalOperation(ctx, moduleID, operation, input)
}

// authorizeLocal is AuthorizeOperation for an operation that crosses no boundary: the module must be admitted under a profile that
// declares the operation with host boundary "none" and effect local, and the operator's policy must allow local effects. An
// operation that sends or signs is never run here.
func (c *cabinetService) authorizeLocal(moduleID, operation string) (*OperationGrant, error) {
	m, err := c.GetModule(moduleID)
	if err != nil || m == nil || m.NativeImpl != nil || m.WasmCode == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q is not a loaded WASM module", moduleID)
	}
	b, err := c.profileBindingFor(m)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q has no admitted ABI profile", moduleID)
	}
	op, found := b.Operation(operation)
	if !found {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q and its ABI profile %q do not both declare operation %q", moduleID, b.Profile.ProfileID, operation)
	}
	if op.HostBoundary != "none" {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "operation %q has host boundary %q: only an operation that crosses none runs as a local operation", operation, op.HostBoundary)
	}
	effect, _ := resolveEffect(op, nil)
	if effect != EffectLocal {
		return nil, refuseOperation(CodeEffectNotAuthorized, "operation %q has effect %q, a local operation needs %q", operation, effect, EffectLocal)
	}
	if c.effectPolicy == nil || !c.effectPolicy[effect] {
		return nil, refuseOperation(CodeEffectNotAuthorized, "operation %q has effect %q, which the operator's policy %v does not allow", operation, effect, c.allowedEffects())
	}
	return &OperationGrant{ModuleID: moduleID, EnvelopeDigest: b.EnvelopeDigest, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest,
		Operation: operation, HostBoundary: op.HostBoundary, Effect: effect}, nil
}

// RunLocalOperation implements LocalOperationRunner. The run passes the same profile gate as any operation (request schema and
// ceiling), has no step authority and no capture, and its answer is held to the profile's response ceiling and schema.
func (c *cabinetService) RunLocalOperation(ctx context.Context, moduleID, operation string, input []byte) (*LocalResult, error) {
	grant, err := c.authorizeLocal(moduleID, operation)
	if err != nil {
		return nil, err
	}
	m, err := c.GetModule(moduleID)
	if err != nil || m == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q is not loaded", moduleID)
	}
	var inputData interface{}
	if err := json.Unmarshal(input, &inputData); err != nil {
		return nil, fmt.Errorf("%w: the request is not JSON: %v", ErrInvalid, err)
	}
	step := ExecutionGraphStep{Raw: moduleID + "." + operation, ComponentID: moduleID, FunctionName: operation}
	gate, err := c.profileGateFor(ctx, m, step, inputData, nil, gateEnvelope{})
	if err != nil {
		return nil, err
	}
	if gate == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q has no admitted ABI profile", moduleID)
	}
	host, err := c.wasmManager.NewHostInstance(ctx, moduleID)
	if err != nil {
		return nil, fmt.Errorf("failed to create WASM host instance for module %q: %w", moduleID, err)
	}
	defer host.Close(ctx)
	if ierr := initializeInstance(ctx, host, gate); ierr != nil {
		return nil, ierr
	}
	runCtx := ctx
	if gate.timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, gate.timeout)
		defer cancel()
	}
	data, errJSON := host.Call(runCtx, gate.op.Name, moduleID, string(input))
	if gate.maxResponse > 0 && len(data) > gate.maxResponse {
		return nil, &ProfileGateError{Phase: RejectionPhaseDispatch, Code: CodeResponseTooLarge, base: ErrInvalid,
			Detail: fmt.Sprintf("the response is %d bytes, the profile allows %d", len(data), gate.maxResponse)}
	}
	if verr := gate.validateResponse(data, errJSON); verr != nil {
		return nil, verr
	}
	if errJSON != "null" && errJSON != "" {
		return nil, fmt.Errorf("%w: the module's local operation returned an error: %s", ErrInvalid, errJSON)
	}
	return &LocalResult{Response: []byte(data), Grant: *grant}, nil
}
