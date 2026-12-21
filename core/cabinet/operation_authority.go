package cabinet

import (
	"fmt"
)

// OperationGrant is what the module admission, the ABI profile and the operator's effect policy together allow one module to do
// for one operation: the same decision the profile gate makes for a step, asked without running anything. A caller that does not
// execute the module itself (a host route that sends what the Decision authorises) uses it to make the module's admission a
// precondition instead of a convention.
type OperationGrant struct {
	// ModuleID is the module and EnvelopeDigest its authenticated release-envelope identity.
	ModuleID, EnvelopeDigest string
	// ProfileID and ProfileDigest name the admitted ABI profile the module is bound to.
	ProfileID, ProfileDigest string
	// Operation, HostBoundary and Effect are the profile's operation as the gate resolves it.
	Operation, HostBoundary, Effect string
}

// OperationAuthorizer is implemented by a cabinet that can answer for an operation without running it.
type OperationAuthorizer interface {
	AuthorizeOperation(moduleID, operation, wantEffect string) (*OperationGrant, error)
}

// AuthorizeOperation asks the cabinet whether the module may perform the operation with the wanted effect. A cabinet that cannot
// answer authorises nothing.
func AuthorizeOperation(c Cabinet, moduleID, operation, wantEffect string) (*OperationGrant, error) {
	a, ok := c.(OperationAuthorizer)
	if !ok {
		return nil, fmt.Errorf("%w: this cabinet cannot authorize an operation", ErrInvalid)
	}
	return a.AuthorizeOperation(moduleID, operation, wantEffect)
}

// refuseOperation builds the gate's refusal of an operation.
func refuseOperation(code, format string, a ...any) error {
	return &ProfileGateError{Phase: RejectionPhasePolicy, Code: code, base: ErrInvalid, Detail: fmt.Sprintf(format, a...)}
}

// AuthorizeOperation implements OperationAuthorizer with the rules of the profile gate: the module is a loaded WASM module with an
// admitted ABI-profile binding for exactly its content, the profile declares the operation and the module's manifest declares it
// too, the operation is a sign+send operation, its effect (a contract-dependent effect takes the default of its resolution: no
// request is known here) is the wanted one, and the operator's effect policy allows it. Nothing is recorded and nothing runs.
func (c *cabinetService) AuthorizeOperation(moduleID, operation, wantEffect string) (*OperationGrant, error) {
	m, err := c.GetModule(moduleID)
	if err != nil || m == nil || m.NativeImpl != nil || m.WasmCode == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q is not a loaded WASM module", moduleID)
	}
	b, err := c.profileBindingFor(m)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q has no admitted ABI profile: an operation with an external effect needs one", moduleID)
	}
	op, found := b.Operation(operation)
	if !found {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q and its ABI profile %q do not both declare operation %q", moduleID, b.Profile.ProfileID, operation)
	}
	if op.HostBoundary != "sign+send" {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "operation %q has host boundary %q, not sign+send", operation, op.HostBoundary)
	}
	effect, _ := resolveEffect(op, nil)
	if effect != wantEffect {
		return nil, refuseOperation(CodeEffectNotAuthorized, "operation %q has effect %q, the path needs %q", operation, effect, wantEffect)
	}
	if c.effectPolicy == nil || !c.effectPolicy[effect] {
		return nil, refuseOperation(CodeEffectNotAuthorized, "operation %q has effect %q, which the operator's policy %v does not allow", operation, effect, c.allowedEffects())
	}
	return &OperationGrant{ModuleID: moduleID, EnvelopeDigest: b.EnvelopeDigest, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest,
		Operation: operation, HostBoundary: op.HostBoundary, Effect: effect}, nil
}
