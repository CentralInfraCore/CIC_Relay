package cabinet

import (
	"context"
	"fmt"
)

// NativeHTTPComponent is the native HTTP capability. It binds no step effect and records no host interaction, so it is
// refused unless every condition of refuseNativeHTTP holds.
const NativeHTTPComponent = "http@1.0"

// CodeNativeHTTPRefused is the refusal of a workflow that contains the native HTTP capability.
const CodeNativeHTTPRefused = "NATIVE_HTTP_NOT_AUTHORIZED"

// WithNativeHTTP is the operator's explicit permission of the native HTTP capability. It is necessary and not sufficient:
// it overrides neither the caller's authentication nor an effect restriction.
func WithNativeHTTP() CabinetOption {
	return func(s *cabinetService) { s.nativeHTTP = true }
}

// refuseNativeHTTP refuses, before any step runs, a workflow with the native HTTP capability unless the operator permitted
// it, an authenticated principal asks, no evidence is recorded or required, and nothing restricts the effects of the
// execution: the capability records no interaction and cannot be held to a restriction.
func (c *cabinetService) refuseNativeHTTP(ctx context.Context, workflowID string, steps []ExecutionGraphStep) error {
	native, bound := false, ""
	for _, st := range steps {
		id := string(st.ComponentID)
		m, err := c.GetModule(st.ComponentID)
		if err == nil {
			id = m.ID()
		}
		if id == NativeHTTPComponent || string(st.ComponentID) == NativeHTTPComponent {
			native = true
		}
		c.profileMu.RLock()
		if c.profileBindings[id] != nil || c.profileRequired[id] {
			bound = id
		}
		c.profileMu.RUnlock()
	}
	if !native {
		return nil
	}
	if _, ok := AuthenticatedPrincipal(ctx); !ok {
		return fmt.Errorf("%w: workflow %q contains the native operation %q", ErrUnauthorized, workflowID, NativeHTTPComponent)
	}
	var why string
	switch {
	case !c.nativeHTTP:
		why = "the operator has not permitted it"
	case c.recorder != nil || c.traceV2 != nil || c.evidenceRequired:
		why = "evidence is recorded or required on this relay and the capability records no interaction"
	case c.effectPolicy != nil:
		why = "an effect policy restricts this relay and the capability cannot be held to it"
	case bound != "":
		why = fmt.Sprintf("the workflow has the effect-bound component %q and the capability cannot be held to an effect", bound)
	default:
		return nil
	}
	return &ProfileGateError{Phase: RejectionPhasePolicy, Code: CodeNativeHTTPRefused, base: ErrInvalid,
		Detail: fmt.Sprintf("workflow %q: %q is refused: %s", workflowID, NativeHTTPComponent, why)}
}
