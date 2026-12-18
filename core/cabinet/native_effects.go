package cabinet

import "fmt"

// CodeNativeEffectRefused is the refusal of a workflow with a native component whose effect is not recorded as evidence.
const CodeNativeEffectRefused = "NATIVE_EFFECT_NOT_RECORDED"

// SigningComponent is the one native component with an effect outside the process that runs without a recorded host
// interaction: it asks the relay's signing key for a signature over "sha256:<hex>" of the raw_artifact it is given.
// It is a protected component; the exception is for this identifier alone.
const SigningComponent = "cic.artifact.sign@1.0"

// effectFreeNative are the built-in native components that compute their answer inside the process.
var effectFreeNative = []string{"core.test@1.0", "cic.source.assert@1.0", "cic.schema.build@1.0", "cert.selfsigned@1.0"}

// unrecordedNative run programs on the host or in a container. Nothing binds or records what they do, and no option
// permits them.
var unrecordedNative = map[string]bool{
	"ci.build@1.0": true, "cic.pipeline.test@1.0": true, "cic.pipeline.validate@1.0": true,
	"cic.pipeline.release@1.0": true, "cic.repo.build@1.0": true,
}

// actsOutside says whether a native component that may run has an effect outside the process: the signing component and
// the native HTTP capability, whatever its method.
func actsOutside(id string) bool {
	return id == SigningComponent || id == NativeHTTPComponent
}

// WithEffectFreeNative is the assertion of the code that registers its own native components that they have no effect
// outside the process. It cannot permit a component that is refused by name.
func WithEffectFreeNative(ids ...string) CabinetOption {
	return func(s *cabinetService) {
		if s.effectFree == nil {
			s.effectFree = map[string]bool{}
		}
		for _, id := range ids {
			s.effectFree[id] = true
		}
	}
}

// nativeMayRun says whether the native component may run at all. The native git and HTTP capabilities have refusals of
// their own and are not decided here.
func (c *cabinetService) nativeMayRun(id string) bool {
	if unrecordedNative[id] {
		return false
	}
	if id == SigningComponent || id == NativeHTTPComponent || id == NativeGitComponent || c.effectFree[id] {
		return true
	}
	for _, free := range effectFreeNative {
		if id == free {
			return true
		}
	}
	return false
}

// refuseUnrecordedNative refuses, before any step runs, a workflow with a native component that is not known to be free
// of effects: a component nobody classified is refused.
func (c *cabinetService) refuseUnrecordedNative(workflowID string, steps []ExecutionGraphStep) error {
	for _, st := range steps {
		m, err := c.GetModule(st.ComponentID)
		if err != nil {
			continue // the step fails on the missing component; nothing of it runs
		}
		if m.NativeImpl != nil && !c.nativeMayRun(m.ID()) {
			return &ProfileGateError{Phase: RejectionPhasePolicy, Code: CodeNativeEffectRefused, base: ErrInvalid,
				Detail: fmt.Sprintf("workflow %q: the native component %q is refused: its effect is not recorded as evidence", workflowID, m.ID())}
		}
	}
	return nil
}
