package cabinet

import "fmt"

// NativeGitComponent is the native component that clones a repository named by the caller. It records no host
// interaction, so no workflow that contains it runs.
const NativeGitComponent = "cic.pipeline.start@1.0"

// CodeNativeGitRefused is the refusal of a workflow that contains the native git operation.
const CodeNativeGitRefused = "NATIVE_GIT_NOT_RECORDED"

// refuseNativeGit refuses, before any step runs, a workflow with the native git operation. Neither a principal nor an
// operator setting permits it: its effect cannot be shown in the evidence of the execution.
func (c *cabinetService) refuseNativeGit(workflowID string, steps []ExecutionGraphStep) error {
	for _, st := range steps {
		id := string(st.ComponentID)
		if m, err := c.GetModule(st.ComponentID); err == nil {
			id = m.ID()
		}
		if id == NativeGitComponent || string(st.ComponentID) == NativeGitComponent {
			return &ProfileGateError{Phase: RejectionPhasePolicy, Code: CodeNativeGitRefused, base: ErrInvalid,
				Detail: fmt.Sprintf("workflow %q: %q is refused: its effect is not recorded as evidence", workflowID, NativeGitComponent)}
		}
	}
	return nil
}
