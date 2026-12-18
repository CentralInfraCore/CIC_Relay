package cabinet

import "fmt"

// CodeEvidenceNotRecordable is the refusal, before the first step, of a workflow with a provider step whose execution
// could not be recorded.
const CodeEvidenceNotRecordable = "EVIDENCE_NOT_RECORDABLE"

// providerComponent says whether the component is bound to an ABI profile: only such a step can be given an external
// effect.
func (c *cabinetService) providerComponent(id string) bool {
	c.profileMu.RLock()
	defer c.profileMu.RUnlock()
	return c.profileBindings[id] != nil || c.profileRequired[id]
}

// refuseUnrecordableProvider refuses, before any step runs, a workflow with a provider step when what it does could not be
// recorded: ProofTrace V2 recording must be on; where evidence is required, a recorder too; and every step must have the
// executed identity without which no artifact of the run is built. That storing the artifact will
// succeed cannot be checked in advance; Setx reports it afterwards.
func (c *cabinetService) refuseUnrecordableProvider(workflowID string, steps []ExecutionGraphStep) error {
	var modules []*ModuleDescriptor
	provider := false
	for _, st := range steps {
		m, err := c.GetModule(st.ComponentID)
		if err != nil {
			modules = append(modules, nil) // the step fails on the missing component and is recorded as rejected
			continue
		}
		modules = append(modules, m)
		provider = provider || c.providerComponent(m.ID())
	}
	if !provider {
		return nil
	}
	refuse := func(why string) error {
		return &ProfileGateError{Phase: RejectionPhasePolicy, Code: CodeEvidenceNotRecordable, base: ErrInvalid,
			Detail: fmt.Sprintf("workflow %q has a provider step and is refused before its first step: %s", workflowID, why)}
	}
	// With generic dispatch off a profile-bound module runs through the legacy dispatch, which has no authority for an
	// external effect; with it on, no provider step runs unrecorded, whether evidence is required or not.
	if c.traceV2 == nil && (c.genericDispatch || c.evidenceRequired) {
		return refuse("ProofTrace V2 recording is off")
	}
	if c.evidenceRequired && c.recorder == nil {
		return refuse("evidence is required and no recorder is configured")
	}
	if c.traceV2 == nil {
		return nil // generic dispatch off and evidence not required: no step can be given an external effect
	}
	for i, m := range modules {
		if m == nil {
			continue
		}
		if _, ok := c.traceV2.source.ExecutedIdentity(m, steps[i].FunctionName); !ok {
			return refuse(fmt.Sprintf("step %d (%q) has no authenticated executed identity, so no artifact of the run could be built", i, m.ID()))
		}
	}
	return nil
}
