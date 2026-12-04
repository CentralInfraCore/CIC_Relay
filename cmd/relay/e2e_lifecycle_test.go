package main

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

func reactorProfile(p map[string]any) {
	p["lifecycle"] = map[string]any{"initialize": cabinet.LifecycleWASIReactor}
}

const reactorAnswer = `{"data":{"status":"ok"},"error":null}`

// A reactor guest under a reactor profile is initialized and then runs; the profile the step is bound to is the one that
// asks for it, and the chain verifies. (The step fails for want of an evaluation: the guest does not ask for one.)
func TestWP4E2E_TheInitializationIsBoundByTheProfileInTheChain(t *testing.T) {
	run, err := runEvalGuest(t, &scriptedRunner{}, true, reactorGuestWasm("cic-eval", "evaluate", reactorAnswer, false), reactorProfile)
	require.ErrorContains(t, err, "EVALUATION_MISSING", "it ran its operation")
	step := run.art.Steps[0]
	assert.Equal(t, cabinet.ExecutionFailed, step.Outcome.Execution)
	require.NotNil(t, step.Executed)
	in := run.load(t)
	assert.Empty(t, in.verify().Problems)
	decision := in.decisions[step.References.AuthorizationDecision.Digest]
	assert.Equal(t, step.Executed.Profile.Digest, decision["profile_digest"])
}

// Every host function of the reviewed surface refuses a module that calls it while initializing: the step fails before its
// operation, nothing is recorded as an interaction, and the failed step is verifiable.
func TestWP4E2E_NoHostFunctionIsUsableDuringTheInitialization(t *testing.T) {
	var calls [][2]string
	for module, fns := range expectedHostSurface {
		if module == "wasi_snapshot_preview1" {
			continue
		}
		for fn := range fns {
			calls = append(calls, [2]string{module, fn})
		}
	}
	require.NotEmpty(t, calls)
	sort.Slice(calls, func(i, j int) bool { return calls[i][0]+calls[i][1] < calls[j][0]+calls[j][1] })
	for _, c := range calls {
		t.Run(c[0]+"."+c[1], func(t *testing.T) {
			runner := &scriptedRunner{}
			run, err := runEvalGuest(t, runner, true, reactorGuestWasm(c[0], c[1], reactorAnswer, true), reactorProfile)
			require.ErrorContains(t, err, cabinet.CodeInitializeHostCall)
			assert.Empty(t, runner.requests)
			step := run.art.Steps[0]
			assert.Equal(t, cabinet.ExecutionFailed, step.Outcome.Execution, "the module's code ran: not a rejection")
			require.NotNil(t, step.Executed)
			assert.Nil(t, step.OutputDigest)
			assert.Zero(t, step.References.HostInteractions.Count)
			assert.Empty(t, run.load(t).verify().Problems)
		})
	}
}

// A reactor profile over a module without the export fails its step; the same module under a profile without a life cycle runs
// as before.
func TestWP4E2E_AReactorProfileNeedsTheExportAndOtherProfilesAreUnchanged(t *testing.T) {
	plain := callingGuestWasm("cic-eval", "evaluate", "{}", reactorAnswer)
	_, err := runEvalGuest(t, &scriptedRunner{}, true, plain, reactorProfile)
	require.ErrorContains(t, err, cabinet.CodeInitializeExportMissing)

	// no life cycle: the export is not called, so its host call never happens
	run, err := runEvalGuest(t, &scriptedRunner{}, true, reactorGuestWasm("cic-eval", "evaluate", reactorAnswer, true), nil)
	require.ErrorContains(t, err, "EVALUATION_MISSING")
	assert.Zero(t, run.art.Steps[0].References.HostInteractions.Count)
}
