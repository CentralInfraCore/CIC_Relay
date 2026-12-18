package cabinet

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Regression tests for the gaps the targeted mutation review found (survivors of the whole test suite).
// They add no behaviour: each pins what the code already does at a security or evidence boundary.

// service.go: a run that composed its inputs is not a success when its evidence could not be built.
func TestAComposedRunWhoseEvidenceCannotBeBuiltIsNotASuccess(t *testing.T) {
	// the source gives no authenticated executed identity, so the artifact cannot be built
	r, _ := composeRun(t, &keepingSource{fakeSource: fakeSource{noIdentity: true}}, okEcho, goodAnswer)
	resp, err := r.runWith(t, map[string]any{"scope_id": "s-1"}, readStep, bindStep, verdictStep)
	require.Error(t, err)
	assert.Nil(t, resp)
	var lost *EvidenceRequiredError
	require.ErrorAs(t, err, &lost)
	assert.Equal(t, ProofErrEvidenceNotStored, lost.ErrorCode)
	assert.False(t, lost.Indeterminate, "nothing acted outside the process")
	assert.Empty(t, r.arts)

	// the same failure on a run that composed nothing keeps the response and states the missing artifact
	plain := newV2Run(t, fakeSource{noIdentity: true}, okEcho)
	resp, err = plain.run(t, "echo@1.0.echo(input)")
	require.NoError(t, err)
	assert.Equal(t, &EvidenceV2Status{Code: EvidenceV2NotBuilt}, resp.EvidenceV2)
}

// prooftrace_v2_trace.go: a step refused at the authorization boundary is recorded as denied, with the decision
// reference the source gives, and an empty-step failure records nothing and keeps its own error.
func TestARefusedStepIsRecordedAsDeniedWithItsDecisionReference(t *testing.T) {
	r := newV2Run(t, fakeSource{protected: "echo@1.0"}, okEcho, "echo@1.0")
	_, err := r.run(t, "echo@1.0.echo(input) -> out")
	require.ErrorIs(t, err, ErrUnauthorized)
	require.Len(t, r.arts, 1)
	s := r.arts[0].Steps[0]
	assert.Equal(t, AuthorizationDenied, s.Outcome.Authorization)
	require.NotNil(t, s.References.AuthorizationDecision)
	assert.Equal(t, "sha256:"+strings.Repeat("56", 32), s.References.AuthorizationDecision.Digest, "the source's decision record")
	assert.Nil(t, s.Executed)
}

// the cabinet refuses a protected step the source did not decide: no artifact can claim a denial without a decision
// record, so none is stored, and the refusal itself is returned unchanged (nothing is owed as evidence: nothing ran).
func TestAStepRefusedByTheCabinetAloneIsNeverRecordedWithoutADecision(t *testing.T) {
	r := newV2Run(t, fakeSource{}, okEcho, "echo@1.0")
	resp, err := r.run(t, "echo@1.0.echo(input) -> out")
	require.ErrorIs(t, err, ErrUnauthorized)
	assert.Nil(t, resp)
	assert.False(t, IsEvidenceRequired(err))
	assert.Empty(t, r.arts)
}

func TestAFailureBeforeTheFirstStepRecordsNothingAndKeepsItsError(t *testing.T) {
	r := newV2Run(t, fakeSource{}, okEcho)
	resp, err := r.run(t, "missing@1.0.echo(input) -> out")
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.False(t, IsEvidenceRequired(err), "nothing ran, so no evidence is owed: %v", err)
	assert.NotErrorIs(t, err, ErrUnauthorized)
}

// graph.go: a step with a closing but no opening parenthesis is refused, not sliced.
func TestAStepNeedsBothParentheses(t *testing.T) {
	for _, s := range []string{"echo@1.0.echo)", "x)", ")", "echo@1.0.echo(input", "echo@1.0.echo input"} {
		assert.NotPanics(t, func() {
			_, err := parseStep(s)
			require.Error(t, err, s)
			assert.Contains(t, err.Error(), "missing parentheses", s)
		}, s)
	}
	_, err := parseStep("echo@1.0.echo(input)")
	assert.NoError(t, err)
}

// profile_gate.go: the request ceiling refuses one byte over and accepts exactly the ceiling; no ceiling accepts.
func TestTheRequestCeilingIsExact(t *testing.T) {
	input := map[string]any{"k": "xxxx"}
	raw, err := json.Marshal(input)
	require.NoError(t, err)
	n := len(raw)

	for _, tc := range []struct {
		name  string
		limit int
		ok    bool
	}{{"exactly the ceiling", n, true}, {"one byte over", n - 1, false}, {"no ceiling configured", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			svc, host, b, _ := gateSvc(t, []string{EffectLocal, EffectExternalRead})
			b.Profile.Limits = &AbiLimits{MaxRequestBytes: tc.limit}
			host.On("Call", mock.Anything, "describe", mock.Anything, mock.Anything).Return(`{"data":"d"}`, "null").Maybe()
			_, err := runWith(t, svc, "describe", input)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			requireGateError(t, err, RejectionPhaseDispatch, CodeRequestTooLarge)
			host.AssertNotCalled(t, "Call", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

var _ = context.Background
