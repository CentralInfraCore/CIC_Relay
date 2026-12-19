// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"os"
	"testing"

	"centralrelay/pkg/materialization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// approvedRun is the materialisation outcome of the reference case whose manifest approves a workflow input, with that
// input.
func approvedRun(t *testing.T) (materialOutcome, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms        materialization.Implementation
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Approved     struct {
			Schema, Document, Manifest, Signature, Projection, Receipt, Evidence string
			WorkflowInput                                                        string `json:"workflow_input"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	trust, err := materialization.AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	c := v.Approved
	opt := Options{MaterializationTrust: trust, Forms: v.Forms,
		Materialization: &Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)}}
	got := judgeMaterialization(opt, []materialStep{{step: materialization.Step{Schema: []byte(c.Schema), Projection: []byte(c.Projection),
		Receipt: []byte(c.Receipt), Evidence: []byte(c.Evidence)}}})
	require.Empty(t, got.derived.reason)
	require.Empty(t, got.mapped.reason, "no correspondence is named and none is used")
	return got, []byte(c.WorkflowInput)
}

func TestTheWorkflowInputClaimNeedsApprovalCompositionAndTheRetainedBytes(t *testing.T) {
	material, input := approvedRun(t)
	composed := inputComposition{steps: []int{2}, basis: []string{"step_text=x"}, caller: callerInput{digest: sha(input)}}
	good := judgeWorkflowInput(material, composed, []int{2})
	require.Empty(t, good.reason)
	a := material.approved
	assert.Equal(t, []string{a.TrustDigest, a.ManifestDigest, a.Signer, "workflow_input=" + sha(input), "step_text=x"}, good.basis)
	row := claims(VerdictVerified, []int{2}, observationOrigin{}, composed, schemaAdmission{}, material, false, writeOutcome{}, writeOutcome{}, false)[9]
	assert.Equal(t, Claim{ID: ClaimWorkflowInput, Status: ClaimEstablished, Mandatory: true, Basis: good.basis, Steps: []int{2}}, row)

	reason := func(m materialOutcome, c inputComposition, evaluated []int, want string) {
		t.Helper()
		got := judgeWorkflowInput(m, c, evaluated)
		assert.Equal(t, want, got.reason)
		assert.Empty(t, got.basis)
	}
	reason(unjudged(), composed, []int{2}, ReasonNoMaterializationTrust)
	reason(material, inputComposition{reason: ReasonStepTextNotPinned}, []int{2}, ReasonStepTextNotPinned)
	reason(material, composed, []int{3}, ReasonEvaluatedInputNotComposed)
	unread := composed
	unread.caller = callerInput{reason: ReasonNoReferenceStep}
	reason(material, unread, []int{2}, ReasonNoReferenceStep)
	other := composed
	other.caller.digest = sha([]byte("{}"))
	reason(material, other, []int{2}, materialization.CodeWorkflowInput)
	v1opt, step, _, _ := materialRun(t)
	reason(judgeMaterialization(v1opt, []materialStep{step}), composed, []int{2}, materialization.CodeNoWorkflowInput)
}

// the retained bytes of the whole reading have to be there and be the canonical ones
func TestTheWholeReadingIsTakenFromRetainedCanonicalBytes(t *testing.T) {
	good, spaced := []byte(`{"a":"1"}`), []byte(`{ "a":"1"}`)
	check := func(objects originEvidence, input []byte, execution string) (callerInput, []string) {
		var problems []string
		steps := []any{map[string]any{"name": "m@1.0.read(input) -> r", "input_digest": sha(input), "outcome": map[string]any{"execution": execution}}}
		vars, read, _, _ := compositionSteps(steps)
		c := &compositionCheck{opt: Options{Evidence: objects}, steps: vars, read: read,
			fail: func(f string, _ ...any) { problems = append(problems, f) }}
		return c.wholeInput(), problems
	}
	got, problems := check(originEvidence{sha(good): good}, good, "SUCCEEDED")
	assert.Equal(t, callerInput{digest: sha(good)}, got)
	assert.Empty(t, problems)
	got, problems = check(originEvidence{}, good, "SUCCEEDED")
	assert.Empty(t, got.digest)
	assert.NotEmpty(t, got.reason)
	assert.Empty(t, problems)
	got, problems = check(originEvidence{sha(spaced): spaced}, spaced, "SUCCEEDED")
	assert.Equal(t, callerInput{reason: ReasonNoReferenceStep}, got)
	assert.Len(t, problems, 1)
	got, _ = check(originEvidence{sha(good): good}, good, "FAILED")
	assert.Equal(t, callerInput{reason: ReasonNoReferenceStep}, got)
}
