// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rows is each claim as one line, so that a whole list is compared at once.
func rows(list []Claim) []string {
	var out []string
	for _, c := range list {
		line, _ := json.Marshal(c)
		out = append(out, string(line))
	}
	return out
}

func TestTheClaimListOfAVerifiedEvaluation(t *testing.T) {
	assert.Equal(t, []string{
		`{"id":"proof_chain_integrity","status":"ESTABLISHED","mandatory":true}`,
		`{"id":"evaluator_authorization","status":"ESTABLISHED","mandatory":true,"steps":[0,2]}`,
		`{"id":"evaluation_binding","status":"ESTABLISHED","mandatory":true,"steps":[0,2]}`,
		`{"id":"intent_origin","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"forms_materialization","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"schema_release_admission","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_RELEASE_POLICY"}`,
		`{"id":"expected_schema_release","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"observation_response_binding","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_SEND_RECORD"}`,
		`{"id":"step_input_composition","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_COMPOSITION"}`,
		`{"id":"workflow_input_origin","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"provider_correspondence","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"grammar_release_identity","status":"NOT_ESTABLISHED","mandatory":true,"reason":"NO_MATERIALIZATION_TRUST"}`,
		`{"id":"workflow_input_client_bytes","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_RAW_EVIDENCE"}`,
		`{"id":"composition_source_tokens","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_RAW_EVIDENCE"}`,
		`{"id":"observation_effective_config","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_CHECK_IMPLEMENTED"}`,
		`{"id":"observation_response_headers","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_CHECK_IMPLEMENTED"}`,
		`{"id":"observation_time","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_CHECK_IMPLEMENTED"}`,
		`{"id":"provider_attestation","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NOT_CLAIMED"}`,
		`{"id":"independent_time_evidence","status":"NOT_ESTABLISHED","mandatory":false,"reason":"OWNER_DECISION_PENDING"}`,
		`{"id":"write_evidence_chain","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_WRITE_EVIDENCE"}`,
		`{"id":"write_evidence_link","status":"NOT_ESTABLISHED","mandatory":false,"reason":"NO_WRITE_EVIDENCE"}`,
	}, rows(claims(VerdictVerified, []int{0, 2}, observationOrigin{reason: ReasonNoSendRecord}, inputComposition{reason: ReasonNoComposition}, schemaAdmission{reason: ReasonNoReleasePolicy}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)))
}

func TestNothingIsEstablishedFromEvidenceThatIsNotVerified(t *testing.T) {
	for _, c := range claims(VerdictNotVerified, []int{0}, observationOrigin{reason: ReasonNoSendRecord}, inputComposition{reason: ReasonNoComposition}, schemaAdmission{reason: ReasonNoReleasePolicy}, unjudged(), false, writeOutcome{}, writeOutcome{}, false) {
		assert.Equal(t, ClaimNotEstablished, c.Status, c.ID)
		assert.Empty(t, c.Steps, c.ID)
		assert.NotEmpty(t, c.Reason, c.ID)
	}
	list := claims(VerdictNotVerified, []int{0}, observationOrigin{reason: ReasonNoSendRecord}, inputComposition{reason: ReasonNoComposition}, schemaAdmission{reason: ReasonNoReleasePolicy}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)
	for _, c := range list[:3] {
		assert.Equal(t, ReasonEvidenceNotVerified, c.Reason, c.ID)
	}
}

func TestWithoutAnEvaluatedStepTheEvaluationClaimsAreNotEstablished(t *testing.T) {
	list := claims(VerdictVerified, nil, observationOrigin{reason: ReasonNoSendRecord}, inputComposition{reason: ReasonNoComposition}, schemaAdmission{reason: ReasonNoReleasePolicy}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)
	assert.Equal(t, ClaimEstablished, list[0].Status, "the chain does not depend on an evaluation")
	for _, c := range list[1:3] {
		assert.Equal(t, Claim{ID: c.ID, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonNoEvaluatedStep}, c)
	}
}

func TestTheFullAcceptanceNeedsEveryMandatoryClaim(t *testing.T) {
	all := func() []Claim {
		list := claims(VerdictVerified, []int{0}, observationOrigin{reason: ReasonNoSendRecord}, inputComposition{reason: ReasonNoComposition}, schemaAdmission{reason: ReasonNoReleasePolicy}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)
		for i := range list {
			if list[i].Mandatory {
				list[i].Status, list[i].Reason = ClaimEstablished, ""
			}
		}
		return list
	}
	assert.Equal(t, AcceptanceAccepted, fullAcceptance(AcceptanceAccepted, all()), "an open claim that is not mandatory does not block")
	for i, c := range all() {
		if !c.Mandatory {
			continue
		}
		list := all()
		list[i].Status = ClaimNotEstablished
		assert.Equal(t, AcceptanceNotAccepted, fullAcceptance(AcceptanceAccepted, list), c.ID)
	}
	assert.Equal(t, AcceptanceNotAccepted, fullAcceptance(AcceptanceNotAccepted, all()))
	assert.Equal(t, AcceptanceNotEvaluated, fullAcceptance(AcceptanceNotEvaluated, all()))
}

func TestAnAcceptedOperationIsNotFullyAccepted(t *testing.T) {
	doc, chain, recs := okArtifact(t)
	o := opts()
	o.HostInteractions = recs
	o.Persistence, o.Attestations, o.PolicyDigest, o.PersistenceRequired = persisted(chain), fakeAtt{}, "sha256:"+strings.Repeat("11", 32), true
	r := Verify(doc, o)
	require.Equal(t, AcceptanceAccepted, r.Acceptance)
	assert.Equal(t, AcceptanceNotAccepted, r.FullAcceptance)
	require.Len(t, r.Claims, 21)
	assert.Equal(t, ClaimEstablished, r.Claims[0].Status)
	assert.Equal(t, ReasonNoEvaluatedStep, r.Claims[2].Reason)
}

func TestAnUnreadableArtifactStillCarriesTheWholeList(t *testing.T) {
	r := Verify([]byte("{"), opts())
	require.Len(t, r.Claims, 21)
	assert.Equal(t, ReasonEvidenceNotVerified, r.Claims[0].Reason)
	assert.Equal(t, AcceptanceNotEvaluated, r.FullAcceptance)
}

func TestTheRecordedRunEstablishesItsEvaluationAndNoOrigin(t *testing.T) {
	r := recorded(t)
	res := Verify(r.doc, r.opt)
	require.Equal(t, VerdictVerified, res.EvidenceVerdict, res.Problems)
	status := map[string]string{}
	for _, c := range res.Claims {
		status[c.ID] = c.Status
	}
	assert.Equal(t, []int{0}, res.Claims[2].Steps)
	assert.Equal(t, ClaimEstablished, status[ClaimEvaluator])
	assert.Equal(t, ClaimEstablished, status[ClaimEvaluationBinding])
	for _, id := range []string{ClaimIntentOrigin, ClaimMaterialization, ClaimSchemaAdmission, ClaimExpectedSchema, ClaimObservationResponse, ClaimWorkflowInput} {
		assert.Equal(t, ClaimNotEstablished, status[id], id)
	}
}

func TestABoundObservationIsEstablishedOnItsPinsAndOnlyFromVerifiedEvidence(t *testing.T) {
	bound := observationOrigin{basis: []string{"send_policy=p"}}
	assert.Equal(t, Claim{ID: ClaimObservationResponse, Status: ClaimEstablished, Mandatory: true, Steps: []int{1}, Basis: []string{"send_policy=p"}},
		claims(VerdictVerified, []int{1}, bound, inputComposition{}, schemaAdmission{}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[7])
	assert.Equal(t, Claim{ID: ClaimObservationResponse, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonEvidenceNotVerified},
		claims(VerdictNotVerified, []int{1}, bound, inputComposition{}, schemaAdmission{}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[7])
	assert.Equal(t, Claim{ID: ClaimObservationResponse, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonNoEvaluatedStep},
		claims(VerdictVerified, nil, bound, inputComposition{}, schemaAdmission{}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[7])
}
