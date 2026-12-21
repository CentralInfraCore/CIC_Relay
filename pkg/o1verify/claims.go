// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

// ORIGIN-4: the result names, one by one, what was established and what was not. The list, the order, which claims are
// mandatory and every status are decided here, from this verifier's own checks. No option, input or artifact member adds,
// removes, relaxes or asserts a claim.

// The statuses of a claim.
const (
	// ClaimEstablished: this verifier checked it for the listed scope and it holds.
	ClaimEstablished = "ESTABLISHED"
	// ClaimNotEstablished: nothing here shows it; the reason says why.
	ClaimNotEstablished = "NOT_ESTABLISHED"
)

// The reasons of a claim that is not established.
const (
	// ReasonEvidenceNotVerified: the evidence verdict is not VERIFIED, so nothing is derived from it.
	ReasonEvidenceNotVerified = "EVIDENCE_NOT_VERIFIED"
	// ReasonNoEvaluatedStep: no successful step of the artifact was evaluated.
	ReasonNoEvaluatedStep = "NO_EVALUATED_STEP"
	// ReasonNoCheck: this verifier has no check that could establish it.
	ReasonNoCheck = "NO_CHECK_IMPLEMENTED"
	// ReasonNeverClaimed: the PoC does not claim it at all (a provider's own cryptographic attestation).
	ReasonNeverClaimed = "NOT_CLAIMED"
	// ReasonOwnerDecision: whether and how it is required is an owner decision that has not been taken.
	ReasonOwnerDecision = "OWNER_DECISION_PENDING"
)

// The claim identifiers. A change of the list, of a meaning or of what is mandatory is a new verifier version.
const (
	// ClaimProofChain: the proof chain and the evidence it names are authentic and complete.
	ClaimProofChain = "proof_chain_integrity"
	// ClaimEvaluator: the module, the evaluator and its policy of every successful evaluated step were authorised.
	ClaimEvaluator = "evaluator_authorization"
	// ClaimEvaluationBinding: the output of every successful evaluated step is bound to its inputs, request and verdict.
	ClaimEvaluationBinding = "evaluation_binding"
	// ClaimIntentOrigin: the authored intent comes from an authenticated source.
	ClaimIntentOrigin = "intent_origin"
	// ClaimMaterialization: object, receipt and element evidence derive from authenticated materialization inputs.
	ClaimMaterialization = "forms_materialization"
	// ClaimSchemaAdmission: the schema every successful evaluated step was bound with is, byte for byte, a signed registry
	// release the pinned trust policy admits at the time of the check.
	ClaimSchemaAdmission = "schema_release_admission"
	// ClaimExpectedSchema: the admitted schema is the one the authenticated materialization inputs name. An admitted release
	// is not by itself the expected one; this verifier has no check for it.
	ClaimExpectedSchema = "expected_schema_release"
	// ClaimWorkflowInput: the whole workflow input, in its canonical bytes, is the one the authenticated manifest
	// approves, and what was evaluated takes its caller members from it.
	ClaimWorkflowInput = "workflow_input_origin"
	// ClaimGrammarRelease: the grammar files the object was materialised under are those of an admitted primitive
	// release, and the manifest's release members are what that release's record says.
	ClaimGrammarRelease = "grammar_release_identity"
	// ClaimClientBytes: the bytes the client sent are retained and are what the canonical input was read from.
	ClaimClientBytes = "workflow_input_client_bytes"
	// ClaimCorrespondence: the object reached the provider's attributes through exactly the correspondence the author
	// named, an admitted release; or through none, and none was named.
	ClaimCorrespondence = "provider_correspondence"
	// ClaimObservationResponse: the observed state is that of a provider response recorded by this execution, in scope.
	ClaimObservationResponse = "observation_response_binding"
	// ClaimEffectiveConfig: the effective configuration of the observation is the one a pinned profile gives from the recorded
	// response: its declared fields copied, the others derived by the profile's rules, and nothing else.
	ClaimEffectiveConfig = "observation_effective_config"
	// ClaimResponseHeaders: response header values of the observation (etag, request id) are the provider's.
	ClaimResponseHeaders = "observation_response_headers"
	// ClaimObservationTime: the observation time is a trustworthy time.
	ClaimObservationTime = "observation_time"
	// ClaimInputComposition: the input of every successful evaluated step is a composition, and the input of every
	// composing step is the pinned declaration over what this execution produced and, for caller members, over its
	// workflow input, in the retained canonical bytes. The pins accept step texts, not a whole workflow graph.
	ClaimInputComposition = "step_input_composition"
	// ClaimSourceTokens: the numbers of the composed sources were first written as the retained bytes write them.
	ClaimSourceTokens = "composition_source_tokens"
	// ClaimProviderAttestation: the provider itself attested the observation.
	ClaimProviderAttestation = "provider_attestation"
	// ClaimIndependentTime: an independent party shows when the signatures existed.
	ClaimIndependentTime = "independent_time_evidence"
)

// Claim is one statement of the result.
type Claim struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Mandatory claims must all be established for the full acceptance.
	Mandatory bool `json:"mandatory"`
	// Reason is set exactly when the claim is not established.
	Reason string `json:"reason,omitempty"`
	// Steps are the positions of the steps an established evaluation or observation claim covers.
	Steps []int `json:"steps,omitempty"`
	// Basis names the operator pins an established claim rests on.
	Basis []string `json:"basis,omitempty"`
	// Members says where each member of the composed inputs comes from; only on an established composition claim.
	Members []ComposedMember `json:"members,omitempty"`
	// Releases says for the schema of each evaluated step what the pinned policy admitted or refused; CheckedAt is the
	// verifier's time of that check. Only on the schema admission claim, where a check ran.
	Releases  []SchemaRelease `json:"releases,omitempty"`
	CheckedAt string          `json:"checked_at,omitempty"`
}

// claims derives the claim list from the verdict and from the successful evaluated steps this verifier checked.
func claims(verdict string, evaluated []int, origin observationOrigin, composed inputComposition, schemas schemaAdmission, material materialOutcome, requireEffective bool, write, link writeOutcome, requireWrite bool) []Claim {
	verified := verdict == VerdictVerified
	fromEvidence := func(id string) Claim {
		if !verified {
			return Claim{ID: id, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonEvidenceNotVerified}
		}
		return Claim{ID: id, Status: ClaimEstablished, Mandatory: true}
	}
	fromEvaluation := func(id string) Claim {
		c := fromEvidence(id)
		if !verified {
			return c
		}
		if len(evaluated) == 0 {
			return Claim{ID: id, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonNoEvaluatedStep}
		}
		c.Steps = evaluated
		return c
	}
	open := func(id string, mandatory bool, reason string) Claim {
		return Claim{ID: id, Status: ClaimNotEstablished, Mandatory: mandatory, Reason: reason}
	}
	observation := fromEvaluation(ClaimObservationResponse)
	if observation.Status == ClaimEstablished {
		if origin.reason == "" {
			observation.Basis = origin.basis
		} else {
			observation = open(ClaimObservationResponse, true, origin.reason)
		}
	}
	// The effective configuration is optional unless the operator requires it (the full acceptance does): then a claim that
	// was not checked (no profile pinned) or not established is a mandatory claim that is open, never a pass.
	effective := open(ClaimEffectiveConfig, requireEffective, ReasonNoCheck)
	if observation.Status == ClaimEstablished && origin.effective.checked {
		effective = fromEvaluation(ClaimEffectiveConfig)
		effective.Mandatory = requireEffective
		if origin.effective.reason == "" {
			effective.Basis = origin.effective.basis
		} else {
			effective = open(ClaimEffectiveConfig, requireEffective, origin.effective.reason)
		}
	}
	writeClaim := Claim{ID: ClaimWriteEvidence, Status: ClaimNotEstablished, Mandatory: requireWrite, Reason: write.reason, Basis: write.basis}
	switch {
	case !verified:
		writeClaim.Reason, writeClaim.Basis = ReasonEvidenceNotVerified, nil
	case write.supplied && write.reason == "":
		writeClaim.Status, writeClaim.Reason = ClaimEstablished, ""
	case write.reason == "":
		writeClaim.Reason = ReasonNoWriteEvidence
	}
	// the link is judged on the same supplied packages; it is established only with the chain, which it reads
	linkClaim := Claim{ID: ClaimWriteLink, Status: ClaimNotEstablished, Mandatory: requireWrite, Reason: link.reason, Basis: link.basis}
	switch {
	case !verified:
		linkClaim.Reason, linkClaim.Basis = ReasonEvidenceNotVerified, nil
	case link.supplied && link.reason == "" && writeClaim.Status == ClaimEstablished:
		linkClaim.Status, linkClaim.Reason = ClaimEstablished, ""
	case link.reason == "" && !link.supplied:
		linkClaim.Reason = ReasonNoWriteEvidence
	case link.reason == "":
		linkClaim.Reason = writeClaim.Reason
	}
	admission := fromEvaluation(ClaimSchemaAdmission)
	if admission.Status == ClaimEstablished && schemas.reason != "" {
		admission = open(ClaimSchemaAdmission, true, schemas.reason)
	}
	if verified {
		admission.Releases, admission.CheckedAt = schemas.releases, schemas.checkedAt
		if admission.Status == ClaimEstablished {
			admission.Basis = schemas.basis
		}
	}
	// authored is one claim of the materialisation: it holds only on its own check
	authored := func(id string, m materialClaim) Claim {
		c := fromEvaluation(id)
		if c.Status != ClaimEstablished {
			return c
		}
		if m.reason != "" {
			return open(id, true, m.reason)
		}
		c.Basis = m.basis
		return c
	}
	composition := fromEvidence(ClaimInputComposition)
	if verified {
		if reason := composed.covers(evaluated); reason == "" {
			composition.Steps, composition.Basis, composition.Members = composed.steps, composed.basis, composed.members
		} else {
			composition = open(ClaimInputComposition, true, reason)
		}
	}
	return []Claim{
		fromEvidence(ClaimProofChain),
		fromEvaluation(ClaimEvaluator),
		fromEvaluation(ClaimEvaluationBinding),
		authored(ClaimIntentOrigin, material.origin),
		authored(ClaimMaterialization, material.derived),
		admission,
		authored(ClaimExpectedSchema, material.expected),
		observation,
		composition,
		authored(ClaimWorkflowInput, judgeWorkflowInput(material, composed, evaluated)),
		authored(ClaimCorrespondence, material.mapped),
		authored(ClaimGrammarRelease, material.grammar),
		open(ClaimClientBytes, false, ReasonNoRawEvidence),
		open(ClaimSourceTokens, false, ReasonNoRawEvidence),
		effective,
		open(ClaimResponseHeaders, false, ReasonNoCheck),
		open(ClaimObservationTime, false, ReasonNoCheck),
		open(ClaimProviderAttestation, false, ReasonNeverClaimed),
		open(ClaimIndependentTime, false, ReasonOwnerDecision),
		writeClaim,
		linkClaim,
	}
}

// fullAcceptance is the acceptance of the whole claim: the operation is accepted and every mandatory claim is established.
func fullAcceptance(acceptance string, list []Claim) string {
	if acceptance != AcceptanceAccepted {
		return acceptance
	}
	for _, c := range list {
		if c.Mandatory && c.Status != ClaimEstablished {
			return AcceptanceNotAccepted
		}
	}
	return AcceptanceAccepted
}
