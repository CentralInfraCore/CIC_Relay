package m5evidence

// Verifier-level refusal reasons. The codes that name a violated requirement of the Approval chain or of the five
// integration gates are the shared approvalid codes and are used from there, never respelled. The reasons below are the
// spellings the WP6 vectors use for requirements that approvalid (contract version 5) has no code for; they are local to this
// package until the owner decides whether the shared contract grows (an open question, not a decision taken here).
const (
	// ReasonPRRDerivationMismatch is a sent body, or a recorded expected/actual canonical_prr_digest, that is not the
	// body the host derives from the retained observe#1, SCS and member contract.
	ReasonPRRDerivationMismatch = "PRR_DERIVATION_MISMATCH"
	// ReasonReservedPathPresent is a sent body that sets a provider-owned (reserved) path.
	ReasonReservedPathPresent = "RESERVED_PATH_PRESENT"
	// ReasonBodyBytesMismatch is a sent body that is not exactly the pinned serialization of its own canonical value, or a
	// recorded request_body_sha256 that is not the digest of the retained sent bytes.
	ReasonBodyBytesMismatch = "BODY_BYTES_MISMATCH"
	// ReasonSerializerMismatch is a recorded serializer_id that is not the one the member contract pins.
	ReasonSerializerMismatch = "SERIALIZER_MISMATCH"
	// ReasonContractDigestMismatch is a Decision or record member_contract_digest that is not the digest of the retained, pinned contract.
	ReasonContractDigestMismatch = "CONTRACT_DIGEST_MISMATCH"
	// ReasonContractNotPinned is a retained member contract whose digest the operator policy does not pin.
	ReasonContractNotPinned = "CONTRACT_NOT_PINNED"
	// ReasonIfMatchMismatch is a recorded If-Match that is not the etag of the retained observe#1 evidence.
	ReasonIfMatchMismatch = "IF_MATCH_MISMATCH"
	// ReasonSignedAtMissing is a record without a well-formed signed_at under a policy that requires it.
	ReasonSignedAtMissing = "SIGNED_AT_MISSING"
	// ReasonPostStateMismatch is an observe#2 that is not observe#1 plus the approved changes, volatile members excluded.
	ReasonPostStateMismatch = "POSTSTATE_MISMATCH"
	// ReasonApprovalReused is an approval_digest that appears in more than one execution of the evidence set (or twice in the ledger).
	ReasonApprovalReused = "APPROVAL_REUSED"
	// ReasonLedgerHeadRegressed is a ledger head that steps back or forks between evidence, or against the recorded high-water mark.
	ReasonLedgerHeadRegressed = "LEDGER_HEAD_REGRESSED"
	// ReasonEvidenceNotRetained is required evidence that is only referenced, or absent, instead of retained.
	ReasonEvidenceNotRetained = "EVIDENCE_NOT_RETAINED"
	// ReasonChainGap is a missing, reordered or unlinked step between the retained observations, decision, approval,
	// record, execution result and ledger.
	ReasonChainGap = "CHAIN_GAP"
	// ReasonSecretInEvidence is a token, key or provider identifier pattern in a retained log.
	ReasonSecretInEvidence = "SECRET_IN_EVIDENCE"
	// ReasonProducerClaimOnly is a recorded claim whose evidence is not in the package at all.
	ReasonProducerClaimOnly = "PRODUCER_CLAIM_ONLY"
	// ReasonNumberNotSupported is any number outside the integer-only numeric profile in a retained document.
	ReasonNumberNotSupported = "NUMBER_NOT_SUPPORTED"
	// ReasonFormatUnsupported is a package whose manifest names a format this verifier does not read.
	ReasonFormatUnsupported = "FORMAT_UNSUPPORTED"
	// ReasonEvidenceMalformed is a retained document that is not well formed in the scaffold format.
	ReasonEvidenceMalformed = "EVIDENCE_MALFORMED"
	// ReasonPolicyIncomplete is a verifier policy that lacks what the verification needs to anchor trust.
	ReasonPolicyIncomplete = "POLICY_INCOMPLETE"
	// ReasonExecutionNotSuccessful is an execution result that is not a 2xx provider response.
	ReasonExecutionNotSuccessful = "EXECUTION_NOT_SUCCESSFUL"
	// ReasonSelfCheckFailed is a disagreement between two independent computations of one digest inside the verifier.
	ReasonSelfCheckFailed = "VERIFIER_SELF_CHECK_FAILED"
)

// The reasons of the create and resolution packages. The names are those of the host's own refusals (pkg/controlledwrite) where
// the host refuses the same thing before sending, so a package and a refusal speak of one rule in one word.
const (
	// ReasonScopeNotAllowed is a CreateDecision whose scope is not one of the scopes the operator pinned.
	ReasonScopeNotAllowed = "SCOPE_NOT_ALLOWED"
	// ReasonScopeMismatch is a desired state that does not add the scope member with the Decision's scope.
	ReasonScopeMismatch = "SCOPE_MISMATCH"
	// ReasonLogicalTargetMismatch is a desired state that does not add the name member with the Decision's logical target.
	ReasonLogicalTargetMismatch = "LOGICAL_TARGET_MISMATCH"
	// ReasonReferenceLiteral is a pinned reference member that holds a provider identifier or anything but a reference.
	ReasonReferenceLiteral = "REFERENCE_LITERAL"
	// ReasonReferenceNotPinned is a reference at a member the policy does not pin, or a malformed reference.
	ReasonReferenceNotPinned = "REFERENCE_NOT_PINNED"
	// ReasonReferenceUnbound is a reference the ledger does not back: no binding of its parent before the create, or a set of parent objects
	// recorded for the create that is not the one its references name.
	ReasonReferenceUnbound = "REFERENCE_NOT_BOUND"
	// ReasonCreateTargetMismatch is a CreateDecision or a record that is not the operation, binding, method or path the operator pinned.
	ReasonCreateTargetMismatch = "TARGET_MISMATCH"
	// ReasonAbsenceMismatch is retained absence evidence that is not the evidence the CreateDecision names, or is not about its target.
	ReasonAbsenceMismatch = "ABSENCE_EVIDENCE_MISMATCH"
	// ReasonResolutionTargetMismatch is a resolution of a target the operator did not pin.
	ReasonResolutionTargetMismatch = "RESOLUTION_TARGET_MISMATCH"
	// ReasonEvidenceMismatch is retained resolution evidence that is not the evidence the ResolutionDecision names.
	ReasonEvidenceMismatch = "RESOLUTION_EVIDENCE_MISMATCH"
	// ReasonBindingNotShown is a binding whose evidence does not show exactly one object carrying the create's marker.
	ReasonBindingNotShown = "BINDING_NOT_SHOWN"
	// ReasonAdoptionNotShown is an adoption whose evidence does not show the object under the logical name.
	ReasonAdoptionNotShown = "ADOPTION_NOT_SHOWN"
	// ReasonEvidenceNotJudged is a resolution package verified without a judge: what the evidence shows is then not established.
	ReasonEvidenceNotJudged = "RESOLUTION_EVIDENCE_NOT_JUDGED"
	// ReasonEvidenceRejected is resolution evidence that the judge finds does not show the outcome of the Decision.
	ReasonEvidenceRejected = "RESOLUTION_EVIDENCE_REJECTED"
)
