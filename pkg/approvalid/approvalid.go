// Package approvalid holds the minimal contract shared by the Approval verifier (pkg/approval) and the
// consumption ledger (pkg/approvalledger): the digest form, the identity of an Approval, and the closed set of
// refusal codes. It has no behaviour beyond validation, and imports nothing from either package, so they cannot
// grow different representations of the same thing.
package approvalid

import "regexp"

// digestRE is the closed digest form: "sha256:" followed by exactly 64 lowercase hex digits.
var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidDigest reports whether s is the closed digest form: "sha256:" and 64 lowercase hex digits.
func ValidDigest(s string) bool { return digestRE.MatchString(s) }

// Ref is what the ledger knows of an Approval: identities only, never its content. The ledger does not judge
// whether an Approval is valid; the verifier did that before the ledger is asked to reserve.
type Ref struct {
	// ApprovalDigest is sha256 of the canonical bytes of the signed Approval payload (see docs: one value, one meaning).
	ApprovalDigest string `json:"approval_digest"`
	// DecisionDigest is sha256 of the canonical bytes of the Decision the Approval approves.
	DecisionDigest string `json:"decision_digest"`
	// Target identifies the object written: "<operation>|<resource_id>" with the operation's name as the profile pins it.
	Target string `json:"target"`
}

// Valid reports whether the Ref is well formed.
func (r Ref) Valid() bool {
	return ValidDigest(r.ApprovalDigest) && ValidDigest(r.DecisionDigest) && r.Target != "" && len(r.Target) <= 512
}

// ContractVersion is the version of this shared contract. 1: the digest form, Ref and the first code set. 2: the codes
// CodeDecisionMalformed and CodeApprovalWindowOutsideDecision were added; no existing code changed its name or meaning.
//
// 3: added CodeHistoricalBundleUnavailable (the issuance-time evidence of an Approval cannot be shown, so its
// authenticity cannot be established) and CodeApprovalGenerationRevoked (the Approval may be authentic, but its issuance
// generation is below the minimum currently acceptable, so it carries no execution authority). Again additive.
//
// 4: added the codes of the five integration gates: CodeObserveDigestUnbound, CodeSCSDigestMismatch,
// CodeDerivationUnsupported, CodeMeasurementEvidenceInvalid, CodeCarriedNotPreserved. A code names the violated
// requirement, not a whole execution result: the runtime (denial) and the offline verifier (verification status) each
// reach it by their own checks and neither depends on the other's implementation. Again additive.
//
// 5: added CodeMinApprovalVersionLowered, the refusal of a bundle that lowers the minimum acceptable Approval
// generation. It is a different state change from CodeRevocationsShrink (the set of revoked Approvals shrank) and does
// not extend its meaning. Again additive.
//
// 6: added the codes of the unresolved-uncertainty rule: CodeTargetUncertain (a target on which an UNCERTAIN write has not
// been resolved accepts no new reservation, whatever Approval is presented and however much time has passed),
// CodeTargetOccupied (the logical target of a create is already realised by an earlier create) and CodeNotUncertain (a
// resolution was asked for an Approval that is not UNCERTAIN). Again additive; but the ledger no longer frees a target when
// a write ends UNCERTAIN, which is a change of the rule of a reservation, not of the name of a code.
const ContractVersion = 6

// Refusal codes. A refusal is fail-closed: nothing is signed, sent or reserved.
const (
	// Approval verification (pkg/approval).
	CodeApprovalMalformed = "APPROVAL_MALFORMED"
	// CodeApprovalSignature refuses an Approval whose signature does not verify under the approver key.
	CodeApprovalSignature = "APPROVAL_SIGNATURE_INVALID"
	// CodeApproverRole refuses an Approval whose approver key does not hold the approving role in the bundle.
	CodeApproverRole = "APPROVER_ROLE_MISSING"
	// CodeApproverIsWriter refuses an Approval whose approver is the writer principal; nobody approves their own write.
	CodeApproverIsWriter = "APPROVER_IS_WRITER"
	// CodeBundleMismatch refuses an Approval bound to a different trust bundle than the one it is checked against.
	CodeBundleMismatch = "BUNDLE_MISMATCH"
	// CodeApprovalRevoked refuses an Approval whose digest is on the bundle's revoked list.
	CodeApprovalRevoked = "APPROVAL_REVOKED"
	// CodeNotYetValid refuses an Approval used before its not_before time.
	CodeNotYetValid = "APPROVAL_NOT_YET_VALID"
	// CodeExpired refuses an Approval used after its not_after time.
	CodeExpired = "APPROVAL_EXPIRED"
	// CodeDecisionMismatch refuses an Approval that approves a different Decision than the one presented.
	CodeDecisionMismatch = "DECISION_MISMATCH"
	// CodeRevocationsShrink refuses a bundle update whose revoked list lost an element; the list only grows.
	CodeRevocationsShrink = "REVOCATIONS_SHRINK"
	// Added in contract version 2. CodeApprovalMalformed keeps its meaning: the Approval itself is invalid.
	CodeDecisionMalformed = "DECISION_MALFORMED"
	// CodeApprovalWindowOutsideDecision refuses an Approval whose validity window is not contained in the Decision's window.
	CodeApprovalWindowOutsideDecision = "APPROVAL_WINDOW_OUTSIDE_DECISION"
	// Added in contract version 3.
	CodeHistoricalBundleUnavailable = "HISTORICAL_BUNDLE_UNAVAILABLE"
	// CodeApprovalGenerationRevoked refuses an Approval whose issuance generation is below the minimum currently acceptable.
	CodeApprovalGenerationRevoked = "APPROVAL_GENERATION_REVOKED"
	// Added in contract version 4.
	CodeObserveDigestUnbound = "OBSERVE_DIGEST_UNBOUND"
	// CodeSCSDigestMismatch refuses a Decision whose scs_digest does not match the SCS presented for execution.
	CodeSCSDigestMismatch = "SCS_DIGEST_MISMATCH"
	// CodeDerivationUnsupported refuses a Decision whose derivation_id is not a derivation the relay can reproduce.
	CodeDerivationUnsupported = "DERIVATION_UNSUPPORTED"
	// CodeMeasurementEvidenceInvalid refuses execution when the measurement evidence of the member contract does not hold.
	CodeMeasurementEvidenceInvalid = "MEASUREMENT_EVIDENCE_INVALID"
	// CodeCarriedNotPreserved refuses a change that does not preserve the members the contract classes as carried.
	CodeCarriedNotPreserved = "CARRIED_NOT_PRESERVED"
	// Added in contract version 5.
	CodeMinApprovalVersionLowered = "MIN_APPROVAL_VERSION_LOWERED"
	// Ledger (pkg/approvalledger).
	CodeAlreadyConsumed = "APPROVAL_ALREADY_CONSUMED"
	// CodeTargetBusy refuses a reservation because another Approval already holds the same target.
	CodeTargetBusy = "TARGET_BUSY"
	// CodeTargetUncertain refuses a reservation because an earlier write on the same target ended UNCERTAIN and no
	// resolution has closed it. A new Approval or the passing of time does not.
	CodeTargetUncertain = "TARGET_UNCERTAIN"
	// CodeTargetOccupied refuses a reservation because the logical target of a create is already realised by an earlier
	// create that completed, or whose uncertain outcome was resolved as effected.
	CodeTargetOccupied = "TARGET_OCCUPIED"
	// CodeNotUncertain refuses a resolution for an Approval that is not UNCERTAIN.
	CodeNotUncertain = "APPROVAL_NOT_UNCERTAIN"
	// CodeLedgerCorrupt refuses to use a ledger whose content fails its own integrity checks.
	CodeLedgerCorrupt = "LEDGER_CORRUPT"
	// CodeLedgerRollback refuses to use a ledger that looks older than its high-water mark, a suspected rollback.
	CodeLedgerRollback = "LEDGER_ROLLBACK_SUSPECTED"
	// CodeLedgerLocked refuses an operation because the ledger lock is held by another party.
	CodeLedgerLocked = "LEDGER_LOCKED"
	// CodeLedgerWrite refuses an operation whose ledger write failed; nothing is treated as reserved or completed.
	CodeLedgerWrite = "LEDGER_WRITE_FAILED"
	// CodeBadRef refuses a Ref that is not well formed.
	CodeBadRef = "REF_MALFORMED"
	// CodeReferenceNotBound refuses a create whose desired state refers to an object that the ledger does not hold as a bound, settled
	// parent: it was never bound, its binding ended, its identity is not shown, or a write on it is running, unresolved or accepted.
	CodeReferenceNotBound = "REFERENCE_NOT_BOUND"
	// CodeHasDependents refuses a delete of an object that another bound object, created or still being created, refers to.
	CodeHasDependents = "HAS_DEPENDENTS"
)
