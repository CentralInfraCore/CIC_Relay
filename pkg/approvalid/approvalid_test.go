package approvalid

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDigestFormIsClosed(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	assert.True(t, ValidDigest(good))
	for name, bad := range map[string]string{
		"empty": "", "no prefix": strings.Repeat("a", 64), "upper": "sha256:" + strings.Repeat("A", 64),
		"short": "sha256:" + strings.Repeat("a", 63), "long": "sha256:" + strings.Repeat("a", 65),
		"newline": good + "\n", "other algorithm": "sha512:" + strings.Repeat("a", 64),
	} {
		assert.False(t, ValidDigest(bad), name)
	}
}

func TestRefValidity(t *testing.T) {
	d := "sha256:" + strings.Repeat("b", 64)
	assert.True(t, Ref{ApprovalDigest: d, DecisionDigest: d, Target: "execute|r1"}.Valid())
	assert.False(t, Ref{ApprovalDigest: d, DecisionDigest: d}.Valid(), "no target")
	assert.False(t, Ref{ApprovalDigest: "x", DecisionDigest: d, Target: "t"}.Valid())
	assert.False(t, Ref{ApprovalDigest: d, DecisionDigest: "x", Target: "t"}.Valid())
	assert.True(t, Ref{ApprovalDigest: d, DecisionDigest: d, Target: strings.Repeat("t", 512)}.Valid(), "the longest target is 512 bytes")
	assert.False(t, Ref{ApprovalDigest: d, DecisionDigest: d, Target: strings.Repeat("t", 513)}.Valid())
}

// the version-1 codes keep their exact spelling (a verifier and an evidence file may already name them).
func TestVersionOneCodesAreUnchanged(t *testing.T) {
	want := map[string]string{
		CodeApprovalMalformed: "APPROVAL_MALFORMED", CodeApprovalSignature: "APPROVAL_SIGNATURE_INVALID", CodeApproverRole: "APPROVER_ROLE_MISSING",
		CodeApproverIsWriter: "APPROVER_IS_WRITER", CodeBundleMismatch: "BUNDLE_MISMATCH", CodeApprovalRevoked: "APPROVAL_REVOKED",
		CodeNotYetValid: "APPROVAL_NOT_YET_VALID", CodeExpired: "APPROVAL_EXPIRED", CodeDecisionMismatch: "DECISION_MISMATCH",
		CodeRevocationsShrink: "REVOCATIONS_SHRINK", CodeAlreadyConsumed: "APPROVAL_ALREADY_CONSUMED", CodeTargetBusy: "TARGET_BUSY",
		CodeLedgerCorrupt: "LEDGER_CORRUPT", CodeLedgerRollback: "LEDGER_ROLLBACK_SUSPECTED", CodeLedgerLocked: "LEDGER_LOCKED",
		CodeLedgerWrite: "LEDGER_WRITE_FAILED", CodeBadRef: "REF_MALFORMED",
	}
	for got, spelled := range want {
		assert.Equal(t, spelled, got)
	}
	assert.Len(t, want, 17)
}

func TestVersionTwoCodes(t *testing.T) {
	assert.Equal(t, 6, ContractVersion)
	assert.Equal(t, "DECISION_MALFORMED", CodeDecisionMalformed)
	assert.Equal(t, "APPROVAL_WINDOW_OUTSIDE_DECISION", CodeApprovalWindowOutsideDecision)
	assert.NotEqual(t, CodeApprovalMalformed, CodeDecisionMalformed)
}

func TestVersionThreeCodes(t *testing.T) {
	assert.Equal(t, "HISTORICAL_BUNDLE_UNAVAILABLE", CodeHistoricalBundleUnavailable)
	assert.Equal(t, "APPROVAL_GENERATION_REVOKED", CodeApprovalGenerationRevoked)
	// the version-2 codes keep their spelling
	assert.Equal(t, "DECISION_MALFORMED", CodeDecisionMalformed)
	assert.Equal(t, "APPROVAL_WINDOW_OUTSIDE_DECISION", CodeApprovalWindowOutsideDecision)
}

func TestVersionSixCodes(t *testing.T) {
	assert.Equal(t, 6, ContractVersion)
	assert.Equal(t, "TARGET_UNCERTAIN", CodeTargetUncertain)
	assert.Equal(t, "TARGET_OCCUPIED", CodeTargetOccupied)
	assert.Equal(t, "APPROVAL_NOT_UNCERTAIN", CodeNotUncertain)
	// the version-1 spelling of the nearest existing code is untouched
	assert.Equal(t, "TARGET_BUSY", CodeTargetBusy)
}

func TestVersionFourCodes(t *testing.T) {
	assert.Equal(t, 6, ContractVersion)
	assert.Equal(t, "OBSERVE_DIGEST_UNBOUND", CodeObserveDigestUnbound)
	assert.Equal(t, "SCS_DIGEST_MISMATCH", CodeSCSDigestMismatch)
	assert.Equal(t, "DERIVATION_UNSUPPORTED", CodeDerivationUnsupported)
	assert.Equal(t, "MEASUREMENT_EVIDENCE_INVALID", CodeMeasurementEvidenceInvalid)
	assert.Equal(t, "CARRIED_NOT_PRESERVED", CodeCarriedNotPreserved)
	// the version-3 codes keep their spelling
	assert.Equal(t, "HISTORICAL_BUNDLE_UNAVAILABLE", CodeHistoricalBundleUnavailable)
	assert.Equal(t, "APPROVAL_GENERATION_REVOKED", CodeApprovalGenerationRevoked)
}

func TestVersionFiveCode(t *testing.T) {
	assert.Equal(t, 6, ContractVersion)
	assert.Equal(t, "MIN_APPROVAL_VERSION_LOWERED", CodeMinApprovalVersionLowered)
	// a different requirement from the revocation list shrinking, and that code keeps its spelling
	assert.NotEqual(t, CodeRevocationsShrink, CodeMinApprovalVersionLowered)
	assert.Equal(t, "REVOCATIONS_SHRINK", CodeRevocationsShrink)
	// the version-4 codes keep their spelling
	assert.Equal(t, "CARRIED_NOT_PRESERVED", CodeCarriedNotPreserved)
}

func TestCodesAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range []string{CodeApprovalMalformed, CodeApprovalSignature, CodeApproverRole, CodeApproverIsWriter, CodeBundleMismatch,
		CodeApprovalRevoked, CodeNotYetValid, CodeExpired, CodeDecisionMismatch, CodeRevocationsShrink, CodeAlreadyConsumed,
		CodeTargetBusy, CodeLedgerCorrupt, CodeLedgerRollback, CodeLedgerLocked, CodeLedgerWrite, CodeBadRef,
		CodeDecisionMalformed, CodeApprovalWindowOutsideDecision, CodeHistoricalBundleUnavailable, CodeApprovalGenerationRevoked,
		CodeObserveDigestUnbound, CodeSCSDigestMismatch, CodeDerivationUnsupported, CodeMeasurementEvidenceInvalid, CodeCarriedNotPreserved,
		CodeMinApprovalVersionLowered, CodeReferenceNotBound, CodeHasDependents} {
		assert.False(t, seen[c], c)
		seen[c] = true
	}
}
