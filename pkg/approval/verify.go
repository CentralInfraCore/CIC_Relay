package approval

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/releaseadmission"
)

// Roles the verification reads from the trust bundle's authorities.
const (
	// RoleApprove is the authority role that allows a key to approve a change.
	RoleApprove = "change:approve"
	// RoleWrite is the authority role of the writer principal; an approver holding it as the writer key is refused.
	RoleWrite = "change:write"
)

// Error is a named refusal; Code is one of the approvalid refusal codes.
type Error struct{ Code, Message string }

// Error renders the code and the message.
func (e *Error) Error() string { return e.Code + ": " + e.Message }

// fail builds an *Error with the given refusal code and formatted message.
func fail(code, format string, a ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// CodeOf returns the refusal code of err ("" for any other error).
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Verifier checks one signature. The key lookup belongs to it: keyID is the approver_key_id the Approval names, and an
// unknown key is simply a false. It decides nothing about authority; the roles come from View.
type Verifier interface {
	Verify(keyID string, message, signature []byte) bool
}

// Issuance is what the relay knows of one bundle it admitted earlier (the bundle an Approval says it was issued under).
type Issuance struct {
	// Digest is the digest the relay's admission history records for the version.
	Digest string
	// Roles maps a key_id to the roles its authority held in that bundle. It is read from the retained bytes, never from
	// the Approval, and is meaningful only when Unavailable is empty.
	Roles map[string][]string
	// Unavailable is non-empty when the retained bytes are missing, malformed, or do not match Digest; it names why.
	Unavailable string
}

// View is what the admitted trust bundle supplies to a verification. It is a plain value: the caller builds it from the
// bundle it admitted and from the relay's own admission history, and nothing in it is read from the Approval.
type View struct {
	// BundleVersion and BundleDigest identify the current bundle exactly.
	BundleVersion uint64
	BundleDigest  string
	// Roles maps a key_id to the roles its authority holds in the current bundle.
	Roles map[string][]string
	// WriterKeyID is the key of the writer principal, if the relay knows one ("" otherwise); the approver may never equal it.
	WriterKeyID string
	// Revokes is the current bundle's monotone list of revoked approval_digests.
	Revokes []string
	// MinApprovalBundleVersion is the current bundle's min_approval_bundle_version; 0 means no lower bound.
	MinApprovalBundleVersion uint64
	// History looks up the bundle the relay admitted at a version. ok is false when the relay's admission history has no
	// entry for it. A nil History means no historical evidence exists, and every Approval is refused.
	History func(version uint64) (iss Issuance, ok bool)
	// Verifier checks the approver signature.
	Verifier Verifier
}

// hasRole reports whether the key keyID holds role in roles.
func hasRole(roles map[string][]string, keyID, role string) bool {
	for _, r := range roles[keyID] {
		if r == role {
			return true
		}
	}
	return false
}

// Verify checks a presented Approval against the Decision it is presented with, at time now. An Approval stays bound to the
// bundle (version and digest) it was issued under; it is judged against the history of admitted bundles and against the
// current bundle. The order is normative (WP2c, replacing M5 doc 12 B3) and the first failing check decides the code:
//
//  1. shape: the Approval (APPROVAL_MALFORMED), then the Decision (DECISION_MALFORMED)
//  2. signature (APPROVAL_SIGNATURE_INVALID)
//  3. historical authenticity, in this inner order: the issuance version is not newer than the current one
//     (BUNDLE_MISMATCH); the relay's admission history has an entry for it (HISTORICAL_BUNDLE_UNAVAILABLE); the entry's
//     digest equals the Approval's bundle_digest, and for the current version the current digest (BUNDLE_MISMATCH); the
//     Decision's bundle_version equals the issuance version (BUNDLE_MISMATCH); the retained bytes of the issuance bundle
//     are available (HISTORICAL_BUNDLE_UNAVAILABLE); the approver held change:approve (APPROVER_ROLE_MISSING) and not
//     change:write (APPROVER_IS_WRITER) in the issuance bundle
//  4. current approver authority: change:approve is still held (APPROVER_ROLE_MISSING); the approver is neither the writer
//     principal nor holds change:write now (APPROVER_IS_WRITER)
//  5. generation: the issuance version is at least min_approval_bundle_version (APPROVAL_GENERATION_REVOKED)
//  6. revocation: approval_digest is not in the current revoked_approvals (APPROVAL_REVOKED)
//  7. validity: the Approval window lies inside the Decision window (APPROVAL_WINDOW_OUTSIDE_DECISION); then
//     not_before <= now (APPROVAL_NOT_YET_VALID); then now <= not_after of both (APPROVAL_EXPIRED)
//  8. the Approval's decision_digest equals the digest of the Decision presented (DECISION_MISMATCH)
//
// APPROVAL_GENERATION_REVOKED and HISTORICAL_BUNDLE_UNAVAILABLE are codes of the shared contract (approvalid, version 3). The messages
// of the role refusals say whether the issuance or the current bundle decided. On success it returns the identities the
// consumption ledger needs; on any failure it returns nothing but the error.
func Verify(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseDecision(decisionRaw) }, view, now)
}

// decisionObject is what the eight steps of Verify need from a Decision of any kind: its digest, the bundle version and window
// it names, and the ledger target it reserves.
type decisionObject interface {
	Digest() (string, error)
	TargetString() string
	bundleVersion() uint64
	window() (notBefore, notAfter time.Time)
}

// bundleVersion is the trust bundle version the Decision names.
func (d *Decision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *Decision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// verifyKind runs the steps of Verify for a Decision of any kind, parsed by parse after the Approval. The Approval does not name a kind: the
// kind is inside the canonical bytes whose digest it signs, so an Approval for one kind of Decision never matches another.
func verifyKind(approvalRaw []byte, parse func() (decisionObject, error), view View, now time.Time) (approvalid.Ref, error) {
	ap, err := ParseApproval(approvalRaw) // step 1: the Approval first, then the Decision (APPROVAL_MALFORMED before DECISION_MALFORMED)
	if err != nil {
		return approvalid.Ref{}, err
	}
	dec, err := parse()
	if err != nil {
		return approvalid.Ref{}, err
	}
	decNB, decNA := dec.window()
	p := ap.Payload
	msg, err := p.SignedMessage()
	if err != nil {
		return approvalid.Ref{}, malformed("approval payload: %v", err)
	}
	apDigest, err := p.Digest()
	if err != nil {
		return approvalid.Ref{}, malformed("approval payload: %v", err)
	}
	if view.Verifier == nil || !view.Verifier.Verify(p.ApproverKeyID, msg, ap.Signature) {
		return approvalid.Ref{}, fail(approvalid.CodeApprovalSignature, "the signature does not verify for approver %s", p.ApproverKeyID)
	}

	// 3. historical authenticity
	if p.BundleVersion > view.BundleVersion {
		return approvalid.Ref{}, fail(approvalid.CodeBundleMismatch, "the approval was issued under bundle version %d, which is newer than the current %d", p.BundleVersion, view.BundleVersion)
	}
	var iss Issuance
	ok := false
	if view.History != nil {
		iss, ok = view.History(p.BundleVersion)
	}
	if !ok {
		return approvalid.Ref{}, fail(approvalid.CodeHistoricalBundleUnavailable, "the admission history has no entry for bundle version %d", p.BundleVersion)
	}
	if iss.Digest != p.BundleDigest {
		return approvalid.Ref{}, fail(approvalid.CodeBundleMismatch, "the approval names bundle %s for version %d, the relay admitted %s", p.BundleDigest, p.BundleVersion, iss.Digest)
	}
	if p.BundleVersion == view.BundleVersion && p.BundleDigest != view.BundleDigest {
		return approvalid.Ref{}, fail(approvalid.CodeBundleMismatch, "the approval names a bundle other than the current one at version %d", view.BundleVersion)
	}
	if dec.bundleVersion() != p.BundleVersion {
		return approvalid.Ref{}, fail(approvalid.CodeBundleMismatch, "the decision names bundle version %d, the approval was issued under %d", dec.bundleVersion(), p.BundleVersion)
	}
	if iss.Unavailable != "" {
		return approvalid.Ref{}, fail(approvalid.CodeHistoricalBundleUnavailable, "the issuance bundle (version %d) is not available: %s", p.BundleVersion, iss.Unavailable)
	}
	if !hasRole(iss.Roles, p.ApproverKeyID, RoleApprove) {
		return approvalid.Ref{}, fail(approvalid.CodeApproverRole, "approver %s did not hold %s in the issuance bundle (version %d)", p.ApproverKeyID, RoleApprove, p.BundleVersion)
	}
	if hasRole(iss.Roles, p.ApproverKeyID, RoleWrite) {
		return approvalid.Ref{}, fail(approvalid.CodeApproverIsWriter, "approver %s held %s in the issuance bundle (version %d)", p.ApproverKeyID, RoleWrite, p.BundleVersion)
	}

	// 4. current approver authority
	if !hasRole(view.Roles, p.ApproverKeyID, RoleApprove) {
		return approvalid.Ref{}, fail(approvalid.CodeApproverRole, "approver %s does not hold %s in the current bundle (version %d)", p.ApproverKeyID, RoleApprove, view.BundleVersion)
	}
	if p.ApproverKeyID == view.WriterKeyID || hasRole(view.Roles, p.ApproverKeyID, RoleWrite) {
		return approvalid.Ref{}, fail(approvalid.CodeApproverIsWriter, "approver %s is the writer principal or holds %s in the current bundle", p.ApproverKeyID, RoleWrite)
	}

	// 5. generation
	if p.BundleVersion < view.MinApprovalBundleVersion {
		return approvalid.Ref{}, fail(approvalid.CodeApprovalGenerationRevoked, "the approval was issued under bundle version %d, below min_approval_bundle_version %d", p.BundleVersion, view.MinApprovalBundleVersion)
	}

	// 6. revocation
	for _, r := range view.Revokes {
		if r == apDigest {
			return approvalid.Ref{}, fail(approvalid.CodeApprovalRevoked, "approval %s is revoked", apDigest)
		}
	}

	// 7. validity
	if p.NotBefore.Before(decNB) || p.NotAfter.After(decNA) {
		return approvalid.Ref{}, fail(approvalid.CodeApprovalWindowOutsideDecision, "the approval window is not inside the decision window")
	}
	if now.Before(p.NotBefore) || now.Before(decNB) {
		return approvalid.Ref{}, fail(approvalid.CodeNotYetValid, "not valid before %s", fmtTime(laterOf(p.NotBefore, decNB)))
	}
	if now.After(p.NotAfter) || now.After(decNA) {
		return approvalid.Ref{}, fail(approvalid.CodeExpired, "not valid after %s", fmtTime(earlierOf(p.NotAfter, decNA)))
	}

	// 8. decision digest
	decDigest, err := dec.Digest()
	if err != nil {
		return approvalid.Ref{}, decisionMalformed("decision: %v", err)
	}
	if p.DecisionDigest != decDigest {
		return approvalid.Ref{}, fail(approvalid.CodeDecisionMismatch, "the approval names %s, the decision presented is %s", p.DecisionDigest, decDigest)
	}
	ref := approvalid.Ref{ApprovalDigest: apDigest, DecisionDigest: decDigest, Target: dec.TargetString()}
	if !ref.Valid() {
		return approvalid.Ref{}, malformed("the derived ledger reference is not well formed")
	}
	return ref, nil
}

// laterOf returns the later of two times.
func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// earlierOf returns the earlier of two times.
func earlierOf(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// CheckRevocationsMonotone refuses a bundle update whose revokes list lost an element (B2): the list only grows between
// versions. It compares lists only; the bundle integration that supplies them is a later step.
func CheckRevocationsMonotone(oldList, newList []string) error {
	have := make(map[string]bool, len(newList))
	for _, d := range newList {
		have[d] = true
	}
	for _, d := range oldList {
		if !have[d] {
			return fail(approvalid.CodeRevocationsShrink, "the revokes list lost %s", d)
		}
	}
	return nil
}

// ECDSAP256Verifier is the production Verifier for keys given as DER SubjectPublicKeyInfo, with the same scheme as the
// release signatures: ecdsa over P-256, ASN.1 DER signature, over sha256 of the message. The key_id is the sha256 of the
// SPKI, so the identity is derived from the key material and cannot be claimed for another key.
type ECDSAP256Verifier struct {
	// SPKI maps a key_id to its DER SubjectPublicKeyInfo.
	SPKI map[string][]byte
}

// Verify implements Verifier.
func (v ECDSAP256Verifier) Verify(keyID string, message, signature []byte) bool {
	der, ok := v.SPKI[keyID]
	if !ok || releaseadmission.KeyID(der) != keyID {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return false
	}
	d := sha256.Sum256(message)
	return ecdsa.VerifyASN1(k, d[:], signature)
}
