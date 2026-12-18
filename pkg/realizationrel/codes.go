// Package realizationrel holds the Realization Relation of the controlled write (M5 WP3): the authenticated
// member_contract, its admission, the semantic change set (SCS), the host-side derivation of the expected request body,
// the comparison of a module's candidate body against it, and the two separate digests (canonical_prr_digest and
// request_body_sha256) with the serializer that links them.
//
// The package is generic. It knows path classes (mutable, carried, reserved), three merge semantics and a pinned
// serializer; it knows no provider, resource type or field name. Every field name in its tests is synthetic.
//
// Numbers are integers only (|n| <= 2^53-1, canonical decimal spelling). Floating point is explicitly unsupported in this
// PoC: any other number, in an observed value, an SCS or a module body, is refused with NUMBER_NOT_SUPPORTED.
//
// Everything is fail-closed: a refusal is a *Refusal with a code from the closed set below, nothing is "corrected", and
// the bytes that would be sent are always produced by the host from the derived value, never taken from a module.
package realizationrel

import (
	"errors"
	"fmt"
)

// Code is a member of the closed set of refusal codes of this package.
type Code string

// Admission refusals (Admit).
const (
	// CodeContractMalformed refuses a member contract that is not well formed (shape, value or path).
	CodeContractMalformed Code = "CONTRACT_MALFORMED"
	// CodeContractNotPinned refuses a contract whose digest the operator did not pin, whatever the contract says.
	CodeContractNotPinned Code = "CONTRACT_NOT_PINNED"
	// CodeContractDigestMismatch refuses a Decision whose member_contract_digest is not the digest of the admitted contract.
	CodeContractDigestMismatch Code = "CONTRACT_DIGEST_MISMATCH"
	// CodeContractUnmeasured refuses a member with unmeasured semantics; the D5 gate does not let it be admitted.
	CodeContractUnmeasured Code = "CONTRACT_UNMEASURED"
	// CodeContractNoEvidence refuses a provider-measured contract that carries no measurement_evidence_digest.
	CodeContractNoEvidence Code = "CONTRACT_MEASUREMENT_EVIDENCE_MISSING"
	// CodeContractSerializer refuses a contract whose serializer_id this relay does not know.
	CodeContractSerializer Code = "CONTRACT_SERIALIZER_UNKNOWN"
	// CodeContractCoversOverlap refuses a contract in which two members cover overlapping logical paths.
	CodeContractCoversOverlap Code = "CONTRACT_COVERS_OVERLAP"
	// CodeContractClassOverlap refuses a member in which one path matches two of the classes mutable, carried and reserved.
	CodeContractClassOverlap Code = "CONTRACT_CLASS_OVERLAP"
	// CodeContractSuperseded refuses the superseded CICMemberContractV1 kind.
	CodeContractSuperseded Code = "CONTRACT_KIND_SUPERSEDED"
	// CodeContractOmitUnsafe refuses a replace-whole-map member that declares unchanged=omit, because omitting it would lose its keys.
	CodeContractOmitUnsafe Code = "CONTRACT_UNCHANGED_OMIT_UNSAFE"
	// CodeNumberProfile refuses a number outside the integer-only profile (NUMBER_NOT_SUPPORTED), in any value, SCS or body.
	CodeNumberProfile Code = "NUMBER_NOT_SUPPORTED"
	// CodeSCSMalformed refuses an SCS that is not well formed.
	CodeSCSMalformed Code = "SCS_MALFORMED"
	// CodeObservedMalformed refuses an observation that holds an invalid path or value.
	CodeObservedMalformed Code = "OBSERVED_MALFORMED"
	// CodeDeriveNoChanges refuses an SCS that changes nothing.
	CodeDeriveNoChanges Code = "DERIVE_NO_CHANGES"
	// CodeDeriveNoop refuses a change whose from and to are the same value.
	CodeDeriveNoop Code = "DERIVE_NOOP_CHANGE"
	// CodeDerivePathUncovered refuses a change or preserve path that no contract member covers.
	CodeDerivePathUncovered Code = "DERIVE_PATH_UNCOVERED"
	// CodeDeriveCreateOnly refuses a change to a create-only path of an object that already exists: such a value is set when the
	// object is created and never changed by a write to it.
	CodeDeriveCreateOnly Code = "DERIVE_CREATE_ONLY"
	// CodeDeriveCreateOnlyInReplace refuses to derive an update of a whole-map member that observed a create-only value: a
	// replacement would have to send it again or drop it, and neither is a statement the contract makes.
	CodeDeriveCreateOnlyInReplace Code = "DERIVE_CREATE_ONLY_IN_REPLACE"
	// CodeDeriveNotMutable refuses a change to a path that is not in the mutable class.
	CodeDeriveNotMutable Code = "DERIVE_NOT_MUTABLE"
	// CodeDeriveStale refuses a change whose approved from differs from the observed value.
	CodeDeriveStale Code = "DERIVE_STALE_OBSERVATION"
	// CodeDerivePreserveMismatch refuses a preserve entry whose value differs from the observed value.
	CodeDerivePreserveMismatch Code = "DERIVE_PRESERVE_MISMATCH"
	// CodeDerivePreserveConflict refuses a path that is both changed and preserved.
	CodeDerivePreserveConflict Code = "DERIVE_PRESERVE_CHANGE_CONFLICT"
	// CodeDeriveReservedInBody refuses a whole-map body that would drop an observed reserved path.
	CodeDeriveReservedInBody Code = "DERIVE_RESERVED_IN_BODY"
	// CodeDeriveCarriedNotPres refuses a carried path that goes into the body unchanged without being in the SCS preserve set.
	CodeDeriveCarriedNotPres Code = "DERIVE_CARRIED_NOT_PRESERVED"
	// CodeDeriveUnclassified refuses an observed path that is in no class.
	CodeDeriveUnclassified Code = "DERIVE_UNCLASSIFIED"
	// CodeDeriveUnrepresentable refuses a change that the member's semantics cannot express, such as removing a key or a scalar value.
	CodeDeriveUnrepresentable Code = "DERIVE_UNREPRESENTABLE"
	// CodeCompareMalformed refuses a candidate body or value that cannot be parsed in the closed form.
	CodeCompareMalformed Code = "COMPARE_MALFORMED"
	// CodeCompareUnknownMember refuses a candidate body member that no contract member names.
	CodeCompareUnknownMember Code = "COMPARE_UNKNOWN_MEMBER"
	// CodeCompareReservedPath refuses a candidate body that sets a reserved member or path.
	CodeCompareReservedPath Code = "COMPARE_RESERVED_PATH"
	// CodeCompareExtraKey refuses a candidate with a member or key the derivation does not produce.
	CodeCompareExtraKey Code = "COMPARE_EXTRA_KEY"
	// CodeCompareMissingKey refuses a candidate that lacks a member or key the derivation produces.
	CodeCompareMissingKey Code = "COMPARE_MISSING_KEY"
	// CodeCompareValueDiffers refuses a candidate whose member or key value differs from the derived value.
	CodeCompareValueDiffers Code = "COMPARE_VALUE_DIFFERS"
	// CodeCompareWrongSemantics refuses a candidate member whose shape does not fit the member's semantics.
	CodeCompareWrongSemantics Code = "COMPARE_WRONG_SEMANTICS"
	// CodeCompareDigestMismatch refuses a candidate that differs from the derived body, or whose digest does, in a way no specific check names.
	CodeCompareDigestMismatch Code = "COMPARE_DIGEST_MISMATCH"
	// CodeSerializerMismatch refuses a serializer that is unknown or differs from the one the contract pins.
	CodeSerializerMismatch Code = "SERIALIZER_MISMATCH"
	// CodeSentNotSerialization refuses sent bytes that are not the pinned serialization of their canonical value.
	CodeSentNotSerialization Code = "SENT_BYTES_NOT_SERIALIZATION"
	// CodeRecordMismatch refuses a recorded digest that does not match the sent bytes.
	CodeRecordMismatch Code = "RECORD_DIGEST_MISMATCH"
	// CodePostStateMismatch refuses a second observation that differs from the first observation plus the approved changes.
	CodePostStateMismatch Code = "POST_STATE_MISMATCH"
)

// AllCodes is the closed set, for tests and for callers that must map every code.
var AllCodes = []Code{
	CodeContractMalformed, CodeContractNotPinned, CodeContractDigestMismatch, CodeContractUnmeasured, CodeContractNoEvidence,
	CodeContractSerializer, CodeContractCoversOverlap, CodeContractClassOverlap, CodeContractSuperseded, CodeContractOmitUnsafe,
	CodeNumberProfile, CodeDeriveCarriedNotPres, CodeSCSMalformed, CodeObservedMalformed,
	CodeDeriveNoChanges, CodeDeriveNoop, CodeDerivePathUncovered, CodeDeriveNotMutable, CodeDeriveCreateOnly, CodeDeriveCreateOnlyInReplace, CodeDeriveStale,
	CodeDerivePreserveMismatch, CodeDerivePreserveConflict, CodeDeriveReservedInBody, CodeDeriveUnclassified,
	CodeDeriveUnrepresentable, CodeCompareMalformed, CodeCompareUnknownMember, CodeCompareReservedPath, CodeCompareExtraKey,
	CodeCompareMissingKey, CodeCompareValueDiffers, CodeCompareWrongSemantics, CodeCompareDigestMismatch,
	CodeSerializerMismatch, CodeSentNotSerialization, CodeRecordMismatch, CodePostStateMismatch,
}

// Refusal is the error of every refusing function: a closed code and a human detail that is never matched on.
type Refusal struct {
	Code   Code
	Detail string
}

// Error renders the code and the detail.
func (r *Refusal) Error() string { return string(r.Code) + ": " + r.Detail }

// refuse builds a *Refusal with the given closed code and formatted detail.
func refuse(code Code, format string, a ...any) error {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// CodeOf returns the refusal code of err, or "" when err is nil or not a *Refusal.
func CodeOf(err error) Code {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}
