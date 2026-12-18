// Package controlledwrite is the host-side runtime of the M5 controlled write (WP5). It joins the parts that were built and
// tested separately (the Approval verifier, the consumption ledger, the member contract and its derivation) into one fixed
// sequence, and it is the only place that does so:
//
//	Decision -> Approval -> Authorization -> derivation -> enforcement -> reservation -> execute -> proof record
//
// The package decides nothing about a provider. It knows an operator-pinned write target, a pinned member contract and a
// Sender seam; the bytes that are sent are always produced by the host from its own derivation, never taken from the module
// that proposed the request, and the ledger reservation precedes everything that signs or sends. Every refusal is a *Denial
// that carries one closed code, and nothing is signed, sent or reserved before the checks that precede it have passed.
package controlledwrite

import (
	"errors"
	"fmt"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/realizationrel"
)

// Stages of the fixed sequence; a Denial names the stage that refused.
const (
	// StageAuthorization is the verification of the Approval against the trust bundle (approval.Verify, eight steps).
	StageAuthorization = "authorization"
	// StageBinding is the binding of the Decision's digests to what the host recomputed from the evidence it holds.
	StageBinding = "binding"
	// StageDerivation is the host-side derivation of the expected request body.
	StageDerivation = "derivation"
	// StageEnforcement is the comparison of the module's request with the derived one and the checks on the bytes to send.
	StageEnforcement = "enforcement"
	// StageReservation is the ledger reservation that precedes signing and sending.
	StageReservation = "reservation"
	// StageRecord is the ledger record of an outcome after the write was sent.
	StageRecord = "record"
	// StageContract is the admission of the member contract and its measurement evidence.
	StageContract = "contract"
)

// Host-envelope refusal codes. They name a violated host rule on the request envelope (target, method, path, headers,
// If-Match), a different requirement from every code of pkg/approvalid, so they are spelled here and nowhere else.
const (
	// CodeTargetMismatch refuses a Decision whose target is not the operator-pinned write target.
	CodeTargetMismatch = "TARGET_MISMATCH"
	// CodeMethodMismatch refuses a module request whose method is not the pinned one.
	CodeMethodMismatch = "REQUEST_METHOD_MISMATCH"
	// CodePathMismatch refuses a module request whose path is not the pinned path template with the Decision's resource.
	CodePathMismatch = "REQUEST_PATH_MISMATCH"
	// CodeHeaderForbidden refuses a module request that carries a header the host does not allow it to set.
	CodeHeaderForbidden = "REQUEST_HEADER_FORBIDDEN"
	// CodeIfMatchMissing refuses a module request without an If-Match header.
	CodeIfMatchMissing = "REQUEST_IF_MATCH_MISSING"
	// CodeIfMatchMismatch refuses a module request whose If-Match is not the etag the Decision was made on.
	CodeIfMatchMismatch = "REQUEST_IF_MATCH_MISMATCH"
	// CodeSenderUnavailable refuses a write when the runtime has no provider sender; it is raised before anything is reserved.
	CodeSenderUnavailable = "SENDER_UNAVAILABLE"
)

// Denial is the one refusal type of the package. Code is the closed code of the violated requirement: a code of
// pkg/approvalid when one exists for it, a host-envelope code of this package otherwise, or empty when the refusal comes
// from the realization relation and none of the approvalid requirements is that same requirement. Realization is the code of
// pkg/realizationrel verbatim and is never dropped or merged, so the mapping from the relation's code space is lossless.
type Denial struct {
	Stage       string
	Code        string
	Realization realizationrel.Code
	Detail      string
}

// Error renders the stage, the codes and the detail.
func (d *Denial) Error() string {
	s := d.Stage + ": " + d.Primary()
	if d.Code != "" && d.Realization != "" {
		s += " (" + string(d.Realization) + ")"
	}
	if d.Detail != "" {
		s += ": " + d.Detail
	}
	return s
}

// Primary is the code a caller reports: the closed requirement code when there is one, else the relation's own code.
func (d *Denial) Primary() string {
	if d.Code != "" {
		return d.Code
	}
	return string(d.Realization)
}

// CodeOf returns the primary code of a *Denial in err's chain, or "" for any other error.
func CodeOf(err error) string {
	var d *Denial
	if errors.As(err, &d) {
		return d.Primary()
	}
	return ""
}

// RealizationOf returns the relation's own code carried by a *Denial in err's chain, or "".
func RealizationOf(err error) realizationrel.Code {
	var d *Denial
	if errors.As(err, &d) {
		return d.Realization
	}
	return ""
}

// denyf builds a Denial from a closed code and a formatted detail.
func denyf(stage, code, format string, a ...any) *Denial {
	return &Denial{Stage: stage, Code: code, Detail: fmt.Sprintf(format, a...)}
}

// requirementOf maps every code of the realization relation to the closed approvalid code of the same requirement, or to ""
// when approvalid has no code for it. The map is total over realizationrel.AllCodes (a test fails on a missing or an extra
// entry), and a Denial keeps the relation's code beside the mapped one, so no code is lost and no two codes are merged.
var requirementOf = map[realizationrel.Code]string{
	realizationrel.CodeContractMalformed:      "",
	realizationrel.CodeContractNotPinned:      "",
	realizationrel.CodeContractDigestMismatch: "",
	realizationrel.CodeContractUnmeasured:     "",
	// a provider-measured contract without measurement evidence is a contract whose measurement evidence does not hold
	realizationrel.CodeContractNoEvidence:        approvalid.CodeMeasurementEvidenceInvalid,
	realizationrel.CodeContractSerializer:        "",
	realizationrel.CodeContractCoversOverlap:     "",
	realizationrel.CodeContractClassOverlap:      "",
	realizationrel.CodeContractSuperseded:        "",
	realizationrel.CodeContractOmitUnsafe:        "",
	realizationrel.CodeNumberProfile:             "",
	realizationrel.CodeSCSMalformed:              "",
	realizationrel.CodeObservedMalformed:         "",
	realizationrel.CodeDeriveNoChanges:           "",
	realizationrel.CodeDeriveNoop:                "",
	realizationrel.CodeDerivePathUncovered:       "",
	realizationrel.CodeDeriveNotMutable:          "",
	realizationrel.CodeDeriveCreateOnly:          "",
	realizationrel.CodeDeriveCreateOnlyInReplace: "",
	realizationrel.CodeDeriveStale:               "",
	realizationrel.CodeDerivePreserveMismatch:    "",
	realizationrel.CodeDerivePreserveConflict:    "",
	realizationrel.CodeDeriveReservedInBody:      "",
	realizationrel.CodeDeriveCarriedNotPres:      approvalid.CodeCarriedNotPreserved,
	realizationrel.CodeDeriveUnclassified:        "",
	// a change the member's semantics cannot express is a change the derivation cannot reproduce
	realizationrel.CodeDeriveUnrepresentable: approvalid.CodeDerivationUnsupported,
	realizationrel.CodeCompareMalformed:      "",
	realizationrel.CodeCompareUnknownMember:  "",
	realizationrel.CodeCompareReservedPath:   "",
	realizationrel.CodeCompareExtraKey:       "",
	realizationrel.CodeCompareMissingKey:     "",
	realizationrel.CodeCompareValueDiffers:   "",
	realizationrel.CodeCompareWrongSemantics: "",
	realizationrel.CodeCompareDigestMismatch: "",
	realizationrel.CodeSerializerMismatch:    "",
	realizationrel.CodeSentNotSerialization:  "",
	realizationrel.CodeRecordMismatch:        "",
	realizationrel.CodePostStateMismatch:     "",
}

// fromRealization converts an error of pkg/realizationrel into a Denial at stage, keeping the relation's code verbatim and
// adding the approvalid code of the same requirement where one exists. An error that is not a relation refusal has no code.
func fromRealization(stage string, err error) *Denial {
	var r *realizationrel.Refusal
	if !errors.As(err, &r) {
		return &Denial{Stage: stage, Detail: err.Error()}
	}
	return &Denial{Stage: stage, Code: requirementOf[r.Code], Realization: r.Code, Detail: r.Detail}
}

// fromApproval converts an error of pkg/approval (a code of approvalid) into a Denial at stage.
func fromApproval(stage string, err error) *Denial {
	if c := approval.CodeOf(err); c != "" {
		return &Denial{Stage: stage, Code: c, Detail: err.Error()}
	}
	return &Denial{Stage: stage, Detail: err.Error()}
}

// fromLedger converts an error of pkg/approvalledger (a code of approvalid) into a Denial at stage.
func fromLedger(stage string, err error) *Denial {
	if c := approvalledger.CodeOf(err); c != "" {
		return &Denial{Stage: stage, Code: c, Detail: err.Error()}
	}
	return &Denial{Stage: stage, Detail: err.Error()}
}
