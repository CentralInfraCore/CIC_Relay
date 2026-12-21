package approval

import (
	"encoding/json"
	"regexp"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// Wire kinds of the two Decisions of the create and resolution paths. Their canonical bytes carry the kind, so an Approval
// for one of them, for an update Decision or for another path never has the digest of a different kind.
const (
	// KindCreateDecision is the wire kind of the Decision that allows one create in one scope on one logical target.
	KindCreateDecision = "CICCreateDecisionV1"
	// KindResolutionDecision is the wire kind of the Decision that closes the uncertainty of one earlier write.
	KindResolutionDecision = "CICResolutionDecisionV1"
)

// nameRE is the closed form of a scope_id or a logical_target: no "/" so that scope and logical target never run together.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9._:@+=~-]{1,128}$`)

// ---- create ----

// CreateDecision allows exactly one create of one logical target inside one scope. It names no object and no ETag, because
// nothing exists yet. The scope is the one the operator pinned for the operation; naming a scope here never widens it.
type CreateDecision struct {
	// ScopeID is the scope the create happens in. The controller allows only the scopes its operator pinned.
	ScopeID string
	// LogicalTarget is the name the created object has in the model, not a provider identifier.
	LogicalTarget string
	// Operation is the operation token, as for an update.
	Operation string
	// BindingDigest is the digest of the send policy binding the controller must hold for this operation.
	BindingDigest string
	// AbsenceDigest is the digest of the evidence that no binding for the logical target exists. It is evidence, not authority.
	AbsenceDigest string
	// SCSDigest is the digest of the desired state the host derives the request from.
	SCSDigest string
	// MemberContractDigest is the digest of the contract of the module member that realises it.
	MemberContractDigest string
	// DerivationID names the host derivation, as for an update.
	DerivationID string
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// createShape is the strict JSON shape of a CreateDecision: unknown or missing keys are refused before any value is read.
var createShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "scope_id": nil, "logical_target": nil, "operation": nil, "binding_digest": nil,
		"absence_digest": nil, "scs_digest": nil, "member_contract_digest": nil, "derivation_id": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "scope_id", "logical_target", "operation", "binding_digest", "absence_digest", "scs_digest",
		"member_contract_digest", "derivation_id", "not_before", "not_after", "bundle_version"},
}

// createWire is the pointer-typed decode target of a CreateDecision, so an absent key differs from a zero value.
type createWire struct {
	Kind, Scope, Logical, Op, Binding, Absence, SCS, Member, Deriv, NB, NA *string
	Version                                                                *uint64
}

// UnmarshalJSON decodes the members by their wire names.
func (w *createWire) UnmarshalJSON(b []byte) error {
	var m struct {
		Kind    *string `json:"kind"`
		Scope   *string `json:"scope_id"`
		Logical *string `json:"logical_target"`
		Op      *string `json:"operation"`
		Binding *string `json:"binding_digest"`
		Absence *string `json:"absence_digest"`
		SCS     *string `json:"scs_digest"`
		Member  *string `json:"member_contract_digest"`
		Deriv   *string `json:"derivation_id"`
		NB      *string `json:"not_before"`
		NA      *string `json:"not_after"`
		Version *uint64 `json:"bundle_version"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*w = createWire{m.Kind, m.Scope, m.Logical, m.Op, m.Binding, m.Absence, m.SCS, m.Member, m.Deriv, m.NB, m.NA, m.Version}
	return nil
}

// ParseCreateDecision reads a CreateDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseCreateDecision(raw []byte) (*CreateDecision, error) {
	if err := strictjson.Scan(raw, createShape); err != nil {
		return nil, decisionMalformed("create decision: %v", err)
	}
	var w createWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("create decision: %v", err)
	}
	if w.Kind == nil || w.Scope == nil || w.Logical == nil || w.Op == nil || w.Binding == nil || w.Absence == nil || w.SCS == nil ||
		w.Member == nil || w.Deriv == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("create decision: a member is null")
	}
	if *w.Kind != KindCreateDecision {
		return nil, decisionMalformed("create decision: kind must be %s", KindCreateDecision)
	}
	for name, d := range map[string]string{"binding_digest": *w.Binding, "absence_digest": *w.Absence, "scs_digest": *w.SCS, "member_contract_digest": *w.Member} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("create decision: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !nameRE.MatchString(*w.Scope) || !nameRE.MatchString(*w.Logical) || !tokenRE.MatchString(*w.Op) || !tokenRE.MatchString(*w.Deriv) {
		return nil, decisionMalformed("create decision: scope_id, logical_target, operation or derivation_id is outside the allowed character set")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("create decision: bundle_version must be at least 1")
	}
	nb, err := parseTime("create decision not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("create decision not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("create decision: not_after is before not_before")
	}
	return &CreateDecision{ScopeID: *w.Scope, LogicalTarget: *w.Logical, Operation: *w.Op, BindingDigest: *w.Binding, AbsenceDigest: *w.Absence,
		SCSDigest: *w.SCS, MemberContractDigest: *w.Member, DerivationID: *w.Deriv, NotBefore: nb, NotAfter: na, BundleVersion: *w.Version}, nil
}

// Canonical returns the canonical bytes of the CreateDecision.
func (d *CreateDecision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindCreateDecision, "scope_id": d.ScopeID, "logical_target": d.LogicalTarget, "operation": d.Operation,
		"binding_digest": d.BindingDigest, "absence_digest": d.AbsenceDigest, "scs_digest": d.SCSDigest,
		"member_contract_digest": d.MemberContractDigest, "derivation_id": d.DerivationID,
		"not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *CreateDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is the ledger target "<operation>|create@<scope>/<logical target>". The scope is part of it, so the same
// logical name in two scopes is two targets, and an update target (which has no "create@" and no scope) is never equal.
func (d *CreateDecision) TargetString() string {
	return d.Operation + "|create@" + d.ScopeID + "/" + d.LogicalTarget
}

// bundleVersion is the trust bundle version the Decision names.
func (d *CreateDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *CreateDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyCreate is Verify for a CreateDecision: the same eight steps, the same refusals.
func VerifyCreate(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseCreateDecision(decisionRaw) }, view, now)
}

// ---- resolution ----

// ResolutionDecision allows closing the uncertainty of exactly one earlier write, on the stated evidence, with the stated
// outcome. It does not allow a write, and it does not make the earlier Approval usable.
type ResolutionDecision struct {
	// UncertainApprovalDigest and UncertainDecisionDigest name the write whose outcome was unknown.
	UncertainApprovalDigest, UncertainDecisionDigest string
	// Target is the ledger target of that write.
	Target string
	// Outcome is "EFFECTED" or "NOT_EFFECTED".
	Outcome string
	// EvidenceDigest is the digest of the retained evidence the outcome rests on.
	EvidenceDigest string
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// targetRE is the closed form of a ledger target as it appears in a ResolutionDecision.
var targetRE = regexp.MustCompile(`^[A-Za-z0-9._:/@+=~|-]{3,512}$`)

// resolutionShape is the strict JSON shape of a ResolutionDecision: unknown or missing keys are refused before any value is read.
var resolutionShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "uncertain_approval_digest": nil, "uncertain_decision_digest": nil, "target": nil,
		"outcome": nil, "evidence_digest": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "uncertain_approval_digest", "uncertain_decision_digest", "target", "outcome", "evidence_digest", "not_before", "not_after", "bundle_version"},
}

// ParseResolutionDecision reads a ResolutionDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseResolutionDecision(raw []byte) (*ResolutionDecision, error) {
	if err := strictjson.Scan(raw, resolutionShape); err != nil {
		return nil, decisionMalformed("resolution decision: %v", err)
	}
	var w struct {
		Kind    *string `json:"kind"`
		UA      *string `json:"uncertain_approval_digest"`
		UD      *string `json:"uncertain_decision_digest"`
		Target  *string `json:"target"`
		Outcome *string `json:"outcome"`
		Evid    *string `json:"evidence_digest"`
		NB      *string `json:"not_before"`
		NA      *string `json:"not_after"`
		Version *uint64 `json:"bundle_version"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("resolution decision: %v", err)
	}
	if w.Kind == nil || w.UA == nil || w.UD == nil || w.Target == nil || w.Outcome == nil || w.Evid == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("resolution decision: a member is null")
	}
	if *w.Kind != KindResolutionDecision {
		return nil, decisionMalformed("resolution decision: kind must be %s", KindResolutionDecision)
	}
	for name, d := range map[string]string{"uncertain_approval_digest": *w.UA, "uncertain_decision_digest": *w.UD, "evidence_digest": *w.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("resolution decision: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !targetRE.MatchString(*w.Target) {
		return nil, decisionMalformed("resolution decision: target is outside the allowed character set")
	}
	if *w.Outcome != "EFFECTED" && *w.Outcome != "NOT_EFFECTED" {
		return nil, decisionMalformed("resolution decision: outcome must be EFFECTED or NOT_EFFECTED")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("resolution decision: bundle_version must be at least 1")
	}
	nb, err := parseTime("resolution decision not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("resolution decision not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("resolution decision: not_after is before not_before")
	}
	return &ResolutionDecision{UncertainApprovalDigest: *w.UA, UncertainDecisionDigest: *w.UD, Target: *w.Target, Outcome: *w.Outcome,
		EvidenceDigest: *w.Evid, NotBefore: nb, NotAfter: na, BundleVersion: *w.Version}, nil
}

// Canonical returns the canonical bytes of the ResolutionDecision.
func (d *ResolutionDecision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindResolutionDecision, "uncertain_approval_digest": d.UncertainApprovalDigest,
		"uncertain_decision_digest": d.UncertainDecisionDigest, "target": d.Target, "outcome": d.Outcome,
		"evidence_digest": d.EvidenceDigest, "not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *ResolutionDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is "resolve|<uncertain approval digest>": a resolution is identified by the write it closes.
func (d *ResolutionDecision) TargetString() string { return "resolve|" + d.UncertainApprovalDigest }

// bundleVersion is the trust bundle version the Decision names.
func (d *ResolutionDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *ResolutionDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyResolution is Verify for a ResolutionDecision: the same eight steps, the same refusals.
func VerifyResolution(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseResolutionDecision(decisionRaw) }, view, now)
}
