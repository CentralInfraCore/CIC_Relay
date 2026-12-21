package approval

import (
	"encoding/json"
	"sort"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// Wire kinds of the delete path. A delete is a state transition the approver names; it is never the consequence of a missing member
// of another Decision, and an Approval of any other kind never has the digest of one of these.
const (
	// KindDeleteDecision is the wire kind of the Decision that allows the delete of one object that is bound to one logical target.
	KindDeleteDecision = "CICDeleteDecisionV1"
	// KindAbsenceClose is the wire kind of the Decision that closes an accepted delete on verified evidence of the object's absence.
	KindAbsenceClose = "CICAbsenceCloseV1"
)

// Binding origins: how the object came to be bound to the logical target. The delete rests on the authenticated binding, whichever
// way it arose.
const (
	// OriginCreate is a binding made by a CIC create; its evidence is the create's Approval digest, which the ledger holds.
	OriginCreate = "create"
	// OriginAdopted is a binding made by taking an existing object into management; its evidence is the digest of the adoption record
	// the operator pinned.
	OriginAdopted = "adopted"
)

// AbsenceConfirmed is the only class of observation that closes a delete.
const AbsenceConfirmed = "ABSENT_CONFIRMED"

// DeleteDecision allows exactly one delete of one object (resource_id) that is bound to one logical target in one scope, from the
// observed state the Decision digests and the etag the provider showed. It carries no desired state: nothing is derived from a
// state to be reached, and a delete never follows from a changes list.
type DeleteDecision struct {
	// ScopeID and LogicalTarget are the realization context and the logical name the object is bound to.
	ScopeID, LogicalTarget string
	// Target is the object: the operation, its resource id and the binding digest the host's send policy holds.
	Target Target
	// ObserveDigest and ETag are the checked prior state: the digest of the observed projection and the provider's etag.
	ObserveDigest, ETag string
	// MemberContractDigest and DerivationID select the contract and the derivation the host builds the request with.
	MemberContractDigest, DerivationID string
	// BindingOrigin is OriginCreate or OriginAdopted and BindingEvidence the digest that proves it.
	BindingOrigin, BindingEvidence string
	// DeclaredEffects are the provider-side effects on other objects that the contract declares for this kind and that this Decision
	// covers: the implicit life-cycle of the object, never a cascade over objects that are managed on their own. Sorted, unique.
	DeclaredEffects []string
	// AbsenceOperation is the pinned read operation whose retained observations can show the absence, and MinObservations how many
	// such observations (each after the delete) the closing needs.
	AbsenceOperation string
	MinObservations  uint64
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// deleteShape is the strict JSON shape of a DeleteDecision.
var deleteShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "scope_id": nil, "logical_target": nil, "operation": nil, "resource_id": nil, "binding_digest": nil,
		"observe_digest": nil, "etag": nil, "member_contract_digest": nil, "derivation_id": nil, "binding_origin": nil, "binding_evidence": nil,
		"declared_effects": nil, "absence_operation": nil, "min_observations": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "scope_id", "logical_target", "operation", "resource_id", "binding_digest", "observe_digest", "etag", "member_contract_digest",
		"derivation_id", "binding_origin", "binding_evidence", "declared_effects", "absence_operation", "min_observations", "not_before", "not_after", "bundle_version"},
}

// ParseDeleteDecision reads a DeleteDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseDeleteDecision(raw []byte) (*DeleteDecision, error) {
	if err := strictjson.Scan(raw, deleteShape); err != nil {
		return nil, decisionMalformed("delete decision: %v", err)
	}
	var m struct {
		Kind    *string   `json:"kind"`
		Scope   *string   `json:"scope_id"`
		Logical *string   `json:"logical_target"`
		Op      *string   `json:"operation"`
		Res     *string   `json:"resource_id"`
		Binding *string   `json:"binding_digest"`
		Obs     *string   `json:"observe_digest"`
		ETag    *string   `json:"etag"`
		Member  *string   `json:"member_contract_digest"`
		Deriv   *string   `json:"derivation_id"`
		Origin  *string   `json:"binding_origin"`
		Evid    *string   `json:"binding_evidence"`
		Effects *[]string `json:"declared_effects"`
		AbsOp   *string   `json:"absence_operation"`
		Min     *uint64   `json:"min_observations"`
		NB      *string   `json:"not_before"`
		NA      *string   `json:"not_after"`
		Version *uint64   `json:"bundle_version"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, decisionMalformed("delete decision: %v", err)
	}
	if m.Kind == nil || m.Scope == nil || m.Logical == nil || m.Op == nil || m.Res == nil || m.Binding == nil || m.Obs == nil || m.ETag == nil || m.Member == nil ||
		m.Deriv == nil || m.Origin == nil || m.Evid == nil || m.Effects == nil || m.AbsOp == nil || m.Min == nil || m.NB == nil || m.NA == nil || m.Version == nil {
		return nil, decisionMalformed("delete decision: a member is null")
	}
	if *m.Kind != KindDeleteDecision {
		return nil, decisionMalformed("delete decision: kind must be %s", KindDeleteDecision)
	}
	for name, d := range map[string]string{"binding_digest": *m.Binding, "observe_digest": *m.Obs, "member_contract_digest": *m.Member, "binding_evidence": *m.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("delete decision: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !nameRE.MatchString(*m.Scope) || !nameRE.MatchString(*m.Logical) || !tokenRE.MatchString(*m.Op) || !tokenRE.MatchString(*m.Deriv) || !tokenRE.MatchString(*m.AbsOp) {
		return nil, decisionMalformed("delete decision: scope_id, logical_target, operation, derivation_id or absence_operation is outside the allowed character set")
	}
	if !resourceRE.MatchString(*m.Res) || *m.ETag == "" || len(*m.ETag) > 512 {
		return nil, decisionMalformed("delete decision: resource_id or etag is outside the allowed form")
	}
	if *m.Origin != OriginCreate && *m.Origin != OriginAdopted {
		return nil, decisionMalformed("delete decision: binding_origin must be %s or %s", OriginCreate, OriginAdopted)
	}
	if *m.Min < 1 || *m.Min > 16 {
		return nil, decisionMalformed("delete decision: min_observations must be 1 to 16")
	}
	effects := append([]string(nil), *m.Effects...)
	for i, e := range effects {
		if !tokenRE.MatchString(e) || i > 0 && effects[i-1] >= e {
			return nil, decisionMalformed("delete decision: declared_effects must be sorted, unique tokens")
		}
	}
	if *m.Version < 1 {
		return nil, decisionMalformed("delete decision: bundle_version must be at least 1")
	}
	nb, err := parseTime("delete decision not_before", *m.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("delete decision not_after", *m.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("delete decision: not_after is before not_before")
	}
	return &DeleteDecision{ScopeID: *m.Scope, LogicalTarget: *m.Logical, Target: Target{Operation: *m.Op, ResourceID: *m.Res, BindingDigest: *m.Binding},
		ObserveDigest: *m.Obs, ETag: *m.ETag, MemberContractDigest: *m.Member, DerivationID: *m.Deriv, BindingOrigin: *m.Origin, BindingEvidence: *m.Evid,
		DeclaredEffects: effects, AbsenceOperation: *m.AbsOp, MinObservations: *m.Min, NotBefore: nb, NotAfter: na, BundleVersion: *m.Version}, nil
}

// Canonical returns the canonical bytes of the DeleteDecision.
func (d *DeleteDecision) Canonical() ([]byte, error) {
	effects := make([]any, len(d.DeclaredEffects))
	for i, e := range d.DeclaredEffects {
		effects[i] = e
	}
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindDeleteDecision, "scope_id": d.ScopeID, "logical_target": d.LogicalTarget, "operation": d.Target.Operation, "resource_id": d.Target.ResourceID,
		"binding_digest": d.Target.BindingDigest, "observe_digest": d.ObserveDigest, "etag": d.ETag, "member_contract_digest": d.MemberContractDigest,
		"derivation_id": d.DerivationID, "binding_origin": d.BindingOrigin, "binding_evidence": d.BindingEvidence, "declared_effects": effects,
		"absence_operation": d.AbsenceOperation, "min_observations": d.MinObservations,
		"not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *DeleteDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is the ledger target "<operation>|delete@<scope>/<logical target>/<resource id>": it never equals an update's or a
// create's target, and the same object under two logical targets or scopes is two targets.
func (d *DeleteDecision) TargetString() string {
	return d.Target.Operation + "|delete@" + d.ScopeID + "/" + d.LogicalTarget + "/" + d.Target.ResourceID
}

// SortedEffects returns the declared effects in their canonical order.
func SortedEffects(effects []string) []string {
	out := append([]string(nil), effects...)
	sort.Strings(out)
	return out
}

// bundleVersion is the trust bundle version the Decision names.
func (d *DeleteDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *DeleteDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyDelete is Verify for a DeleteDecision: the same eight steps, the same refusals.
func VerifyDelete(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseDeleteDecision(decisionRaw) }, view, now)
}

// AbsenceCloseDecision closes one accepted delete on the stated evidence of the object's absence. It allows no write, and it is a
// separate approval: the release of a logical target is itself an authorised state transition.
type AbsenceCloseDecision struct {
	// DeleteApprovalDigest and DeleteDecisionDigest name the delete that is closed, Target is its ledger target.
	DeleteApprovalDigest, DeleteDecisionDigest, Target string
	// Class is AbsenceConfirmed: the only class that closes a delete.
	Class string
	// EvidenceDigest is the digest of the retained evidence of the absence.
	EvidenceDigest string
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// closeShape is the strict JSON shape of an AbsenceCloseDecision.
var closeShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "delete_approval_digest": nil, "delete_decision_digest": nil, "target": nil, "class": nil,
		"evidence_digest": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "delete_approval_digest", "delete_decision_digest", "target", "class", "evidence_digest", "not_before", "not_after", "bundle_version"},
}

// ParseAbsenceClose reads an AbsenceCloseDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseAbsenceClose(raw []byte) (*AbsenceCloseDecision, error) {
	if err := strictjson.Scan(raw, closeShape); err != nil {
		return nil, decisionMalformed("absence close: %v", err)
	}
	var w struct {
		Kind    *string `json:"kind"`
		DA      *string `json:"delete_approval_digest"`
		DD      *string `json:"delete_decision_digest"`
		Target  *string `json:"target"`
		Class   *string `json:"class"`
		Evid    *string `json:"evidence_digest"`
		NB      *string `json:"not_before"`
		NA      *string `json:"not_after"`
		Version *uint64 `json:"bundle_version"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("absence close: %v", err)
	}
	if w.Kind == nil || w.DA == nil || w.DD == nil || w.Target == nil || w.Class == nil || w.Evid == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("absence close: a member is null")
	}
	if *w.Kind != KindAbsenceClose {
		return nil, decisionMalformed("absence close: kind must be %s", KindAbsenceClose)
	}
	for name, d := range map[string]string{"delete_approval_digest": *w.DA, "delete_decision_digest": *w.DD, "evidence_digest": *w.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("absence close: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !targetRE.MatchString(*w.Target) {
		return nil, decisionMalformed("absence close: target is outside the allowed character set")
	}
	if *w.Class != AbsenceConfirmed {
		return nil, decisionMalformed("absence close: class must be %s", AbsenceConfirmed)
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("absence close: bundle_version must be at least 1")
	}
	nb, err := parseTime("absence close not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("absence close not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("absence close: not_after is before not_before")
	}
	return &AbsenceCloseDecision{DeleteApprovalDigest: *w.DA, DeleteDecisionDigest: *w.DD, Target: *w.Target, Class: *w.Class, EvidenceDigest: *w.Evid,
		NotBefore: nb, NotAfter: na, BundleVersion: *w.Version}, nil
}

// Canonical returns the canonical bytes of the AbsenceCloseDecision.
func (d *AbsenceCloseDecision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindAbsenceClose, "delete_approval_digest": d.DeleteApprovalDigest, "delete_decision_digest": d.DeleteDecisionDigest, "target": d.Target,
		"class": d.Class, "evidence_digest": d.EvidenceDigest, "not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *AbsenceCloseDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is "close|<delete approval digest>": a closing is identified by the delete it closes.
func (d *AbsenceCloseDecision) TargetString() string { return "close|" + d.DeleteApprovalDigest }

// bundleVersion is the trust bundle version the Decision names.
func (d *AbsenceCloseDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *AbsenceCloseDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyAbsenceClose is Verify for an AbsenceCloseDecision: the same eight steps, the same refusals.
func VerifyAbsenceClose(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseAbsenceClose(decisionRaw) }, view, now)
}
