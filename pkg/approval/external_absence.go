// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package approval

import (
	"encoding/json"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// KindExternalAbsence is the wire kind of the Decision that ends the binding of an object that was removed outside the relay.
const KindExternalAbsence = "CICExternalAbsenceV1"

// ExternalAbsenceDecision is the owner's authorised closing of one binding (an adoption, or a create that was bound to its object) whose
// object is shown gone by the host's own reads. It is not a delete: nothing is sent to the provider and no delete Decision, request or
// acceptance stands behind it. It is a separate state transition, which ends the binding and frees the logical target, and only on the stated
// evidence: one whole listing that showed the object present and later whole listings that show it gone.
type ExternalAbsenceDecision struct {
	// BindingApprovalDigest and BindingDecisionDigest name the adoption or create whose binding is ended.
	BindingApprovalDigest, BindingDecisionDigest string
	// Operation, ScopeID, LogicalTarget and ResourceID name the binding as its own Decision named it: the closing is of this object under
	// this logical target in this scope, and of no other.
	Operation, ScopeID, LogicalTarget, ResourceID string
	// Class is AbsenceConfirmed: the only class that ends a binding.
	Class string
	// EvidenceDigest is the digest of the retained evidence (see resolutionjudge.ExternalAbsenceEvidence).
	EvidenceDigest string
	// MinObservations is how many reads that show the object gone the evidence must hold.
	MinObservations uint64
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// externalAbsenceShape is the strict JSON shape of an ExternalAbsenceDecision.
var externalAbsenceShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "binding_approval_digest": nil, "binding_decision_digest": nil, "operation": nil, "scope_id": nil,
		"logical_target": nil, "resource_id": nil, "class": nil, "evidence_digest": nil, "min_observations": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "binding_approval_digest", "binding_decision_digest", "operation", "scope_id", "logical_target", "resource_id", "class",
		"evidence_digest", "min_observations", "not_before", "not_after", "bundle_version"},
}

// ParseExternalAbsence reads an ExternalAbsenceDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseExternalAbsence(raw []byte) (*ExternalAbsenceDecision, error) {
	if err := strictjson.Scan(raw, externalAbsenceShape); err != nil {
		return nil, decisionMalformed("external absence: %v", err)
	}
	var w struct {
		Kind    *string `json:"kind"`
		BA      *string `json:"binding_approval_digest"`
		BD      *string `json:"binding_decision_digest"`
		Op      *string `json:"operation"`
		Scope   *string `json:"scope_id"`
		Logical *string `json:"logical_target"`
		ID      *string `json:"resource_id"`
		Class   *string `json:"class"`
		Evid    *string `json:"evidence_digest"`
		Min     *uint64 `json:"min_observations"`
		NB      *string `json:"not_before"`
		NA      *string `json:"not_after"`
		Version *uint64 `json:"bundle_version"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("external absence: %v", err)
	}
	if w.Kind == nil || w.BA == nil || w.BD == nil || w.Op == nil || w.Scope == nil || w.Logical == nil || w.ID == nil || w.Class == nil || w.Evid == nil ||
		w.Min == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("external absence: a member is null")
	}
	if *w.Kind != KindExternalAbsence {
		return nil, decisionMalformed("external absence: kind must be %s", KindExternalAbsence)
	}
	for name, d := range map[string]string{"binding_approval_digest": *w.BA, "binding_decision_digest": *w.BD, "evidence_digest": *w.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("external absence: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	for name, s := range map[string]string{"operation": *w.Op, "scope_id": *w.Scope, "logical_target": *w.Logical, "resource_id": *w.ID} {
		if !targetRE.MatchString(s) {
			return nil, decisionMalformed("external absence: %s is outside the allowed character set", name)
		}
	}
	if *w.Class != AbsenceConfirmed {
		return nil, decisionMalformed("external absence: class must be %s", AbsenceConfirmed)
	}
	if *w.Min < 1 || *w.Min > 16 {
		return nil, decisionMalformed("external absence: min_observations is 1 to 16")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("external absence: bundle_version must be at least 1")
	}
	d := &ExternalAbsenceDecision{BindingApprovalDigest: *w.BA, BindingDecisionDigest: *w.BD, Operation: *w.Op, ScopeID: *w.Scope, LogicalTarget: *w.Logical,
		ResourceID: *w.ID, Class: *w.Class, EvidenceDigest: *w.Evid, MinObservations: *w.Min, BundleVersion: *w.Version}
	if !targetRE.MatchString(d.TargetString()) {
		return nil, decisionMalformed("external absence: the target is too long")
	}
	var err error
	if d.NotBefore, err = parseTime("external absence not_before", *w.NB, decisionMalformed); err != nil {
		return nil, err
	}
	if d.NotAfter, err = parseTime("external absence not_after", *w.NA, decisionMalformed); err != nil {
		return nil, err
	}
	if d.NotAfter.Before(d.NotBefore) {
		return nil, decisionMalformed("external absence: not_after is before not_before")
	}
	return d, nil
}

// Canonical returns the canonical bytes of the ExternalAbsenceDecision.
func (d *ExternalAbsenceDecision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindExternalAbsence, "binding_approval_digest": d.BindingApprovalDigest, "binding_decision_digest": d.BindingDecisionDigest, "operation": d.Operation,
		"scope_id": d.ScopeID, "logical_target": d.LogicalTarget, "resource_id": d.ResourceID, "class": d.Class, "evidence_digest": d.EvidenceDigest,
		"min_observations": d.MinObservations, "not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *ExternalAbsenceDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is "end|<binding approval digest>": the ending is identified by the binding it ends, so a binding is ended once.
func (d *ExternalAbsenceDecision) TargetString() string { return "end|" + d.BindingApprovalDigest }

// LogicalKey is the create-target key of the logical target the ending frees, the one a create of the same logical target reserves.
func (d *ExternalAbsenceDecision) LogicalKey() string {
	return d.Operation + "|create@" + d.ScopeID + "/" + d.LogicalTarget
}

// bundleVersion is the trust bundle version the Decision names.
func (d *ExternalAbsenceDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *ExternalAbsenceDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyExternalAbsence is Verify for an ExternalAbsenceDecision: the same eight steps, the same refusals.
func VerifyExternalAbsence(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseExternalAbsence(decisionRaw) }, view, now)
}
