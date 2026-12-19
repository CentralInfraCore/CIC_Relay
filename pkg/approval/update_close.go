package approval

import (
	"encoding/json"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// KindUpdateClose is the wire kind of the Decision that closes one accepted update on verified evidence of the object's state after it.
const KindUpdateClose = "CICUpdateCloseV1"

// UpdateCloseDecision closes one update the provider accepted (and whose uncertainty a resolution closed) on the stated evidence of the
// object's state after the request. It allows no write, and it is an Approval of its own: that the update completed, and that the state
// after it is the state the update's Decision asked for, is a third statement beside the acceptance of the request and the resolution.
type UpdateCloseDecision struct {
	// UpdateApprovalDigest and UpdateDecisionDigest name the update that is closed, Target is its ledger target.
	UpdateApprovalDigest, UpdateDecisionDigest, Target string
	// EvidenceDigest is the digest of the retained evidence of the state after the update.
	EvidenceDigest string
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
}

// updateCloseShape is the strict JSON shape of an UpdateCloseDecision.
var updateCloseShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "update_approval_digest": nil, "update_decision_digest": nil, "target": nil,
		"evidence_digest": nil, "not_before": nil, "not_after": nil, "bundle_version": nil},
	Required: []string{"kind", "update_approval_digest", "update_decision_digest", "target", "evidence_digest", "not_before", "not_after", "bundle_version"},
}

// ParseUpdateClose reads an UpdateCloseDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseUpdateClose(raw []byte) (*UpdateCloseDecision, error) {
	if err := strictjson.Scan(raw, updateCloseShape); err != nil {
		return nil, decisionMalformed("update close: %v", err)
	}
	var w struct {
		Kind    *string `json:"kind"`
		UA      *string `json:"update_approval_digest"`
		UD      *string `json:"update_decision_digest"`
		Target  *string `json:"target"`
		Evid    *string `json:"evidence_digest"`
		NB      *string `json:"not_before"`
		NA      *string `json:"not_after"`
		Version *uint64 `json:"bundle_version"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("update close: %v", err)
	}
	if w.Kind == nil || w.UA == nil || w.UD == nil || w.Target == nil || w.Evid == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("update close: a member is null")
	}
	if *w.Kind != KindUpdateClose {
		return nil, decisionMalformed("update close: kind must be %s", KindUpdateClose)
	}
	for name, d := range map[string]string{"update_approval_digest": *w.UA, "update_decision_digest": *w.UD, "evidence_digest": *w.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("update close: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !targetRE.MatchString(*w.Target) {
		return nil, decisionMalformed("update close: target is outside the allowed character set")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("update close: bundle_version must be at least 1")
	}
	nb, err := parseTime("update close not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("update close not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("update close: not_after is before not_before")
	}
	return &UpdateCloseDecision{UpdateApprovalDigest: *w.UA, UpdateDecisionDigest: *w.UD, Target: *w.Target, EvidenceDigest: *w.Evid,
		NotBefore: nb, NotAfter: na, BundleVersion: *w.Version}, nil
}

// Canonical returns the canonical bytes of the UpdateCloseDecision.
func (d *UpdateCloseDecision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindUpdateClose, "update_approval_digest": d.UpdateApprovalDigest, "update_decision_digest": d.UpdateDecisionDigest, "target": d.Target,
		"evidence_digest": d.EvidenceDigest, "not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *UpdateCloseDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is "close-update|<update approval digest>": a closing is identified by the update it closes.
func (d *UpdateCloseDecision) TargetString() string { return "close-update|" + d.UpdateApprovalDigest }

// bundleVersion is the trust bundle version the Decision names.
func (d *UpdateCloseDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *UpdateCloseDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyUpdateClose is Verify for an UpdateCloseDecision: the same eight steps, the same refusals.
func VerifyUpdateClose(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseUpdateClose(decisionRaw) }, view, now)
}
