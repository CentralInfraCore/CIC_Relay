package approval

import (
	"encoding/json"
	"strings"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// KindAdoptDecision is the wire kind of the Decision that takes an existing object into management under a logical target.
const KindAdoptDecision = "CICAdoptDecisionV1"

// AdoptDecision is the owner's authorised assertion that an object that exists at the provider, and was not created by a CIC create, is
// the realization of one logical target. It writes nothing to the provider: it is a binding, held by the ledger like the occupation of a
// create. That the binding exists and that the object's state is the desired state are two statements; this Decision makes the first only,
// and an object that has drifted may be adopted.
type AdoptDecision struct {
	// Operation and BindingDigest are the pinned create target the logical target belongs to; ScopeID, LogicalTarget and ResourceID name
	// the binding.
	Operation, BindingDigest, ScopeID, LogicalTarget, ResourceID string
	// EvidenceDigest is the digest of the host's own read that shows the object under the logical name.
	EvidenceDigest string
	// NotBefore and NotAfter are the window of the Decision.
	NotBefore, NotAfter time.Time
	// BundleVersion is the trust bundle version the Decision was made under.
	BundleVersion uint64
	// ExpectedRelations are the relations the signer expects of the adopted object, by semantic role: a member of the provider's answer
	// (the one the operator pinned as a relation) -> "cic-ref:<scope>:<logical name>", the logical name of the parent the object is meant to
	// stand in. They name no provider identifier, so a parent replaced by recreation keeps the expectation. Absent when the signer
	// expected nothing: the object's relation then has no authorised expectation.
	ExpectedRelations map[string]string
}

// adoptShape is the strict JSON shape of an AdoptDecision.
var adoptShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "operation": nil, "binding_digest": nil, "scope_id": nil, "logical_target": nil, "resource_id": nil,
		"evidence_digest": nil, "not_before": nil, "not_after": nil, "bundle_version": nil, "expected_relations": {Free: true}},
	Required: []string{"kind", "operation", "binding_digest", "scope_id", "logical_target", "resource_id", "evidence_digest", "not_before", "not_after", "bundle_version"},
}

// ParseAdopt reads an AdoptDecision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED.
func ParseAdopt(raw []byte) (*AdoptDecision, error) {
	if err := strictjson.Scan(raw, adoptShape); err != nil {
		return nil, decisionMalformed("adopt decision: %v", err)
	}
	var w struct {
		Kind    *string            `json:"kind"`
		Op      *string            `json:"operation"`
		Binding *string            `json:"binding_digest"`
		Scope   *string            `json:"scope_id"`
		Logical *string            `json:"logical_target"`
		ID      *string            `json:"resource_id"`
		Evid    *string            `json:"evidence_digest"`
		NB      *string            `json:"not_before"`
		NA      *string            `json:"not_after"`
		Version *uint64            `json:"bundle_version"`
		Expect  map[string]*string `json:"expected_relations"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("adopt decision: %v", err)
	}
	expected := map[string]string{}
	for member, tok := range w.Expect {
		if tok == nil || member == "" || !strings.HasPrefix(*tok, "cic-ref:") || strings.Count(*tok, ":") < 2 || !targetRE.MatchString(strings.TrimPrefix(*tok, "cic-ref:")) {
			return nil, decisionMalformed("adopt decision: an expected relation is a member name and a cic-ref:<scope>:<logical name> role")
		}
		expected[member] = *tok
	}
	if len(expected) == 0 {
		expected = nil
	}
	if w.Kind == nil || w.Op == nil || w.Binding == nil || w.Scope == nil || w.Logical == nil || w.ID == nil || w.Evid == nil || w.NB == nil || w.NA == nil || w.Version == nil {
		return nil, decisionMalformed("adopt decision: a member is null")
	}
	if *w.Kind != KindAdoptDecision {
		return nil, decisionMalformed("adopt decision: kind must be %s", KindAdoptDecision)
	}
	for name, d := range map[string]string{"binding_digest": *w.Binding, "evidence_digest": *w.Evid} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("adopt decision: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	for name, s := range map[string]string{"operation": *w.Op, "scope_id": *w.Scope, "logical_target": *w.Logical, "resource_id": *w.ID} {
		if !targetRE.MatchString(s) || s == "" {
			return nil, decisionMalformed("adopt decision: %s is outside the allowed character set", name)
		}
	}
	if !targetRE.MatchString(*w.Op + "|adopt@" + *w.Scope + "/" + *w.Logical + "/" + *w.ID) {
		return nil, decisionMalformed("adopt decision: the target is too long")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("adopt decision: bundle_version must be at least 1")
	}
	nb, err := parseTime("adopt decision not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("adopt decision not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("adopt decision: not_after is before not_before")
	}
	return &AdoptDecision{Operation: *w.Op, BindingDigest: *w.Binding, ScopeID: *w.Scope, LogicalTarget: *w.Logical, ResourceID: *w.ID, EvidenceDigest: *w.Evid,
		NotBefore: nb, NotAfter: na, BundleVersion: *w.Version, ExpectedRelations: expected}, nil
}

// Canonical returns the canonical bytes of the AdoptDecision.
func (d *AdoptDecision) Canonical() ([]byte, error) {
	doc := map[string]any{
		"kind": KindAdoptDecision, "operation": d.Operation, "binding_digest": d.BindingDigest, "scope_id": d.ScopeID, "logical_target": d.LogicalTarget,
		"resource_id": d.ResourceID, "evidence_digest": d.EvidenceDigest, "not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	}
	if len(d.ExpectedRelations) > 0 {
		doc["expected_relations"] = d.ExpectedRelations
	}
	return canonicaljson.ToJSON(doc)
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *AdoptDecision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is "<operation>|adopt@<scope>/<logical target>/<resource id>": the binding is identified by the logical target and the object.
func (d *AdoptDecision) TargetString() string {
	return d.Operation + "|adopt@" + d.ScopeID + "/" + d.LogicalTarget + "/" + d.ResourceID
}

// LogicalKey is the create-target key the binding occupies, the one a create of the same logical target would reserve.
func (d *AdoptDecision) LogicalKey() string {
	return d.Operation + "|create@" + d.ScopeID + "/" + d.LogicalTarget
}

// bundleVersion is the trust bundle version the Decision names.
func (d *AdoptDecision) bundleVersion() uint64 { return d.BundleVersion }

// window is the validity window of the Decision.
func (d *AdoptDecision) window() (time.Time, time.Time) { return d.NotBefore, d.NotAfter }

// VerifyAdopt is Verify for an AdoptDecision: the same eight steps, the same refusals.
func VerifyAdopt(approvalRaw, decisionRaw []byte, view View, now time.Time) (approvalid.Ref, error) {
	return verifyKind(approvalRaw, func() (decisionObject, error) { return ParseAdopt(decisionRaw) }, view, now)
}
