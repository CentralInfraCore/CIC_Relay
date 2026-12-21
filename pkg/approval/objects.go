// Package approval holds the Decision and Approval objects of the controlled write (M5 WP2) and the verification that
// turns a presented Approval into an approvalid.Ref for the consumption ledger.
//
// The Decision is the semantic description of the change an approver may allow; the Approval is one approver's signed
// statement about exactly one Decision. Both are strict, canonical JSON. A digest of either is always sha256 of the
// canonical bytes built here, never of the bytes a producer happened to send, so two spellings of one object cannot
// become two identities, and a duplicate or unknown member is refused before anything is decoded.
//
// Strings are restricted to a small ASCII set on purpose: the canonical form then never needs JSON string escaping, so an
// independent implementation (see testdata/make_approval_vectors.py) reproduces the digests with a few lines.
package approval

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// Wire kinds.
const (
	// KindDecision is the wire kind of a Decision object.
	KindDecision = "CICDecisionV1"
	// KindApproval is the wire kind of an Approval object.
	KindApproval = "CICApprovalV1"
)

// SignedDomain prefixes the canonical payload bytes in the signed message, so a signature made over an approval payload
// cannot be presented as a signature over any other canonical JSON.
const SignedDomain = "CICAPPROVALv1\n"

var (
	// tokenRE is the closed form of an identifier token: a letter first, then letters, digits, dot, underscore or hyphen, at most 64 characters.
	tokenRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,63}$`)
	// resourceRE is the closed form of a target resource_id: 1 to 256 characters from a fixed ASCII set.
	resourceRE = regexp.MustCompile(`^[A-Za-z0-9._:/@+=~-]{1,256}$`)
	// nonceRE is the closed form of an Approval nonce: 16 to 128 URL-safe base64 characters.
	nonceRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	// timeRE is the closed time form: RFC 3339 UTC with a Z suffix and whole seconds, nothing else.
	timeRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// Target is the object a Decision allows a write to.
type Target struct {
	Operation     string
	ResourceID    string
	BindingDigest string
}

// Decision is the semantic change description an Approval refers to. It deliberately has no request-body digest: the host
// derives the expected request, the approver does not state it (11/F2).
type Decision struct {
	SCSDigest            string
	ObserveDigest        string
	ETag                 string
	Target               Target
	MemberContractDigest string
	DerivationID         string
	NotBefore            time.Time
	NotAfter             time.Time
	BundleVersion        uint64
}

// Payload is the part of an Approval that is signed.
type Payload struct {
	DecisionDigest string
	ApproverKeyID  string
	BundleVersion  uint64
	BundleDigest   string
	NotBefore      time.Time
	NotAfter       time.Time
	Nonce          string
}

// Approval is a parsed, shape-checked Approval; nothing in it is trusted before Verify.
type Approval struct {
	Payload   Payload
	Signature []byte
}

// malformed builds the APPROVAL_MALFORMED refusal for an Approval that is not well formed.
func malformed(format string, a ...any) error {
	return fail(approvalid.CodeApprovalMalformed, format, a...)
}

// decisionMalformed builds the DECISION_MALFORMED refusal for a Decision that is not well formed.
func decisionMalformed(format string, a ...any) error {
	return fail(approvalid.CodeDecisionMalformed, format, a...)
}

// sha returns the "sha256:<hex>" digest of b in the closed digest form.
func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// fmtTime renders t in the closed time form (UTC, whole seconds, Z suffix), the inverse of parseTime.
func fmtTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// parseTime reads the closed time form; bad builds the refusal of the object being parsed (Approval or Decision).
func parseTime(name, s string, bad func(string, ...any) error) (time.Time, error) {
	if !timeRE.MatchString(s) {
		return time.Time{}, bad("%s is not an RFC 3339 UTC time with a Z suffix and whole seconds", name)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, bad("%s: %v", name, err)
	}
	return t, nil
}

// ---- Decision ----

// decisionShape is the strict JSON shape of a Decision: unknown or missing keys are refused before any value is read.
var decisionShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "scs_digest": nil, "observe_digest": nil, "etag": nil,
		"target":                 {Keys: map[string]*strictjson.Shape{"operation": nil, "resource_id": nil, "binding_digest": nil}, Required: []string{"operation", "resource_id", "binding_digest"}},
		"member_contract_digest": nil, "derivation_id": nil, "not_before": nil, "not_after": nil, "bundle_version": nil,
	},
	Required: []string{"kind", "scs_digest", "observe_digest", "etag", "target", "member_contract_digest", "derivation_id", "not_before", "not_after", "bundle_version"},
}

// decisionWire is the pointer-typed decode target of a Decision, so that an absent key is distinguishable from a zero value.
type decisionWire struct {
	Kind   *string `json:"kind"`
	SCS    *string `json:"scs_digest"`
	Obs    *string `json:"observe_digest"`
	ETag   *string `json:"etag"`
	Target *struct {
		Operation *string `json:"operation"`
		Resource  *string `json:"resource_id"`
		Binding   *string `json:"binding_digest"`
	} `json:"target"`
	Member  *string `json:"member_contract_digest"`
	Deriv   *string `json:"derivation_id"`
	NB      *string `json:"not_before"`
	NA      *string `json:"not_after"`
	Version *uint64 `json:"bundle_version"`
}

// ParseDecision reads a Decision from its wire bytes, strictly. Every refusal is DECISION_MALFORMED (contract version 2).
func ParseDecision(raw []byte) (*Decision, error) {
	if err := strictjson.Scan(raw, decisionShape); err != nil {
		return nil, decisionMalformed("decision: %v", err)
	}
	var w decisionWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decisionMalformed("decision: %v", err)
	}
	if w.Kind == nil || w.SCS == nil || w.Obs == nil || w.ETag == nil || w.Target == nil || w.Member == nil || w.Deriv == nil ||
		w.NB == nil || w.NA == nil || w.Version == nil || w.Target.Operation == nil || w.Target.Resource == nil || w.Target.Binding == nil {
		return nil, decisionMalformed("decision: a member is null")
	}
	if *w.Kind != KindDecision {
		return nil, decisionMalformed("decision: kind must be %s", KindDecision)
	}
	for name, d := range map[string]string{"scs_digest": *w.SCS, "observe_digest": *w.Obs, "binding_digest": *w.Target.Binding, "member_contract_digest": *w.Member} {
		if !approvalid.ValidDigest(d) {
			return nil, decisionMalformed("decision: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !resourceRE.MatchString(*w.ETag) || !resourceRE.MatchString(*w.Target.Resource) || !tokenRE.MatchString(*w.Target.Operation) || !tokenRE.MatchString(*w.Deriv) {
		return nil, decisionMalformed("decision: etag, operation, resource_id or derivation_id is outside the allowed character set")
	}
	if len(*w.Target.Operation)+1+len(*w.Target.Resource) > 512 {
		return nil, decisionMalformed("decision: target is too long")
	}
	if *w.Version < 1 {
		return nil, decisionMalformed("decision: bundle_version must be at least 1")
	}
	nb, err := parseTime("decision not_before", *w.NB, decisionMalformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("decision not_after", *w.NA, decisionMalformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, decisionMalformed("decision: not_after is before not_before")
	}
	return &Decision{SCSDigest: *w.SCS, ObserveDigest: *w.Obs, ETag: *w.ETag,
		Target:               Target{Operation: *w.Target.Operation, ResourceID: *w.Target.Resource, BindingDigest: *w.Target.Binding},
		MemberContractDigest: *w.Member, DerivationID: *w.Deriv, NotBefore: nb, NotAfter: na, BundleVersion: *w.Version}, nil
}

// Canonical returns the canonical bytes of the Decision (sorted keys, no whitespace).
func (d *Decision) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"kind": KindDecision, "scs_digest": d.SCSDigest, "observe_digest": d.ObserveDigest, "etag": d.ETag,
		"target":                 map[string]any{"operation": d.Target.Operation, "resource_id": d.Target.ResourceID, "binding_digest": d.Target.BindingDigest},
		"member_contract_digest": d.MemberContractDigest, "derivation_id": d.DerivationID,
		"not_before": fmtTime(d.NotBefore), "not_after": fmtTime(d.NotAfter), "bundle_version": d.BundleVersion,
	})
}

// Digest is sha256 of the canonical bytes: the decision_digest an Approval names.
func (d *Decision) Digest() (string, error) {
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// TargetString is the ledger target "<operation>|<resource_id>".
func (d *Decision) TargetString() string { return d.Target.Operation + "|" + d.Target.ResourceID }

// ---- Approval ----

// approvalShape is the strict JSON shape of an Approval: unknown or missing keys are refused before any value is read.
var approvalShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "signature": nil,
		"payload": {Keys: map[string]*strictjson.Shape{"decision_digest": nil, "approver_key_id": nil, "bundle_version": nil, "bundle_digest": nil, "not_before": nil, "not_after": nil, "nonce": nil},
			Required: []string{"decision_digest", "approver_key_id", "bundle_version", "bundle_digest", "not_before", "not_after", "nonce"}},
	},
	Required: []string{"kind", "payload", "signature"},
}

// approvalWire is the pointer-typed decode target of an Approval, so that an absent key is distinguishable from a zero value.
type approvalWire struct {
	Kind    *string `json:"kind"`
	Sig     *string `json:"signature"`
	Payload *struct {
		Decision *string `json:"decision_digest"`
		Approver *string `json:"approver_key_id"`
		Version  *uint64 `json:"bundle_version"`
		Bundle   *string `json:"bundle_digest"`
		NB       *string `json:"not_before"`
		NA       *string `json:"not_after"`
		Nonce    *string `json:"nonce"`
	} `json:"payload"`
}

// ParseApproval reads an Approval from its wire bytes, strictly. It does not verify the signature.
func ParseApproval(raw []byte) (*Approval, error) {
	if err := strictjson.Scan(raw, approvalShape); err != nil {
		return nil, malformed("approval: %v", err)
	}
	var w approvalWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, malformed("approval: %v", err)
	}
	p := w.Payload
	if w.Kind == nil || w.Sig == nil || p == nil || p.Decision == nil || p.Approver == nil || p.Version == nil || p.Bundle == nil || p.NB == nil || p.NA == nil || p.Nonce == nil {
		return nil, malformed("approval: a member is null")
	}
	if *w.Kind != KindApproval {
		return nil, malformed("approval: kind must be %s", KindApproval)
	}
	for name, d := range map[string]string{"decision_digest": *p.Decision, "approver_key_id": *p.Approver, "bundle_digest": *p.Bundle} {
		if !approvalid.ValidDigest(d) {
			return nil, malformed("approval: %s is not sha256:<64 lowercase hex>", name)
		}
	}
	if *p.Version < 1 {
		return nil, malformed("approval: bundle_version must be at least 1")
	}
	if !nonceRE.MatchString(*p.Nonce) {
		return nil, malformed("approval: nonce must be 16 to 128 characters of [A-Za-z0-9_-]")
	}
	nb, err := parseTime("approval not_before", *p.NB, malformed)
	if err != nil {
		return nil, err
	}
	na, err := parseTime("approval not_after", *p.NA, malformed)
	if err != nil {
		return nil, err
	}
	if na.Before(nb) {
		return nil, malformed("approval: not_after is before not_before")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(*w.Sig)
	if err != nil || len(sig) == 0 {
		return nil, malformed("approval: signature is not standard base64 or is empty")
	}
	return &Approval{Payload: Payload{DecisionDigest: *p.Decision, ApproverKeyID: *p.Approver, BundleVersion: *p.Version, BundleDigest: *p.Bundle, NotBefore: nb, NotAfter: na, Nonce: *p.Nonce}, Signature: sig}, nil
}

// Canonical returns the canonical bytes of the payload: the bytes that are signed (after SignedDomain) and digested.
func (p Payload) Canonical() ([]byte, error) {
	return canonicaljson.ToJSON(map[string]any{
		"decision_digest": p.DecisionDigest, "approver_key_id": p.ApproverKeyID, "bundle_version": p.BundleVersion,
		"bundle_digest": p.BundleDigest, "not_before": fmtTime(p.NotBefore), "not_after": fmtTime(p.NotAfter), "nonce": p.Nonce,
	})
}

// Digest is sha256 of the canonical payload bytes: the approval_digest that the ledger and the revocation list carry.
func (p Payload) Digest() (string, error) {
	b, err := p.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// SignedMessage is the exact byte string a signer signs and a verifier checks: SignedDomain + canonical payload.
func (p Payload) SignedMessage() ([]byte, error) {
	b, err := p.Canonical()
	if err != nil {
		return nil, err
	}
	return append([]byte(SignedDomain), b...), nil
}

// Marshal assembles the wire form of an Approval from a payload and a signature over SignedMessage.
func Marshal(p Payload, signature []byte) ([]byte, error) {
	pc, err := p.Canonical()
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf(`{"kind":%q,"payload":%s,"signature":%q}`, KindApproval, pc, base64.StdEncoding.EncodeToString(signature))), nil
}
