// Package resolutionjudge decides, from retained evidence, whether an uncertain create took effect. It implements the judge seam of
// the controller (controlledwrite.EvidenceJudge) and of the offline verifier (m5evidence.EvidenceJudge) with one rule, so that the
// run and the audit cannot disagree.
//
// The evidence is a CICResolutionObservationV0 document: the scope and the logical name, and one complete listing of the scope
// (the elements it holds, a flag saying that no further page exists). The judge derives presence from the listing itself; no claim of
// the document about presence is read. EFFECTED holds only when exactly one element carries the logical name, NOT_EFFECTED only when
// none does. Several elements of the name are not a decision, they are an error. A listing that says another page exists, a scope or
// name that is not the Decision's target, an unknown member or a malformed document is refused.
//
// What the judge does not establish: where the bytes came from. It judges the content of the evidence the Decision's digest already
// binds; that the listing was read from the provider by the host is shown by the host's interaction record, not here.
package resolutionjudge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"centralrelay/pkg/approval"
)

// The two outcomes a ResolutionDecision states.
const (
	// outcomeEffected states that the create took effect.
	outcomeEffected = "EFFECTED"
	// outcomeNotEffected states that it did not.
	outcomeNotEffected = "NOT_EFFECTED"
)

// Kind is the kind of the evidence document.
const Kind = "CICResolutionObservationV0"

// Judge judges resolution evidence of creates of one pinned operation.
type Judge struct {
	// Operation is the pinned create operation: the target of a Decision is "<Operation>|create@<scope>/<name>".
	Operation string
	// NameField is the member of a listed element that holds the logical name.
	NameField string
}

// ErrEvidence is wrapped by every refusal of the judge.
var ErrEvidence = errors.New("resolutionjudge: the evidence does not decide the outcome")

// refuse builds the judge's refusal.
func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrEvidence, fmt.Sprintf(format, a...))
}

// document is the strict shape of the evidence.
type document struct {
	Kind          string            `json:"kind"`
	ScopeID       string            `json:"scope_id"`
	LogicalTarget string            `json:"logical_target"`
	HasMore       *bool             `json:"has_more"`
	Items         []json.RawMessage `json:"items"`
}

// Judge implements the seam: nil only when the evidence shows exactly the outcome and the target of the Decision.
func (j Judge) Judge(d *approval.ResolutionDecision, evidence []byte) error {
	if d == nil || j.Operation == "" || j.NameField == "" {
		return refuse("the judge or the Decision is not set")
	}
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	var doc document
	if err := dec.Decode(&doc); err != nil {
		return refuse("not a %s: %v", Kind, err)
	}
	if dec.More() {
		return refuse("trailing data after the document")
	}
	if doc.Kind != Kind {
		return refuse("kind is %q, not %s", doc.Kind, Kind)
	}
	if doc.ScopeID == "" || doc.LogicalTarget == "" || strings.ContainsAny(doc.ScopeID+doc.LogicalTarget, "|/") {
		return refuse("scope_id and logical_target are required and carry no separator")
	}
	if want := fmt.Sprintf("%s|create@%s/%s", j.Operation, doc.ScopeID, doc.LogicalTarget); d.Target != want {
		return refuse("the evidence is of %q, the Decision's target is %q", want, d.Target)
	}
	if doc.HasMore == nil {
		return refuse("has_more is required")
	}
	if *doc.HasMore {
		return refuse("the listing says another page exists: it shows neither presence nor absence")
	}
	if doc.Items == nil {
		return refuse("items is required (an empty listing is an empty array)")
	}
	found := 0
	for i, raw := range doc.Items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return refuse("element %d is not an object", i)
		}
		nameRaw, has := el[j.NameField]
		if !has {
			return refuse("element %d has no %q", i, j.NameField)
		}
		var name string
		if err := json.Unmarshal(nameRaw, &name); err != nil {
			return refuse("element %d: %q is not a string", i, j.NameField)
		}
		if name == doc.LogicalTarget {
			found++
		}
	}
	switch {
	case found > 1:
		return refuse("%d elements carry the name: the scope does not hold one object of it", found)
	case found == 1 && d.Outcome == outcomeEffected:
		return nil
	case found == 0 && d.Outcome == outcomeNotEffected:
		return nil
	case found == 1:
		return refuse("the listing holds the object, the Decision says %s", d.Outcome)
	default:
		return refuse("the listing holds no object of the name, the Decision says %s", d.Outcome)
	}
}
