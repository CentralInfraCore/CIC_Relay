// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"fmt"
	"strings"

	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/m5evidence"
)

// ClaimRelationConformance: every relation the operator pinned (an instance's subnet) that an evaluated observation shows is the one the
// signed, authorised desired state expected. The two sides come from different places and each is checked on its own: the expectation is
// the parents the create was reserved with, resolved by the ledger from the references of the signed desired state of a verified create
// package; the observation is what the provider's own answer says, read by the host at a position the host recorded before the read. The
// relation is a fact of the graph: it is no attribute of any schema, and an object's own configuration may be conformant while this claim
// is not.
const ClaimRelationConformance = "relation_conformance"

// The verdicts of one relation, and the reasons the claim carries.
const (
	// RelationConformant: the observed parent is the expected one.
	RelationConformant = "RELATION_CONFORMANT"
	// RelationDrift: the observed parent is a proven, held object that is not the expected one.
	RelationDrift = "RELATION_DRIFT"
	// RelationNotVerified: the relation cannot be told from the evidence: no expectation, an unresolvable or ended parent, an object the ledger
	// does not hold, or an answer that names no parent. It is never read as conformant.
	RelationNotVerified = "RELATION_NOT_VERIFIED"
	// ReasonNoRelationObserved: relations were pinned and no evaluated observation shows one.
	ReasonNoRelationObserved = "NO_RELATION_OBSERVED"
	// ReasonRelationNeedsEffectiveConfig: the relation is read from the effective configuration of the observation, and that configuration
	// is not established (no pinned profile, or a value the profile does not give). A relation read from an unchecked source is not shown.
	ReasonRelationNeedsEffectiveConfig = "EFFECTIVE_CONFIG_NOT_ESTABLISHED"
)

// RelationPin is one pinned relation: which observation kind has it, in which member of the effective configuration the provider's answer
// names the parent, and which create operation makes the parent.
type RelationPin struct {
	// ObservedKind is the kind of the child observation (cic:compute:instance).
	ObservedKind string
	// Member is the member of the effective configuration that holds the parent's identifier (subnetId).
	Member string
	// ParentOperation is the create operation of the parent kind (create_subnet).
	ParentOperation string
}

// relationResult is the judgement of one observed relation.
type relationResult struct {
	step     int
	verdict  string
	detail   string
	child    string
	observed string
}

// judgeRelation compares the parent a provider's answer names with the parent the signer expected, from the ledger as it stood after
// entry through. The expectation is a semantic role (the logical name of a parent) the signer wrote: in the signed desired state of a
// create, or in the signed AdoptDecision of an adoption; roles maps the approval of a binding to the roles of the verified package that
// made it. The role is resolved to whatever holds the logical name at that position, so a parent recreated under the same name still meets
// the expectation. What an adoption observed (the ledger's refs) is never read: an observed relation does not prove itself.
func judgeRelation(ledger []byte, through uint64, pin ReferencePolicy, rel RelationPin, roles map[string][]m5evidence.Role, child, parent string) (verdict, detail string) {
	bs, _, err := m5evidence.LedgerBindings(ledger, through)
	if err != nil {
		return RelationNotVerified, err.Error()
	}
	prefix := rel.ParentOperation + "|create@" + pin.ScopeID + "/"
	held := func(id string) *m5evidence.LedgerBinding {
		for i := range bs {
			b := &bs[i]
			if b.Object == "obj|"+id && b.State == m5evidence.BindingHeld && b.Realization == pin.Realization {
				return b
			}
		}
		return nil
	}
	c := held(child)
	if c == nil {
		return RelationNotVerified, "the ledger holds no binding of the object under the realization at the observed position"
	}
	var expected []string
	for _, role := range roles[c.Approval] {
		if role.Op != "" && role.Op != rel.ParentOperation || role.Op == "" && role.Member != rel.Member {
			continue
		}
		scope, name, ok := strings.Cut(strings.TrimPrefix(role.Token, "cic-ref:"), ":")
		if !ok || scope != pin.ScopeID {
			return RelationNotVerified, "the expected role names no parent of the pinned scope"
		}
		for _, b := range bs {
			if b.State == m5evidence.BindingHeld && b.Realization == pin.Realization && b.Logical == prefix+name {
				expected = append(expected, b.Object)
			}
		}
	}
	if len(expected) == 0 {
		return RelationNotVerified, "no signed expectation of the relation, or nothing holds the role it names at this position"
	}
	if parent == "" {
		return RelationNotVerified, "the provider's answer names no parent"
	}
	p := held(parent)
	if p == nil || !strings.HasPrefix(p.Logical, prefix) {
		return RelationNotVerified, "the parent the answer names is no held binding of the pinned kind under the realization"
	}
	for _, e := range expected {
		if e == p.Object {
			return RelationConformant, ""
		}
	}
	return RelationDrift, "the answer names " + parent + ", the signed expectation is " + strings.Join(expected, " ")
}

// relationOf judges the relation the evaluated observation shows, when the operator pinned one for its kind: the parent is read from the
// effective configuration of the very bytes the bound record was recomputed from, the position from the host's record before the read, and
// the ledger from the verified write evidence.
func (e *evalStep) relationOf(observedKind, resourceID string, response []byte) *relationResult {
	pin := e.opt.ReferencePolicy
	if pin == nil {
		return nil
	}
	for _, rel := range pin.Relations {
		if rel.ObservedKind != observedKind {
			continue
		}
		result := &relationResult{step: e.pos, child: resourceID}
		var answer struct {
			Effective map[string]json.RawMessage `json:"effective_config"`
		}
		var parent string
		if json.Unmarshal(response, &answer) == nil {
			if raw, ok := answer.Effective[rel.Member]; ok {
				_ = json.Unmarshal(raw, &parent)
			}
		}
		result.observed = parent
		at, ok := e.positionBeforeRead(resourceID)
		if !ok {
			result.verdict, result.detail = RelationNotVerified, "no ledger position is recorded before the observed read"
			return result
		}
		ledgers, roles, ok := e.relationLedgers()
		if !ok {
			result.verdict, result.detail = RelationNotVerified, "no verified write evidence to derive the relation from"
			return result
		}
		result.verdict, result.detail = RelationNotVerified, "no verified ledger holds the position the read recorded"
		for _, l := range ledgers {
			if _, head, err := m5evidence.LedgerBindings(l, at.LedgerSeq); err == nil && head == at.LedgerHead {
				result.verdict, result.detail = judgeRelation(l, at.LedgerSeq, *pin, rel, roles, resourceID, parent)
				break
			}
		}
		return result
	}
	return nil
}

// relationLedgers are the ledgers of the verified write packages and the roles each binding's package expected, without a refusal being
// reported: the claim says what it could not tell.
func (e *evalStep) relationLedgers() ([][]byte, map[string][]m5evidence.Role, bool) {
	var out [][]byte
	roles := map[string][]m5evidence.Role{}
	for _, p := range e.opt.WriteEvidence {
		res, facts := m5evidence.VerifyFacts(p.Kind, p.FS, p.Policy)
		if !res.Accepted || facts == nil {
			continue
		}
		if raw, err := readLedger(p); err == nil {
			out = append(out, raw)
			if p.Kind == WriteCreate || p.Kind == WriteAdoption {
				roles[facts.Approval] = append(roles[facts.Approval], facts.Roles...)
			}
		}
	}
	return out, roles, len(out) > 0
}

// relationClaim is the claim over the relations the evaluated observations showed.
//
// The relation is read from the observation's effective configuration, so the claim holds only when that claim is established too
// (effective): a verifier configured with a pinned relation and no pinned profile cannot establish it.
func relationClaim(pin *ReferencePolicy, results []relationResult, verified, effective bool) Claim {
	c := Claim{ID: ClaimRelationConformance, Status: ClaimNotEstablished, Mandatory: pin != nil && len(pin.Relations) > 0, Reason: ReasonNoCheck}
	switch {
	case !c.Mandatory:
		return c
	case !verified:
		c.Reason = ReasonEvidenceNotVerified
	case !effective:
		c.Reason = ReasonRelationNeedsEffectiveConfig
	case len(results) == 0:
		c.Reason = ReasonNoRelationObserved
	default:
		c.Status, c.Reason = ClaimEstablished, ""
		for _, r := range results {
			c.Basis = append(c.Basis, fmt.Sprintf("step=%d %s", r.step, r.verdict))
			if r.verdict != RelationConformant && c.Status == ClaimEstablished {
				c.Status, c.Reason = ClaimNotEstablished, r.verdict+": "+r.detail
			}
		}
	}
	return c
}

// positionBeforeRead is the ledger position the host recorded directly before the last read of the object by an earlier step.
func (e *evalStep) positionBeforeRead(resourceID string) (ledgerpos.Record, bool) {
	for pos := e.pos - 1; pos >= 0; pos-- {
		st, ok := e.steps[pos].(map[string]any)
		if !ok || str(st, "outcome.execution") != "SUCCEEDED" || str(st, "outcome.authorization") != "ALLOWED" {
			continue
		}
		list := e.opt.HostInteractions[str(st, "references.host_interactions.digest")]
		for i := len(list) - 1; i >= 0; i-- {
			r := list[i]
			if str(r, "decision") != "allowed" || str(r, "method") != "GET" || str(r, "intent.resource_id") != resourceID {
				continue
			}
			if i == 0 {
				return ledgerpos.Record{}, false
			}
			text, _ := list[i-1][ledgerpos.Header].(string)
			rec, err := ledgerpos.Parse([]byte(text))
			return rec, err == nil && rec.Seq == i-1
		}
	}
	return ledgerpos.Record{}, false
}
