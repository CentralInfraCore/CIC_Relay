package controlledwrite

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
)

// The refusals of an adoption.
const (
	// CodeAdoptNotConfigured: the controller has nothing to adopt with (no create target, no ledger that holds adoptions, no judge).
	CodeAdoptNotConfigured = "ADOPT_NOT_CONFIGURED"
	// CodeAdoptNotShown: the evidence does not show the object under the logical name the Decision names.
	CodeAdoptNotShown = "ADOPT_NOT_SHOWN"
)

// AdoptJudge decides whether the evidence shows the object an AdoptDecision names, listed under the logical name it names.
type AdoptJudge interface {
	// JudgeAdopt returns nil only when the evidence is the host's own whole list read of the Decision's scope and name, and it lists the
	// object exactly once under that name.
	JudgeAdopt(d *approval.AdoptDecision, evidence []byte) error
}

// AdoptParents is the part of an adoption judge that shows the parents of an object: for each member of the desired state that refers to a
// parent, the provider identifier the host's own read lists for the object at the pinned member.
type AdoptParents interface {
	// ParentsOf judges the evidence as JudgeAdopt does and returns member -> parent identifier; it refuses an object whose parents are not shown.
	ParentsOf(d *approval.AdoptDecision, evidence []byte) (map[string]string, error)
}

// AdoptionLedger is the part of the ledger that holds adoptions.
type AdoptionLedger interface {
	// Adopt records an authorised binding.
	Adopt(ref approvalid.Ref, a approvalledger.Adoption) error
	// Binding returns the object and logical-target keys an ADOPTED approval binds.
	Binding(approvalDigest string) (object, logical string, ok bool)
}

// AdoptInput is one adoption: the AdoptDecision and its Approval, and the evidence of the binding.
type AdoptInput struct {
	DecisionRaw, ApprovalRaw []byte
	// Evidence is the host's own list read; its sha256 must be the evidence_digest of the Decision.
	Evidence []byte
}

// Adopt takes an existing object into management under a logical target. It is an authorised binding assertion, not a write to the
// provider: nothing is sent and no object lock is taken for a write. Four things must hold, none standing for another: the Approval
// verifies (authorization); the Decision is for the pinned create target (operation, binding digest, a pinned scope); the evidence is the
// one the Decision names and the judge finds the object under the logical name in it (proof of the binding); and the ledger holds neither
// a create, an adoption nor an unresolved write on the logical target or the object. That the object's state is the desired state is a
// different statement and is not made here: an object that has drifted can be adopted.
func (c *Controller) Adopt(in AdoptInput) (*approvalid.Ref, error) {
	al, ok := c.cfg.Ledger.(AdoptionLedger)
	if !ok || c.cfg.CreateTarget == nil || c.cfg.AdoptJudge == nil {
		return nil, denyf(StageAuthorization, CodeAdoptNotConfigured, "no create target, adoption ledger or judge is configured: nothing is adopted")
	}
	view, err := c.cfg.View()
	if err != nil {
		return nil, denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyAdopt(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	d, err := approval.ParseAdopt(in.DecisionRaw)
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	ct := c.cfg.CreateTarget
	if d.Operation != ct.Operation || d.BindingDigest != ct.BindingDigest {
		return nil, denyf(StageBinding, CodeTargetMismatch, "the Decision is not for the pinned create target's operation and binding")
	}
	if !inList(ct.Scopes, d.ScopeID) {
		return nil, denyf(StageBinding, CodeScopeMismatch, "scope %q is not one the operator pinned", d.ScopeID)
	}
	sum := sha256.Sum256(in.Evidence)
	if "sha256:"+hex.EncodeToString(sum[:]) != d.EvidenceDigest {
		return nil, denyf(StageResolution, CodeEvidenceMismatch, "the evidence presented is not the evidence the Decision names")
	}
	if err := c.cfg.AdoptJudge.JudgeAdopt(d, in.Evidence); err != nil {
		return nil, denyf(StageResolution, CodeAdoptNotShown, "%v", err)
	}
	parents, err := c.adoptedParents(d, in.Evidence)
	if err != nil {
		return nil, err
	}
	if err := al.Adopt(ref, approvalledger.Adoption{Object: ObjectKey(d.ResourceID), Logical: d.LogicalKey(), EvidenceDigest: d.EvidenceDigest, Realization: c.cfg.Realization, Refs: parents}); err != nil {
		return nil, fromLedger(StageReservation, err)
	}
	return &ref, nil
}

// inList reports whether s is in list.
func inList(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// adoptedParents returns the parent objects of an object being adopted into a kind that has references: each is the one the host's own read
// shows at the pinned member, and each must be held in the ledger by a create or an adoption of the parent's kind. A kind with references
// adopts nothing whose parents are not shown, bound and of the kind: the dependency is registered or the adoption is refused. A kind without
// references has no parents.
func (c *Controller) adoptedParents(d *approval.AdoptDecision, evidence []byte) ([]string, error) {
	if len(c.cfg.References) == 0 {
		return nil, nil
	}
	pj, ok := c.cfg.AdoptJudge.(AdoptParents)
	rl, hasLedger := c.cfg.Ledger.(RefLedger)
	if !ok || !hasLedger || c.cfg.Realization == "" {
		return nil, denyf(StageResolution, CodeAdoptNotShown, "the kind refers to parents, but nothing shows the parents of the object: it is not adopted")
	}
	ids, err := pj.ParentsOf(d, evidence)
	if err != nil {
		return nil, denyf(StageResolution, CodeAdoptNotShown, "%v", err)
	}
	members := make([]string, 0, len(c.cfg.References))
	for m := range c.cfg.References {
		members = append(members, m)
	}
	sort.Strings(members)
	var out []string
	seen := map[string]bool{}
	for _, m := range members {
		id := ids[m]
		if id == "" {
			return nil, denyf(StageResolution, CodeAdoptNotShown, "the read does not show the parent at %q", m)
		}
		obj := ObjectKey(id)
		if !strings.HasPrefix(rl.LogicalOf(obj), c.cfg.References[m]+"|") {
			return nil, denyf(StageBinding, approvalid.CodeReferenceNotBound, "the parent %s shown at %q is not held by a create or an adoption of the parent's kind", id, m)
		}
		if !seen[obj] {
			seen[obj] = true
			out = append(out, obj)
		}
	}
	return out, nil
}
