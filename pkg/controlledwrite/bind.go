package controlledwrite

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
)

// The refusals of a binding of a create's object.
const (
	// CodeBindNotConfigured: the controller has nothing to bind with (no create target, no ledger that holds bindings, no judge).
	CodeBindNotConfigured = "BIND_NOT_CONFIGURED"
	// CodeBindNotShown: the evidence does not show the object the create made.
	CodeBindNotShown = "BIND_NOT_SHOWN"
	// CodeCreateNotBindable: the create did not take effect, or its object is already bound.
	CodeCreateNotBindable = "CREATE_NOT_BINDABLE"
)

// BindJudge decides which object a create made from the host's own list read.
type BindJudge interface {
	// JudgeBind returns the resource id of the object that carries the marker of the create of approvalDigest (target is its ledger target),
	// and nil only when the evidence is the host's own whole list read of the create's scope that shows exactly one such object.
	JudgeBind(target, approvalDigest string, evidence []byte) (string, error)
}

// BindingLedger is the part of the ledger that holds the identity of a create's object.
type BindingLedger interface {
	// CreateRef returns the reference of a create that took effect and is not bound.
	CreateRef(approvalDigest string) (approvalid.Ref, bool)
	// BindCreated records the object of a create, once.
	BindCreated(approvalDigest string, b approvalledger.Binding) error
}

// BindInput is one binding of a create's object: the create, and the host's own read that shows its object.
type BindInput struct {
	// CreateApprovalDigest is the Approval of the create (normal, or UNCERTAIN and resolved as effected).
	CreateApprovalDigest string
	// Evidence is the host's own list read, as the observe route answered it.
	Evidence []byte
}

// BindCreated records which object a create made. It is not a write and needs no Approval: nothing is authorised, a fact is recorded, and the
// fact comes from the host's own read of the provider, not from the caller. The create must have taken effect and hold its logical target
// (COMPLETED, or RESOLVED as effected: the same invariant either way); the judge must find exactly one object carrying the create's marker;
// the ledger must not hold the object under a running, unresolved, accepted or bound state. Whatever the caller says about the identity is
// not read: a missing or uncertain identity leaves the create unbound and the answer says so.
func (c *Controller) BindCreated(in BindInput) (object string, err error) {
	bl, ok := c.cfg.Ledger.(BindingLedger)
	if !ok || c.cfg.CreateTarget == nil || c.cfg.BindJudge == nil {
		return "", denyf(StageAuthorization, CodeBindNotConfigured, "no create target, binding ledger or judge is configured: nothing is bound")
	}
	if !approvalid.ValidDigest(in.CreateApprovalDigest) {
		return "", denyf(StageBinding, CodeCreateNotBindable, "the create's approval digest is malformed")
	}
	ref, ok := bl.CreateRef(in.CreateApprovalDigest)
	if !ok {
		return "", denyf(StageBinding, CodeCreateNotBindable, "the ledger holds no create of this approval that took effect and is not bound")
	}
	id, jerr := c.cfg.BindJudge.JudgeBind(ref.Target, ref.ApprovalDigest, in.Evidence)
	if jerr != nil {
		return "", denyf(StageResolution, CodeBindNotShown, "%v", jerr)
	}
	if id == "" || len(id) > 256 || strings.ContainsAny(id, "|/ ") {
		return "", denyf(StageResolution, CodeBindNotShown, "the judge named no usable resource id")
	}
	sum := sha256.Sum256(in.Evidence)
	if err := bl.BindCreated(ref.ApprovalDigest, approvalledger.Binding{Object: ObjectKey(id), EvidenceDigest: "sha256:" + hex.EncodeToString(sum[:]), Realization: c.cfg.Realization}); err != nil {
		return "", fromLedger(StageReservation, err)
	}
	return ObjectKey(id), nil
}
