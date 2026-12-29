// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package controlledwrite

import (
	"crypto/sha256"
	"encoding/hex"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
)

// The refusals of an ending.
const (
	// CodeEndNotConfigured: the controller has nothing to end a binding with (no create target, no ledger that ends bindings, no judge).
	CodeEndNotConfigured = "END_NOT_CONFIGURED"
	// CodeEndNotShown: the evidence does not show that the object the binding holds was listed and is gone.
	CodeEndNotShown = "END_NOT_SHOWN"
	// CodeBindingMismatch: the Decision names an adoption or create that is not on the ledger as holding a binding, or names another object,
	// logical target or Decision than the binding holds.
	CodeBindingMismatch = "BINDING_MISMATCH"
)

// ExternalAbsenceJudge decides whether the evidence of an ending shows the object gone.
type ExternalAbsenceJudge interface {
	// JudgeExternalAbsence returns nil only when the evidence is the host's own whole listings of the Decision's scope and name that listed
	// the Decision's object and, later, show it gone, as many times as the Decision asks for.
	JudgeExternalAbsence(d *approval.ExternalAbsenceDecision, evidence []byte) error
}

// EndingLedger is the part of the ledger that ends bindings.
type EndingLedger interface {
	// End records the ending of a binding, consuming the Approval of the ending.
	End(ref approvalid.Ref, g approvalledger.Ending) error
	// BindingOf returns the approval, the object key and the logical-target key of the binding an adoption or a bound create holds.
	BindingOf(approvalDigest string) (ref approvalid.Ref, object, logical string, ok bool)
}

// EndInput is one ending: the ExternalAbsenceDecision and its Approval, and the evidence of the absence.
type EndInput struct {
	DecisionRaw, ApprovalRaw []byte
	// Evidence is the host's own reads; its sha256 must be the evidence_digest of the Decision.
	Evidence []byte
}

// EndBinding ends the binding of an adoption, or of a create bound to its object, whose object was removed outside the relay. It is an
// authorised state transition, not a delete: nothing is sent, no delete Decision, request or acceptance stands behind it, and the writes
// the provider has seen are not counted among its effects. Five things must hold, none standing for another: the Approval verifies
// (authorization); the Decision is for the pinned create target and a pinned scope; the binding it names is the one the ledger holds,
// for this object under this logical target and this Decision (never the caller's claim); the evidence is the one the Decision names and
// the judge finds the object listed and later gone in it; and the ledger holds nothing running, unresolved or open on the binding, and no
// dependent that still holds its own target. Nothing else frees the logical target of an object the relay did not delete.
func (c *Controller) EndBinding(in EndInput) (*approvalid.Ref, error) {
	el, ok := c.cfg.Ledger.(EndingLedger)
	if !ok || c.cfg.CreateTarget == nil || c.cfg.ExternalAbsenceJudge == nil {
		return nil, denyf(StageAuthorization, CodeEndNotConfigured, "no create target, ending ledger or judge is configured: nothing is ended")
	}
	view, err := c.cfg.View()
	if err != nil {
		return nil, denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyExternalAbsence(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	d, err := approval.ParseExternalAbsence(in.DecisionRaw)
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	ct := c.cfg.CreateTarget
	if d.Operation != ct.Operation {
		return nil, denyf(StageBinding, CodeTargetMismatch, "the Decision is not for the pinned create target's operation")
	}
	if !inList(ct.Scopes, d.ScopeID) {
		return nil, denyf(StageBinding, CodeScopeMismatch, "scope %q is not one the operator pinned", d.ScopeID)
	}
	held, object, logical, ok := el.BindingOf(d.BindingApprovalDigest)
	if !ok {
		return nil, denyf(StageBinding, CodeBindingMismatch, "the ledger holds no adoption or bound create under the approval the Decision names")
	}
	if held.DecisionDigest != d.BindingDecisionDigest || object != ObjectKey(d.ResourceID) || logical != d.LogicalKey() {
		return nil, denyf(StageBinding, CodeBindingMismatch, "the binding the ledger holds is not for the object, logical target and Decision the Decision names")
	}
	sum := sha256.Sum256(in.Evidence)
	if "sha256:"+hex.EncodeToString(sum[:]) != d.EvidenceDigest {
		return nil, denyf(StageResolution, CodeEvidenceMismatch, "the evidence presented is not the evidence the Decision names")
	}
	if err := c.cfg.ExternalAbsenceJudge.JudgeExternalAbsence(d, in.Evidence); err != nil {
		return nil, denyf(StageResolution, CodeEndNotShown, "%v", err)
	}
	if err := el.End(ref, approvalledger.Ending{Binding: d.BindingApprovalDigest, EvidenceDigest: d.EvidenceDigest}); err != nil {
		return nil, fromLedger(StageReservation, err)
	}
	return &ref, nil
}
