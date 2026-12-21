package controlledwrite

import (
	"crypto/sha256"
	"encoding/hex"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/realizationrel"
)

// The refusals of closing an accepted update.
const (
	// CodeUpdateNotConfigured: the controller has nothing to close an update with (no ledger release, no judge of the state after it).
	CodeUpdateNotConfigured = "UPDATE_CLOSE_NOT_CONFIGURED"
	// CodeUpdateStateNotShown: the evidence does not show the state the update's Decision asked for.
	CodeUpdateStateNotShown = "UPDATE_STATE_NOT_SHOWN"
)

// UpdateStateJudge decides whether the evidence shows the state after an update that the update's Decision asked for.
type UpdateStateJudge interface {
	// JudgeUpdateState returns nil only when the evidence shows, for the update the Decision names, the state its change set asks for.
	JudgeUpdateState(d *approval.Decision, updateApproval string, scs *realizationrel.SCS, evidence []byte) error
}

// ReleaseLedger is the part of the ledger that ends the lock of an accepted write.
type ReleaseLedger interface {
	// Release closes an accepted write on a verified closing.
	Release(ref approvalid.Ref, c approvalledger.Closing) error
}

// CloseUpdateInput is one closing of an accepted update: the UpdateCloseDecision and its Approval, the update's Decision and change set,
// and the evidence of the state after it.
type CloseUpdateInput struct {
	DecisionRaw, ApprovalRaw []byte
	// UpdateDecisionRaw and SCSRaw are the Decision of the update that is closed and the change set it names.
	UpdateDecisionRaw, SCSRaw []byte
	// Evidence is the retained evidence of the state after the update; its sha256 must be the evidence_digest of the closing.
	Evidence []byte
}

// CloseUpdate releases the object of one accepted update whose uncertainty a resolution closed. Three things must hold, and none stands in
// for another: the Approval verifies for the closing (authorization); the Decision, the change set and the evidence are the ones the
// closing names; and the judge finds that the evidence shows the state the update's Decision asked for (proof). Only then does the ledger
// record the release; nothing is sent. The acceptance of the request and the resolution said less: the object stays held until now.
func (c *Controller) CloseUpdate(in CloseUpdateInput) error {
	rl, ok := c.cfg.Ledger.(ReleaseLedger)
	if !ok || c.cfg.UpdateStateJudge == nil {
		return denyf(StageAuthorization, CodeUpdateNotConfigured, "no judge of the state after an update is configured: nothing is released")
	}
	view, err := c.cfg.View()
	if err != nil {
		return denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyUpdateClose(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	cd, err := approval.ParseUpdateClose(in.DecisionRaw)
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	ud, err := approval.ParseDecision(in.UpdateDecisionRaw)
	if err != nil {
		return fromApproval(StageBinding, err)
	}
	udig, err := ud.Digest()
	if err != nil || udig != cd.UpdateDecisionDigest || ud.TargetString() != cd.Target {
		return denyf(StageBinding, CodeTargetMismatch, "the closing does not name the Decision presented")
	}
	if ud.Target.Operation != c.cfg.Target.Operation {
		return denyf(StageBinding, CodeTargetMismatch, "the Decision is not of the pinned update operation")
	}
	scs, err := realizationrel.ParseSCS(in.SCSRaw)
	if err != nil {
		return fromRealization(StageBinding, err)
	}
	sd, err := scs.Digest()
	if err != nil || sd != ud.SCSDigest {
		return denyf(StageBinding, approvalid.CodeSCSDigestMismatch, "the change set presented is not the one the update's Decision names")
	}
	sum := sha256.Sum256(in.Evidence)
	if "sha256:"+hex.EncodeToString(sum[:]) != cd.EvidenceDigest {
		return denyf(StageResolution, CodeEvidenceMismatch, "the evidence presented is not the evidence the closing names")
	}
	if err := c.cfg.UpdateStateJudge.JudgeUpdateState(ud, cd.UpdateApprovalDigest, scs, in.Evidence); err != nil {
		return denyf(StageResolution, CodeUpdateStateNotShown, "%v", err)
	}
	if err := rl.Release(approvalid.Ref{ApprovalDigest: cd.UpdateApprovalDigest, DecisionDigest: cd.UpdateDecisionDigest, Target: cd.Target},
		approvalledger.Closing{EvidenceDigest: cd.EvidenceDigest, ClosingDigest: ref.DecisionDigest, ClosingApprovalDigest: ref.ApprovalDigest}); err != nil {
		return fromLedger(StageRecord, err)
	}
	return nil
}
