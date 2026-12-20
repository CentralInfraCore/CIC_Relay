package controlledwrite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/realizationrel"
)

// Refusal codes of the create and resolution paths. They name host rules that no approvalid code covers.
const (
	// CodeCreateNotConfigured refuses a create or a resolution on a controller whose operator pinned no create target.
	CodeCreateNotConfigured = "CREATE_NOT_CONFIGURED"
	// CodeScopeNotAllowed refuses a Decision whose scope is not one the operator pinned for the operation.
	CodeScopeNotAllowed = "SCOPE_NOT_ALLOWED"
	// CodeScopeMismatch refuses a desired state whose scope member is not the scope the Decision names.
	CodeScopeMismatch = "SCOPE_MISMATCH"
	// CodeLogicalTargetMismatch refuses a desired state whose name member is not the logical target the Decision names.
	CodeLogicalTargetMismatch = "LOGICAL_TARGET_MISMATCH"
	// CodeEvidenceUnavailable refuses a resolution on a controller that has no way to judge resolution evidence.
	CodeEvidenceUnavailable = "RESOLUTION_EVIDENCE_UNAVAILABLE"
	// CodeEvidenceMismatch refuses a resolution whose presented evidence is not the evidence its Decision names.
	CodeEvidenceMismatch = "RESOLUTION_EVIDENCE_MISMATCH"
	// CodeEvidenceRejected refuses a resolution whose evidence does not show the outcome its Decision states.
	CodeEvidenceRejected = "RESOLUTION_EVIDENCE_REJECTED"
	// CodeResolutionTargetMismatch refuses a resolution for a target the operator did not pin.
	CodeResolutionTargetMismatch = "RESOLUTION_TARGET_MISMATCH"
)

// StageResolution is the stage of the judgement of resolution evidence and the ledger resolution.
const StageResolution = "resolution"

// CreateTarget is the operator-pinned description of the one create the controller may perform. Nothing in it comes from a
// Decision or a module. A scope in a Decision selects among Scopes; it never adds one.
type CreateTarget struct {
	// Operation is the operation name a CreateDecision must carry.
	Operation string
	// Method is the HTTP method of the create.
	Method string
	// Path is the collection path of the create. It has no resource placeholder: the object does not exist yet.
	Path string
	// BindingDigest is the binding digest a CreateDecision must carry.
	BindingDigest string
	// Scopes are the scopes the create may be made in, and no others.
	Scopes []string
	// ScopePath is the logical path of the desired state whose value must equal the Decision's scope_id.
	ScopePath string
	// NamePath is the logical path of the desired state whose value must equal the Decision's logical_target.
	NamePath string
	// CorrelationPath is the logical path of the desired state at which the host puts the correlation marker, the digest of the Approval, into
	// the body of the create; "" puts none (a create without a marker can never be resolved as taken effect). The path is the host's pin:
	// the desired state may not set it.
	CorrelationPath string
}

// CreateLedger is the part of the ledger the create and resolution paths need on top of Ledger.
type CreateLedger interface {
	Ledger
	// ReserveCreate reserves ref for a create.
	ReserveCreate(ctx context.Context, ref approvalid.Ref) error
	// Resolve closes the uncertainty of ref on the stated outcome and evidence.
	Resolve(ref approvalid.Ref, r approvalledger.Resolution) error
}

// EvidenceJudge decides whether presented evidence shows the outcome a ResolutionDecision states. The controller does not
// know how a provider is read; the judge does, and it runs against the retained evidence bytes and the Decision, not
// against anything the Approval says. A nil judge refuses every resolution.
type EvidenceJudge interface {
	// Judge returns nil only when the evidence shows exactly the outcome and the target of the Decision.
	Judge(d *approval.ResolutionDecision, evidence []byte) error
}

// CreateInput is one create request: the CreateDecision and its Approval, the desired state the Decision refers to, and the
// module's proposed request.
type CreateInput struct {
	DecisionRaw []byte
	ApprovalRaw []byte
	SCSRaw      []byte
	Module      ModuleRequest
}

// CreateInfo is what a create adds to its Outcome beyond the proof record.
type CreateInfo struct {
	// ScopeID and LogicalTarget are the scope and the logical name the create was made for.
	ScopeID, LogicalTarget string
	// AbsenceDigest is the digest of the evidence of absence the Decision names. The host records it, it does not judge it.
	AbsenceDigest string
	// References are the parent references the host resolved from the ledger for this create (none when the kind has none).
	References []ResolvedRef
}

// ExecuteCreate runs the fixed sequence for one create. It is Execute without an object and without an ETag: the
// Approval is verified as a CreateDecision, the Decision's scope must be one the operator pinned and must be the scope the
// desired state names, the logical target must be the name the desired state carries, the host derives the body from the
// desired state alone, and the reservation is a create reservation, so a second create for the same logical target is
// refused while one is in flight, uncertain or has taken effect. A create is never retried.
func (c *Controller) ExecuteCreate(ctx context.Context, in CreateInput) (*Outcome, *CreateInfo, error) {
	ct := c.cfg.CreateTarget
	cl, ok := c.cfg.Ledger.(CreateLedger)
	if ct == nil || !ok {
		return nil, nil, denyf(StageAuthorization, CodeCreateNotConfigured, "no create target is pinned")
	}
	view, err := c.cfg.View()
	if err != nil {
		return nil, nil, denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyCreate(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return nil, nil, fromApproval(StageAuthorization, err)
	}
	dec, err := approval.ParseCreateDecision(in.DecisionRaw)
	if err != nil {
		return nil, nil, fromApproval(StageAuthorization, err)
	}
	if err := c.cfg.Contract.MatchesDecision(dec.MemberContractDigest); err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	if dec.DerivationID != realizationrel.DeriveCreateID {
		return nil, nil, denyf(StageBinding, approvalid.CodeDerivationUnsupported, "derivation_id %q is not the create derivation this relay reproduces (%s)", dec.DerivationID, realizationrel.DeriveCreateID)
	}
	if dec.Operation != ct.Operation || dec.BindingDigest != ct.BindingDigest {
		return nil, nil, denyf(StageBinding, CodeTargetMismatch, "the Decision's operation or binding digest is not the pinned create target")
	}
	allowed := false
	for _, s := range ct.Scopes {
		if s == dec.ScopeID {
			allowed = true
		}
	}
	if !allowed {
		return nil, nil, denyf(StageBinding, CodeScopeNotAllowed, "scope %q is not one of the scopes pinned for %s", dec.ScopeID, ct.Operation)
	}
	scs, err := realizationrel.ParseSCS(in.SCSRaw)
	if err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	scsDigest, err := scs.Digest()
	if err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	if scsDigest != dec.SCSDigest {
		return nil, nil, denyf(StageBinding, approvalid.CodeSCSDigestMismatch, "the Decision names scs_digest %s, the SCS presented is %s", dec.SCSDigest, scsDigest)
	}
	for _, chk := range []struct{ path, want, code, what string }{
		{ct.ScopePath, dec.ScopeID, CodeScopeMismatch, "scope"},
		{ct.NamePath, dec.LogicalTarget, CodeLogicalTargetMismatch, "logical target"},
	} {
		ch, has := scs.Changes[chk.path]
		if v, isStr := ch.To.(string); !has || !ch.HasTo || ch.HasFrom || !isStr || v != chk.want {
			return nil, nil, denyf(StageBinding, chk.code, "the desired state does not add %s with the %s %q the Decision names", chk.path, chk.what, chk.want)
		}
	}
	scs, refs, err := c.ResolveReferences(scs)
	if err != nil {
		return nil, nil, err
	}
	if scs, err = scs.WithCorrelation(ct.CorrelationPath, ref.ApprovalDigest); err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	expected, err := realizationrel.DeriveCreate(c.cfg.Contract, scs)
	if err != nil {
		return nil, nil, fromRealization(StageDerivation, err)
	}
	if err := c.checkCreateEnvelope(in.Module, ct); err != nil {
		return nil, nil, err
	}
	sendable, err := realizationrel.Compare(c.cfg.Contract, expected, in.Module.Body)
	if err != nil {
		return nil, nil, fromRealization(StageEnforcement, err)
	}
	actual, err := realizationrel.CandidatePRRDigest(in.Module.Body)
	if err != nil {
		return nil, nil, fromRealization(StageEnforcement, err)
	}
	if err := realizationrel.CheckEmittedCarried(c.cfg.Contract, sendable.Bytes, scs); err != nil {
		return nil, nil, fromRealization(StageEnforcement, err)
	}
	if err := realizationrel.VerifySent(c.cfg.Contract, expected.CanonicalPRRDigest, sendable.Bytes, sendable.Digests); err != nil {
		return nil, nil, fromRealization(StageEnforcement, err)
	}
	if c.cfg.Sender == nil {
		return nil, nil, denyf(StageReservation, CodeSenderUnavailable, "the runtime has no provider sender; nothing is reserved")
	}
	if len(refs) == 0 {
		err = cl.ReserveCreate(ctx, ref)
	} else {
		err = cl.(RefLedger).ReserveCreateRefs(ctx, ref, Parents(refs), c.cfg.Realization)
	}
	if err != nil {
		return nil, nil, fromLedger(StageReservation, err)
	}
	info := &CreateInfo{ScopeID: dec.ScopeID, LogicalTarget: dec.LogicalTarget, AbsenceDigest: dec.AbsenceDigest, References: refs}
	rec := Record{
		DecisionDigest: ref.DecisionDigest, ApprovalDigest: ref.ApprovalDigest, SCSDigest: scsDigest,
		MemberContractDigest: dec.MemberContractDigest, DerivationID: dec.DerivationID, Measured: c.cfg.Contract.Measured(),
		ExpectedPRRDigest: expected.CanonicalPRRDigest, ActualPRRDigest: actual,
		RequestBodySHA256: sendable.Digests.RequestBodySHA256, SerializerID: sendable.Digests.SerializerID,
		Method: ct.Method, Path: ct.Path, BundleVersion: view.BundleVersion, BundleDigest: view.BundleDigest,
	}
	res, sendErr := c.send(ctx, SendRequest{
		Method: ct.Method, Path: ct.Path, Body: sendable.Bytes, Headers: map[string]string{"content-type": "application/json"},
		Intent: SendIntent{Operation: ct.Operation, ResourceID: dec.LogicalTarget, BindingDigest: ct.BindingDigest,
			ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest},
	})
	if rl, code, digest, ok := refusedBeforeSend(cl, sendErr); ok {
		if err := rl.MarkRefused(ref, code, digest); err != nil {
			return &Outcome{State: StateUncertain, Reason: "the ledger could not record the refusal", Record: rec}, info, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = cl.Head()
		return &Outcome{State: StateRefused, Reason: code, Record: rec}, info, nil
	}
	if reason := uncertainReason(res, sendErr); reason != "" {
		if err := cl.MarkUncertain(ref, reason); err != nil {
			return &Outcome{State: StateUncertain, Reason: reason, Record: rec, Sent: sendable.Bytes}, info, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = cl.Head()
		return &Outcome{State: StateUncertain, Reason: reason, Record: rec, Sent: sendable.Bytes}, info, nil
	}
	rec.Status, rec.ETag, rec.OpcRequestID, rec.InteractionDigest, rec.ResponseDate = res.Status, res.ETag, res.OpcRequestID, res.InteractionDigest, res.Date
	if err := cl.Complete(ref, res.Status, res.ETag, res.OpcRequestID); err != nil {
		return &Outcome{State: StateUncertain, Reason: "the ledger could not record the answer", Record: rec, Sent: sendable.Bytes}, info, fromLedger(StageRecord, err)
	}
	rec.LedgerSeq, rec.LedgerHead = cl.Head()
	return &Outcome{State: StateCompleted, Conflict: res.Status == http.StatusPreconditionFailed, Record: rec, Sent: sendable.Bytes}, info, nil
}

// checkCreateEnvelope compares the module's method, path and headers with the pinned create target. A create has no
// If-Match: a module that proposes one is refused, so the header cannot be used to carry anything.
func (c *Controller) checkCreateEnvelope(m ModuleRequest, ct *CreateTarget) error {
	if m.Method != ct.Method {
		return denyf(StageEnforcement, CodeMethodMismatch, "the module proposes method %q, the pinned create is %q", m.Method, ct.Method)
	}
	if m.Path != ct.Path {
		return denyf(StageEnforcement, CodePathMismatch, "the module proposes path %q, the pinned create path is %q", m.Path, ct.Path)
	}
	for k, v := range m.Headers {
		lk := strings.ToLower(k)
		if lk != "content-type" {
			return denyf(StageEnforcement, CodeHeaderForbidden, "header %q is not allowed on a create", lk)
		}
		if v != "application/json" {
			return denyf(StageEnforcement, CodeHeaderForbidden, "content-type must be application/json")
		}
	}
	return nil
}

// ResolveInput is one resolution request: the ResolutionDecision and its Approval, and the evidence the Decision names.
type ResolveInput struct {
	DecisionRaw []byte
	ApprovalRaw []byte
	// Evidence is the retained evidence; its sha256 must be the evidence_digest of the Decision.
	Evidence []byte
}

// Resolve closes the uncertainty of one earlier write. Three things must hold, and none stands in for another: the Approval
// verifies for the ResolutionDecision (authorization); the evidence presented is the evidence the Decision names; and the
// controller's judge finds that this evidence shows the outcome and the target the Decision states (proof). Only then does
// the ledger record the resolution. The earlier Approval stays consumed, the resolver Approval is consumed, and nothing is
// sent: a resolution is a record, not a write.
func (c *Controller) Resolve(in ResolveInput) error {
	cl, ok := c.cfg.Ledger.(CreateLedger)
	if !ok {
		return denyf(StageAuthorization, CodeCreateNotConfigured, "the ledger cannot resolve")
	}
	view, err := c.cfg.View()
	if err != nil {
		return denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	resolver, err := approval.VerifyResolution(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	dec, err := approval.ParseResolutionDecision(in.DecisionRaw)
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	if !c.pinnedTarget(dec.Target) {
		return denyf(StageBinding, CodeResolutionTargetMismatch, "the target %q is not one the operator pinned", dec.Target)
	}
	judge := c.cfg.Judge
	switch {
	case c.isDeleteTarget(dec.Target):
		judge = c.cfg.DeleteJudge
	case c.isCreateTarget(dec.Target):
		// an effected create is shown by the marker (Judge); a refused one by the host's own record of the request
		if dec.Outcome == approvalledger.OutcomeNotEffected && c.cfg.CreateRequestJudge != nil {
			judge = c.cfg.CreateRequestJudge
		}
	default:
		judge = c.cfg.UpdateRequestJudge
	}
	if judge == nil {
		return denyf(StageResolution, CodeEvidenceUnavailable, "the controller has no judge for resolution evidence")
	}
	sum := sha256.Sum256(in.Evidence)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != dec.EvidenceDigest {
		return denyf(StageResolution, CodeEvidenceMismatch, "the Decision names evidence %s, the evidence presented is %s", dec.EvidenceDigest, got)
	}
	if err := judge.Judge(dec, in.Evidence); err != nil {
		return denyf(StageResolution, CodeEvidenceRejected, "%v", err)
	}
	uncertain := approvalid.Ref{ApprovalDigest: dec.UncertainApprovalDigest, DecisionDigest: dec.UncertainDecisionDigest, Target: dec.Target}
	if err := cl.Resolve(uncertain, approvalledger.Resolution{Outcome: dec.Outcome, EvidenceDigest: dec.EvidenceDigest,
		ResolutionDigest: resolver.DecisionDigest, ResolverApprovalDigest: resolver.ApprovalDigest}); err != nil {
		return fromLedger(StageResolution, err)
	}
	return nil
}

// pinnedTarget reports whether target is a target of an operation the operator pinned: the update operation with any
// resource, or the create operation in one of its pinned scopes.
func (c *Controller) pinnedTarget(target string) bool {
	if strings.HasPrefix(target, c.cfg.Target.Operation+"|") {
		return true
	}
	ct := c.cfg.CreateTarget
	if ct == nil {
		return false
	}
	for _, s := range ct.Scopes {
		if strings.HasPrefix(target, fmt.Sprintf("%s|create@%s/", ct.Operation, s)) {
			return true
		}
		if dt := c.cfg.DeleteTarget; dt != nil && strings.HasPrefix(target, fmt.Sprintf("%s|delete@%s/", dt.Operation, s)) {
			return true
		}
	}
	return false
}

// isCreateTarget reports whether target is the ledger target of a create of the pinned create operation.
func (c *Controller) isCreateTarget(target string) bool {
	ct := c.cfg.CreateTarget
	return ct != nil && strings.HasPrefix(target, ct.Operation+"|create@")
}

// isDeleteTarget reports whether target is the ledger target of a delete of the pinned delete operation.
func (c *Controller) isDeleteTarget(target string) bool {
	dt := c.cfg.DeleteTarget
	return dt != nil && strings.HasPrefix(target, dt.Operation+"|delete@")
}
