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

// StateRequested marks a delete the provider accepted. It is not the end of the object: the logical target stays occupied until the
// absence is closed.
const StateRequested = approvalledger.StateRequested

// Refusal codes of the delete path.
const (
	// CodeDeleteNotConfigured refuses a delete when no delete target is pinned.
	CodeDeleteNotConfigured = "DELETE_NOT_CONFIGURED"
	// CodeBindingNotProven refuses a delete whose object is not shown to be the realization of the logical target.
	CodeBindingNotProven = "BINDING_NOT_PROVEN"
	// CodeEffectsMismatch refuses a delete whose declared life-cycle effects are not exactly those the operator pinned for the kind.
	CodeEffectsMismatch = "DECLARED_EFFECTS_MISMATCH"
	// CodeDependentsPresent refuses a delete of an object on which independently managed objects depend: no cascade is authorised.
	CodeDependentsPresent = "DEPENDENTS_PRESENT"
	// CodeDependentsNotProven refuses a delete of an object whose provider-side dependents are not shown: no evidence, evidence that is
	// not the host's own whole, bound, unambiguous read, or evidence the observed state does not bind. It is never read as "none".
	CodeDependentsNotProven = "DEPENDENTS_NOT_PROVEN"
	// CodeDependentsCallerSupplied refuses an observed state that carries a dependents list of its own: the list is the host's read.
	CodeDependentsCallerSupplied = "DEPENDENTS_CALLER_SUPPLIED"
	// CodeBodyForbidden refuses a module request that carries a body on a delete.
	CodeBodyForbidden = "REQUEST_BODY_FORBIDDEN"
	// CodeAbsenceNotShown refuses a closing whose evidence does not show the absence the Decision asks for.
	CodeAbsenceNotShown = "ABSENCE_NOT_SHOWN"
)

// DeleteTarget is the operator-pinned description of the one delete the controller may perform. Nothing in it comes from a Decision
// or a module.
type DeleteTarget struct {
	// Operation, Method, PathTemplate and BindingDigest are the pinned delete, as for an update; Method is DELETE.
	Operation, Method, PathTemplate, BindingDigest string
	// Effects are the provider-side effects on other objects that the provider's contract declares for the delete of this kind (the
	// implicit life-cycle of the object): a Decision must declare exactly these. Sorted, unique; empty for a kind with none.
	Effects []string
	// AbsenceOperation is the pinned read whose observations can close the delete, and MinObservations the least number a Decision may ask for.
	AbsenceOperation string
	MinObservations  uint64
	// AcceptedStatuses are the provider's answers that mean it took the delete request, and RefusedStatuses the answers that mean it
	// definitely did not: the semantics of THIS provider operation, pinned by the operator from its contract. No other status decides
	// anything, whatever its class: the delete stays UNCERTAIN. Both are required, sorted, unique and disjoint.
	AcceptedStatuses, RefusedStatuses []int
	// DependentsPath is the logical path of the observed state that lists the objects that depend on this one; a non-empty value there
	// refuses the delete (no cascade over objects that are managed on their own). "" pins none. It is the list of the CALLER: when
	// DependentsDigestPath is pinned it must not be present in the observed state at all.
	DependentsPath string
	// DependentsDigestPath is the logical path of the observed state that carries the digest of the host's own dependents read (the
	// evidence of DeleteInput.DependentsEvidence). When it is pinned the delete needs that evidence: a Decision digests the observed
	// state and so binds the evidence, a missing, partial or foreign read refuses the delete, and the controller needs a
	// DependentsJudge and a ledger that can say what it records as dependent. "" pins none: the older, weaker check of DependentsPath.
	DependentsDigestPath string
}

// DependentsJudge decides what a dependents read shows: the identifiers of the objects that depend, sorted, from evidence that is the
// host's own whole, bound and unambiguous read; every other outcome is an error and never an empty list.
type DependentsJudge interface {
	// Judge returns the dependents the evidence shows for the parent in the scope, or an error when the evidence shows nothing.
	Judge(scope, parent string, evidence []byte) ([]string, error)
}

// DependentsLedger is the read-only part of the ledger the dependents comparison needs.
type DependentsLedger interface {
	// DependentsOf returns what the ledger records as depending on the object; it changes nothing.
	DependentsOf(object string) []approvalledger.Dependent
}

// DependentsObservation is what the controller states about the dependents of an object at the moment of the read: the evidence it
// judged, the position of the ledger then, what the provider showed and what the ledger recorded. Dependent-free here means free at
// this observation; a change of the provider after it is not excluded (the conditional DELETE and the provider's own refusal are
// the only remaining guard).
type DependentsObservation struct {
	EvidenceDigest string `json:"evidence_digest"`
	LedgerSeq      uint64 `json:"ledger_seq"`
	LedgerHead     string `json:"ledger_head"`
	// ProviderDependents are the identifiers the provider showed, LedgerDependents the objects the ledger records.
	ProviderDependents []string `json:"provider_dependents"`
	LedgerDependents   []string `json:"ledger_dependents"`
	// ProviderOnly are provider dependents the ledger does not know (external drift, or objects the CIC does not manage); LedgerOnly
	// are objects the ledger records that the provider did not show.
	ProviderOnly []string `json:"provider_only"`
	LedgerOnly   []string `json:"ledger_only"`
	// UnboundLedger counts ledger dependents whose object is not yet shown (they cannot be compared by identifier).
	UnboundLedger int `json:"unbound_ledger"`
}

// Accepts reports whether status is one the operator pinned as the provider's acceptance of the delete.
func (d *DeleteTarget) Accepts(status int) bool { return containsInt(d.AcceptedStatuses, status) }

// Refuses reports whether status is one the operator pinned as the provider's definite refusal of the delete.
func (d *DeleteTarget) Refuses(status int) bool { return containsInt(d.RefusedStatuses, status) }

// containsInt reports whether list holds n.
func containsInt(list []int, n int) bool {
	for _, e := range list {
		if e == n {
			return true
		}
	}
	return false
}

// validStatusPins reports whether the two lists are non-empty, sorted, unique, within 100..599, and disjoint.
// ValidStatusPins reports whether the accepted and refused answers of an operation are usable pins: non-empty, sorted, unique statuses
// in 100..599, and no status in both.
func ValidStatusPins(accepted, refused []int) bool { return validStatusPins(accepted, refused) }

// validStatusPins is ValidStatusPins.
func validStatusPins(accepted, refused []int) bool {
	for _, l := range [][]int{accepted, refused} {
		if len(l) == 0 {
			return false
		}
		for i, n := range l {
			if n < 100 || n > 599 || (i > 0 && l[i-1] >= n) {
				return false
			}
		}
	}
	for _, n := range accepted {
		if containsInt(refused, n) {
			return false
		}
	}
	return true
}

// DeleteLedger is the part of the ledger the delete path needs on top of CreateLedger.
type DeleteLedger interface {
	CreateLedger
	// ReserveDelete reserves ref for a delete.
	ReserveDelete(ctx context.Context, ref approvalid.Ref, d approvalledger.Deletion) error
	// Request records that the provider accepted the delete.
	Request(ref approvalid.Ref, status int, etag, opcRequestID string) error
	// Release closes an accepted delete on a verified absence.
	Release(ref approvalid.Ref, c approvalledger.Closing) error
}

// AbsenceJudge decides whether the evidence shows the absence a closing states, for the delete an Approval authorised.
type AbsenceJudge interface {
	// JudgeAbsence returns nil only when the evidence shows the absence the Decisions state.
	JudgeAbsence(d *approval.DeleteDecision, deleteApproval string, c *approval.AbsenceCloseDecision, evidence []byte) error
}

// DeleteInput is one delete request: the DeleteDecision and its Approval, the observed state the Decision digests, and the module's
// proposed request.
type DeleteInput struct {
	DecisionRaw []byte
	ApprovalRaw []byte
	ObservedRaw []byte
	// DependentsEvidence is the evidence of the host's own read of the dependents of the object (see DependentsJudge); required when the
	// delete target pins DependentsDigestPath, ignored otherwise.
	DependentsEvidence []byte
	Module             ModuleRequest
}

// DeleteInfo is what a delete adds to its Outcome.
type DeleteInfo struct {
	ScopeID, LogicalTarget, ResourceID string
	BindingOrigin, BindingEvidence     string
	AbsenceOperation                   string
	MinObservations                    uint64
	// Dependents is the observation of the dependents, when the delete target pins one; it is also returned with a refusal.
	Dependents *DependentsObservation `json:"dependents,omitempty"`
}

// logicalKey is the ledger key of the logical target of a create: the target string of the create that occupies it.
func (c *Controller) logicalKey(scope, logical string) string {
	return c.cfg.CreateTarget.Operation + "|create@" + scope + "/" + logical
}

// lookup reads a logical path of an observed projection.
func lookup(observed map[string]any, path string) (any, bool) {
	v, ok := observed[path]
	return v, ok
}

// ExecuteDelete runs the fixed sequence for one delete: the Approval is verified as a DeleteDecision, the Decision is bound to the
// pinned delete target, to the operator's scope and to the observed state it digests, the object is shown to be the realization of the
// logical target (by the create's marker, or by the operator's adoption table), nothing independently managed depends on it, the
// module's request is compared with the one the host derives (a DELETE on the object, conditional on the Decision's etag, with no
// body), and the reservation takes the object and the logical target. A delete is never retried, and the provider's acceptance is
// REQUESTED, not an end: the logical target stays occupied until Close.
func (c *Controller) ExecuteDelete(ctx context.Context, in DeleteInput) (*Outcome, *DeleteInfo, error) {
	dt, ct := c.cfg.DeleteTarget, c.cfg.CreateTarget
	dl, ok := c.cfg.Ledger.(DeleteLedger)
	if dt == nil || ct == nil || !ok {
		return nil, nil, denyf(StageAuthorization, CodeDeleteNotConfigured, "no delete target is pinned")
	}
	view, err := c.cfg.View()
	if err != nil {
		return nil, nil, denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyDelete(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return nil, nil, fromApproval(StageAuthorization, err)
	}
	dec, err := approval.ParseDeleteDecision(in.DecisionRaw)
	if err != nil {
		return nil, nil, fromApproval(StageAuthorization, err)
	}
	if err := c.cfg.Contract.MatchesDecision(dec.MemberContractDigest); err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	if dec.DerivationID != realizationrel.DeriveDeleteID {
		return nil, nil, denyf(StageBinding, approvalid.CodeDerivationUnsupported, "derivation_id %q is not the delete derivation this relay reproduces (%s)", dec.DerivationID, realizationrel.DeriveDeleteID)
	}
	if dec.Target.Operation != dt.Operation || dec.Target.BindingDigest != dt.BindingDigest {
		return nil, nil, denyf(StageBinding, CodeTargetMismatch, "the Decision's operation or binding digest is not the pinned delete target")
	}
	allowed := false
	for _, s := range ct.Scopes {
		allowed = allowed || s == dec.ScopeID
	}
	if !allowed {
		return nil, nil, denyf(StageBinding, CodeScopeNotAllowed, "scope %q is not one of the scopes pinned for %s", dec.ScopeID, ct.Operation)
	}
	if strings.Join(dec.DeclaredEffects, ",") != strings.Join(dt.Effects, ",") {
		return nil, nil, denyf(StageBinding, CodeEffectsMismatch, "the Decision declares the effects %v, the provider's contract pins %v for this delete", dec.DeclaredEffects, dt.Effects)
	}
	if dec.AbsenceOperation != dt.AbsenceOperation || dec.MinObservations < dt.MinObservations {
		return nil, nil, denyf(StageBinding, CodeTargetMismatch, "the Decision's absence read or its number of observations is not what the operator pinned")
	}
	observed, err := realizationrel.ParseObserved(in.ObservedRaw)
	if err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	observeDigest, err := realizationrel.ObservedDigest(observed)
	if err != nil {
		return nil, nil, fromRealization(StageBinding, err)
	}
	if observeDigest != dec.ObserveDigest {
		return nil, nil, denyf(StageBinding, approvalid.CodeObserveDigestUnbound, "the Decision names observe_digest %s, the observed state presented is %s", dec.ObserveDigest, observeDigest)
	}
	// the object is the realization of the logical target the Decision names
	for _, chk := range []struct{ path, want, code string }{{ct.ScopePath, dec.ScopeID, CodeScopeMismatch}, {ct.NamePath, dec.LogicalTarget, CodeLogicalTargetMismatch}} {
		if v, has := lookup(observed, chk.path); !has || v != chk.want {
			return nil, nil, denyf(StageBinding, chk.code, "the observed state does not show %s = %q", chk.path, chk.want)
		}
	}
	creator := ""
	switch dec.BindingOrigin {
	case approval.OriginCreate:
		if v, has := lookup(observed, ct.CorrelationPath); ct.CorrelationPath == "" || !has || v != dec.BindingEvidence {
			return nil, nil, denyf(StageBinding, CodeBindingNotProven, "the observed object does not carry the marker of the create %s the Decision names", dec.BindingEvidence)
		}
		creator = dec.BindingEvidence
	case approval.OriginAdopted:
		// the binding is the ADOPTED entry of the ledger the evidence names: it occupies this logical target and binds this very object
		al, ok := c.cfg.Ledger.(AdoptionLedger)
		if !ok {
			return nil, nil, denyf(StageBinding, CodeBindingNotProven, "the ledger holds no adoptions: the binding is not proven")
		}
		if obj, logical, found := al.Binding(dec.BindingEvidence); !found || obj != ObjectKey(dec.Target.ResourceID) || logical != c.logicalKey(dec.ScopeID, dec.LogicalTarget) {
			return nil, nil, denyf(StageBinding, CodeBindingNotProven, "the ledger holds no adoption %s of this object under this logical target", dec.BindingEvidence)
		}
		creator = dec.BindingEvidence
	}
	var dependents *DependentsObservation
	if dt.DependentsDigestPath != "" {
		var derr error
		if dependents, derr = c.checkDependents(dt, dl, dec.ScopeID, dec.Target.ResourceID, observed, in.DependentsEvidence); derr != nil {
			return nil, &DeleteInfo{ScopeID: dec.ScopeID, LogicalTarget: dec.LogicalTarget, ResourceID: dec.Target.ResourceID, Dependents: dependents}, derr
		}
	} else if dt.DependentsPath != "" {
		if v, has := lookup(observed, dt.DependentsPath); has && v != nil {
			if l, isList := v.([]any); !isList || len(l) > 0 {
				return nil, nil, denyf(StageBinding, CodeDependentsPresent, "the object has dependents that are managed on their own: a delete does not cascade")
			}
		}
	}
	path := strings.Replace(dt.PathTemplate, ResourcePlaceholder, dec.Target.ResourceID, 1)
	if err := c.checkDeleteEnvelope(in.Module, dt, path, dec.ETag); err != nil {
		return nil, nil, err
	}
	if c.cfg.Sender == nil {
		return nil, nil, denyf(StageReservation, CodeSenderUnavailable, "the runtime has no provider sender; nothing is reserved")
	}
	if err := dl.ReserveDelete(ctx, ref, approvalledger.Deletion{Object: ObjectKey(dec.Target.ResourceID), Logical: c.logicalKey(dec.ScopeID, dec.LogicalTarget), Creator: creator}); err != nil {
		return nil, nil, fromLedger(StageReservation, err)
	}
	info := &DeleteInfo{ScopeID: dec.ScopeID, LogicalTarget: dec.LogicalTarget, ResourceID: dec.Target.ResourceID, BindingOrigin: dec.BindingOrigin,
		BindingEvidence: dec.BindingEvidence, AbsenceOperation: dec.AbsenceOperation, MinObservations: dec.MinObservations, Dependents: dependents}
	rec := Record{
		DecisionDigest: ref.DecisionDigest, ApprovalDigest: ref.ApprovalDigest, ObserveDigest: observeDigest, MemberContractDigest: dec.MemberContractDigest,
		DerivationID: dec.DerivationID, Measured: c.cfg.Contract.Measured(), Method: dt.Method, Path: path, IfMatch: dec.ETag,
		BundleVersion: view.BundleVersion, BundleDigest: view.BundleDigest,
	}
	res, sendErr := c.send(ctx, SendRequest{
		Method: dt.Method, Path: path, Headers: map[string]string{"if-match": dec.ETag},
		Intent: SendIntent{Operation: dt.Operation, ResourceID: dec.Target.ResourceID, BindingDigest: dt.BindingDigest, ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest},
	})
	if rl, code, digest, ok := refusedBeforeSend(dl, sendErr); ok {
		if err := rl.MarkRefused(ref, code, digest); err != nil {
			return &Outcome{State: StateUncertain, Reason: "the ledger could not record the refusal", Record: rec}, info, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = dl.Head()
		return &Outcome{State: StateRefused, Reason: code, Record: rec}, info, nil
	}
	if reason := uncertainReason(res, sendErr); reason != "" {
		if err := dl.MarkUncertain(ref, reason); err != nil {
			return &Outcome{State: StateUncertain, Reason: reason, Record: rec}, info, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = dl.Head()
		return &Outcome{State: StateUncertain, Reason: reason, Record: rec}, info, nil
	}
	rec.Status, rec.ETag, rec.OpcRequestID, rec.InteractionDigest, rec.ResponseDate = res.Status, res.ETag, res.OpcRequestID, res.InteractionDigest, res.Date
	var state string
	switch {
	case dt.Accepts(res.Status):
		state, err = StateRequested, dl.Request(ref, res.Status, res.ETag, res.OpcRequestID)
	case dt.Refuses(res.Status):
		state, err = StateCompleted, dl.Complete(ref, res.Status, res.ETag, res.OpcRequestID)
	default:
		reason := fmt.Sprintf("the provider answered %d: neither an acceptance nor a refusal pinned for the operation %s", res.Status, dt.Operation)
		if err := dl.MarkUncertain(ref, reason); err != nil {
			return &Outcome{State: StateUncertain, Reason: reason, Record: rec}, info, fromLedger(StageRecord, err)
		}
		rec.Status, rec.ETag, rec.OpcRequestID, rec.InteractionDigest, rec.ResponseDate = res.Status, res.ETag, res.OpcRequestID, res.InteractionDigest, res.Date
		rec.LedgerSeq, rec.LedgerHead = dl.Head()
		return &Outcome{State: StateUncertain, Reason: reason, Record: rec}, info, nil
	}
	if err != nil {
		return &Outcome{State: StateUncertain, Reason: "the ledger could not record the answer", Record: rec}, info, fromLedger(StageRecord, err)
	}
	rec.LedgerSeq, rec.LedgerHead = dl.Head()
	return &Outcome{State: state, Conflict: res.Status == http.StatusPreconditionFailed, Record: rec}, info, nil
}

// checkDeleteEnvelope compares the module's method, path, headers and body with the pinned delete and the Decision's etag.
func (c *Controller) checkDeleteEnvelope(m ModuleRequest, dt *DeleteTarget, path, etag string) error {
	if m.Method != dt.Method {
		return denyf(StageEnforcement, CodeMethodMismatch, "the module proposes method %q, the pinned delete is %q", m.Method, dt.Method)
	}
	if m.Path != path {
		return denyf(StageEnforcement, CodePathMismatch, "the module proposes path %q, the pinned target resolves to %q", m.Path, path)
	}
	if len(m.Body) != 0 {
		return denyf(StageEnforcement, CodeBodyForbidden, "a delete carries no body")
	}
	seen := false
	for k, v := range m.Headers {
		lk := strings.ToLower(k)
		if lk != "if-match" {
			return denyf(StageEnforcement, CodeHeaderForbidden, "header %q is not allowed on a delete", lk)
		}
		if seen {
			return denyf(StageEnforcement, CodeHeaderForbidden, "if-match is given twice")
		}
		seen = true
		if v != etag {
			return denyf(StageEnforcement, CodeIfMatchMismatch, "the module's If-Match is not the etag the Decision was made on")
		}
	}
	if !seen {
		return denyf(StageEnforcement, CodeIfMatchMissing, "the module's request has no If-Match")
	}
	return nil
}

// CloseInput is one closing: the AbsenceCloseDecision and its Approval, the DeleteDecision it closes and the evidence it names.
type CloseInput struct {
	DecisionRaw, ApprovalRaw []byte
	// DeleteDecisionRaw is the DeleteDecision of the delete that is closed.
	DeleteDecisionRaw []byte
	// Evidence is the retained evidence of the absence; its sha256 must be the evidence_digest of the closing.
	Evidence []byte
}

// Close releases the logical target of one accepted delete. Three things must hold, and none stands in for another: the Approval
// verifies for the closing (authorization); the Decisions and the evidence are the ones the closing names; and the judge finds that the
// evidence shows the absence the DeleteDecision asks for (proof). Only then does the ledger record the release; nothing is sent.
func (c *Controller) Close(in CloseInput) error {
	dl, ok := c.cfg.Ledger.(DeleteLedger)
	if !ok || c.cfg.DeleteTarget == nil {
		return denyf(StageAuthorization, CodeDeleteNotConfigured, "no delete target is pinned")
	}
	view, err := c.cfg.View()
	if err != nil {
		return denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	ref, err := approval.VerifyAbsenceClose(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	cd, err := approval.ParseAbsenceClose(in.DecisionRaw)
	if err != nil {
		return fromApproval(StageAuthorization, err)
	}
	dd, err := approval.ParseDeleteDecision(in.DeleteDecisionRaw)
	if err != nil {
		return fromApproval(StageBinding, err)
	}
	ddig, err := dd.Digest()
	if err != nil || ddig != cd.DeleteDecisionDigest || dd.TargetString() != cd.Target {
		return denyf(StageBinding, CodeTargetMismatch, "the closing does not name the DeleteDecision presented")
	}
	sum := sha256.Sum256(in.Evidence)
	if "sha256:"+hex.EncodeToString(sum[:]) != cd.EvidenceDigest {
		return denyf(StageResolution, CodeEvidenceMismatch, "the evidence presented is not the evidence the closing names")
	}
	if c.cfg.AbsenceJudge == nil {
		return denyf(StageResolution, CodeAbsenceNotShown, "no judge of an absence is configured: nothing is released")
	}
	if err := c.cfg.AbsenceJudge.JudgeAbsence(dd, cd.DeleteApprovalDigest, cd, in.Evidence); err != nil {
		return denyf(StageResolution, CodeAbsenceNotShown, "%v", err)
	}
	if err := dl.Release(approvalid.Ref{ApprovalDigest: cd.DeleteApprovalDigest, DecisionDigest: cd.DeleteDecisionDigest, Target: cd.Target},
		approvalledger.Closing{EvidenceDigest: cd.EvidenceDigest, ClosingDigest: ref.DecisionDigest, ClosingApprovalDigest: ref.ApprovalDigest}); err != nil {
		return fromLedger(StageRecord, err)
	}
	return nil
}

// checkDependents is the gate on the dependents of the object: the evidence is the host's own whole read (the judge), the observed
// state the Decision digests binds exactly that evidence and carries no list of the caller's, and neither the provider nor the ledger
// shows a dependent. It reads and compares; it changes nothing, not the ledger and not the provider. The observation is returned with
// a refusal that follows from it, so that the refusal carries its evidence.
func (c *Controller) checkDependents(dt *DeleteTarget, dl DeleteLedger, scope, resourceID string, observed map[string]any, evidence []byte) (*DependentsObservation, error) {
	if dt.DependentsPath != "" {
		if _, has := lookup(observed, dt.DependentsPath); has {
			return nil, denyf(StageBinding, CodeDependentsCallerSupplied, "the observed state carries a dependents list: the list is the host's own read, not the caller's")
		}
	}
	bound, has := lookup(observed, dt.DependentsDigestPath)
	claimed, isString := bound.(string)
	if !has || !isString || !approvalid.ValidDigest(claimed) {
		return nil, denyf(StageBinding, CodeDependentsNotProven, "the observed state binds no dependents evidence at %s", dt.DependentsDigestPath)
	}
	if len(evidence) == 0 {
		return nil, denyf(StageBinding, CodeDependentsNotProven, "no dependents evidence was presented: a missing read is not an empty list")
	}
	sum := sha256.Sum256(evidence)
	if digest := "sha256:" + hex.EncodeToString(sum[:]); digest != claimed {
		return nil, denyf(StageBinding, CodeDependentsNotProven, "the evidence presented is %s, the observed state binds %s", digest, claimed)
	}
	if c.cfg.DependentsJudge == nil {
		return nil, denyf(StageBinding, CodeDependentsNotProven, "no judge of dependents evidence is set")
	}
	ids, err := c.cfg.DependentsJudge.Judge(scope, resourceID, evidence)
	if err != nil {
		return nil, denyf(StageBinding, CodeDependentsNotProven, "the dependents read does not show the dependents: %v", err)
	}
	obs := &DependentsObservation{EvidenceDigest: claimed, ProviderDependents: ids}
	obs.LedgerSeq, obs.LedgerHead = dl.Head()
	known := map[string]bool{}
	for _, d := range dl.(DependentsLedger).DependentsOf(ObjectKey(resourceID)) {
		if d.Object == "" {
			obs.UnboundLedger++
			continue
		}
		known[d.Object] = true
		obs.LedgerDependents = append(obs.LedgerDependents, d.Object)
	}
	shown := map[string]bool{}
	for _, id := range ids {
		shown[ObjectKey(id)] = true
		if !known[ObjectKey(id)] {
			obs.ProviderOnly = append(obs.ProviderOnly, id)
		}
	}
	for _, o := range obs.LedgerDependents {
		if !shown[o] {
			obs.LedgerOnly = append(obs.LedgerOnly, o)
		}
	}
	if len(ids) > 0 {
		return obs, denyf(StageBinding, CodeDependentsPresent, "the provider shows %d object(s) that depend on it (%d unknown to the ledger): a delete does not cascade", len(ids), len(obs.ProviderOnly))
	}
	if len(obs.LedgerDependents) > 0 || obs.UnboundLedger > 0 {
		return obs, denyf(StageBinding, approvalid.CodeHasDependents, "the ledger records %d object(s) that depend on it, the provider read did not show them", len(obs.LedgerDependents)+obs.UnboundLedger)
	}
	return obs, nil
}
