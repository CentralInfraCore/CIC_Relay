package controlledwrite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/realizationrel"
)

// ResourcePlaceholder is the part of a Target path template that the Decision's resource_id replaces.
const ResourcePlaceholder = "{resource_id}"

// Outcome states of an executed write.
const (
	// StateCompleted marks a write whose provider answer was received and recorded in the ledger.
	StateCompleted = approvalledger.StateCompleted
	// StateUncertain marks a write that may or may not have taken effect; its Approval is consumed for good.
	StateUncertain = approvalledger.StateUncertain
	// StateRefused marks a write the host refused before anything was handed to the transport: nothing happened, the Approval is
	// consumed for good and the target is free.
	StateRefused = approvalledger.StateRefused
)

// Target is the operator-pinned description of the one write the controller may perform. Nothing in it comes from a Decision
// or a module.
type Target struct {
	// Operation is the operation name a Decision's target must carry.
	Operation string
	// Method is the HTTP method of the write.
	Method string
	// PathTemplate is the request path with ResourcePlaceholder where the Decision's resource_id goes.
	PathTemplate string
	// BindingDigest is the binding digest a Decision's target must carry.
	BindingDigest string
}

// Ledger is the consumption ledger the controller reserves in; *approvalledger.Ledger is the production implementation.
type Ledger interface {
	// Reserve durably reserves ref; it returns nil only when the reservation is on stable storage.
	Reserve(ctx context.Context, ref approvalid.Ref) error
	// ReserveObject is Reserve for a write on an existing object: it also takes the object lock, so that no other write on the same
	// object, whatever its operation, runs or is left unresolved beside it.
	ReserveObject(ctx context.Context, ref approvalid.Ref, object string) error
	// Complete records the provider's answer for a reserved ref.
	Complete(ref approvalid.Ref, status int, etag, opcRequestID string) error
	// MarkUncertain records that the outcome of a reserved ref is unknown.
	MarkUncertain(ref approvalid.Ref, reason string) error
	// Head returns the sequence number and head digest of the ledger.
	Head() (uint64, string)
}

// ObjectKey is the lock key of the object a write changes or removes: the resource id the Decision names. It is the same for every
// operation on the object, which is what makes the lock hold across operations.
func ObjectKey(resourceID string) string { return "obj|" + resourceID }

// SendRequest is the exact request the host hands to the Sender: the bytes in Body are the host's own serialization.
type SendRequest struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    []byte
	// Intent names what the host's send policy checks the request against: the pinned operation, the object (or logical
	// target) it is about and that object's binding digest. It is the controller's, taken from the verified Decision and the
	// operator's pin, never from a module.
	Intent SendIntent
}

// SendIntent is the intent of one send as the host's send policy sees it.
type SendIntent struct {
	// Operation is the pinned operation name (the key of the operation in the send policy).
	Operation string
	// ResourceID is the object the write is about, or for a create the logical target.
	ResourceID string
	// BindingDigest is the pinned binding digest of that resource.
	BindingDigest string
	// ApprovalDigest and DecisionDigest are the Approval that authorises this send and the Decision it rests on. A host whose send
	// policy records the write link writes them into the interaction record; the controller always sets them.
	ApprovalDigest, DecisionDigest string
}

// SendResult is the provider's answer to a sent request.
type SendResult struct {
	// InteractionDigest is the digest of the host's interaction record of this send, when the sender knows it ("" otherwise).
	InteractionDigest string
	// Date is the provider\'s Date response header as the host kept it ("" when the host\'s policy does not keep it).
	Date         string
	Status       int
	ETag         string
	OpcRequestID string
}

// NotSentError is implemented by a Sender error that carries the sender's own proof that the request was not handed to the
// transport: the refusal was decided before it, and the host recorded it. The code alone is not that proof (a code may be raised
// on either side of the transport); only a sender that knows its own control flow may say so. Any other error leaves the outcome unknown.
type NotSentError interface {
	error
	// NotSent returns the refusal code and the digest of the host's interaction record of the refusal, and true only when the
	// request was never handed to the transport.
	NotSent() (code, interactionDigest string, ok bool)
}

// RefusalLedger is a Ledger that can record a refusal before the transport. A Ledger without it records such a refusal as UNCERTAIN.
type RefusalLedger interface {
	// MarkRefused records the refusal of a RESERVED ref.
	MarkRefused(ref approvalid.Ref, code, interactionDigest string) error
}

// refusedBeforeSend returns the code and interaction digest of a send error that is proven to have happened before the transport,
// when the ledger can record it.
func refusedBeforeSend(l Ledger, err error) (RefusalLedger, string, string, bool) {
	var ns NotSentError
	rl, ok := l.(RefusalLedger)
	if !ok || !errors.As(err, &ns) {
		return nil, "", "", false
	}
	code, digest, proven := ns.NotSent()
	if !proven || code == "" || !approvalid.ValidDigest(digest) {
		return nil, "", "", false
	}
	return rl, code, digest, true
}

// Sender signs and sends one request. A nil error means an answer was received and Status is it; any error means the outcome
// is unknown, whether or not anything left the host. It is called only after the reservation is durable.
type Sender interface {
	Send(ctx context.Context, req SendRequest) (SendResult, error)
}

// Config is everything one Controller needs; none of it is supplied by a module or a caller of Execute.
type Config struct {
	// Contract is the admitted, pinned member contract (AdmitContract).
	Contract *realizationrel.Admitted
	// Ledger is the consumption ledger.
	Ledger Ledger
	// View supplies the verification view of the admitted trust bundle at the time of the call.
	View func() (approval.View, error)
	// Target is the pinned write target.
	Target Target
	// Sender performs the write; nil means the runtime has no provider and every Execute is refused before it reserves.
	Sender Sender
	// Now is the host clock; nil means time.Now.
	Now func() time.Time
	// CreateTarget is the pinned create target; nil means the controller performs no create. The Ledger must then implement
	// CreateLedger for ExecuteCreate and Resolve to work.
	CreateTarget *CreateTarget
	// CreateRequestJudge decides an UNCERTAIN create as NOT_EFFECTED from the host's own record of the request and the operation's pinned
	// refusals; nil leaves such a create resolvable only as effected, on the marker. UpdateRequestJudge decides an UNCERTAIN update, both
	// ways, the same way; nil leaves an uncertain update unresolvable.
	CreateRequestJudge, UpdateRequestJudge EvidenceJudge
	// UpdateStateJudge decides whether the evidence of a closing shows the state after an accepted update; nil refuses every closing of one.
	UpdateStateJudge UpdateStateJudge
	// AdoptJudge decides whether the evidence of an adoption shows the object under the logical name; nil refuses every adoption.
	AdoptJudge AdoptJudge
	// BindJudge decides which object a create made from the host's own list read; nil refuses every binding.
	BindJudge BindJudge
	// ExternalAbsenceJudge decides whether the evidence of an ending shows that the bound object was listed and is gone; nil refuses every ending.
	ExternalAbsenceJudge ExternalAbsenceJudge
	// DeleteTarget is the pinned delete target; nil means the controller performs no delete. The Ledger must then implement DeleteLedger
	// and a CreateTarget must be pinned: the logical target a delete releases is the one a create occupies.
	DeleteTarget *DeleteTarget
	// AbsenceJudge decides whether the evidence of a closing shows the absence; nil refuses every closing.
	AbsenceJudge AbsenceJudge
	// DependentsJudge decides what the host's read of the dependents of an object shows; required when the delete target pins
	// DependentsDigestPath.
	DependentsJudge DependentsJudge
	// Judge decides whether resolution evidence shows the outcome a ResolutionDecision states; nil refuses every resolution.
	Judge EvidenceJudge
	// DeleteJudge decides the same for an UNCERTAIN delete, from the host's record of the request and never from an absence; nil
	// refuses the resolution of a delete, which then stays blocked.
	DeleteJudge EvidenceJudge
	// Realization is the digest of the realization context the controller works under. Bindings and adoptions are recorded under it, and a
	// create may refer only to parents bound under it. Empty: nothing is recorded and no reference is resolved.
	Realization string
	// References pins, for the creates of this kind, the members of the desired state that name a parent object: the member (the SCS path) and
	// the create operation of the parent's kind. Such a member must carry a reference to a bound parent, never a provider identifier.
	References map[string]string
}

// SetReferences pins the references of this kind (member -> create operation of the parent's kind) once every kind is configured: the
// parent's operation is another kind's. It may be called before the controller serves, not while it does.
func (c *Controller) SetReferences(refs map[string]string) { c.cfg.References = refs }

// Controller runs the fixed sequence of the controlled write. It is safe for concurrent use.
type Controller struct{ cfg Config }

// New validates a Config and returns a Controller. A missing contract, ledger, view or an unusable target is an error: the
// controller never starts half-configured.
func New(cfg Config) (*Controller, error) {
	if cfg.Contract == nil {
		return nil, fmt.Errorf("controlled write: no admitted member contract")
	}
	if cfg.Ledger == nil {
		return nil, fmt.Errorf("controlled write: no consumption ledger")
	}
	if cfg.View == nil {
		return nil, fmt.Errorf("controlled write: no verification view")
	}
	if cfg.Target.Operation == "" || cfg.Target.Method == "" || !approvalid.ValidDigest(cfg.Target.BindingDigest) || !strings.HasPrefix(cfg.Target.PathTemplate, "/") || strings.Count(cfg.Target.PathTemplate, ResourcePlaceholder) != 1 {
		return nil, fmt.Errorf("controlled write: the target needs an operation, a method, a binding digest and a path template with exactly one %s", ResourcePlaceholder)
	}
	if ct := cfg.CreateTarget; ct != nil {
		if ct.Operation == "" || ct.Method == "" || !approvalid.ValidDigest(ct.BindingDigest) || !strings.HasPrefix(ct.Path, "/") ||
			strings.Contains(ct.Path, ResourcePlaceholder) || len(ct.Scopes) == 0 || ct.ScopePath == "" || ct.NamePath == "" || ct.ScopePath == ct.NamePath {
			return nil, fmt.Errorf("controlled write: the create target needs an operation, a method, a binding digest, a path without %s, at least one scope, and distinct scope and name paths", ResourcePlaceholder)
		}
		if ct.Operation == cfg.Target.Operation {
			return nil, fmt.Errorf("controlled write: the create operation must differ from the update operation")
		}
		if _, ok := cfg.Ledger.(CreateLedger); !ok {
			return nil, fmt.Errorf("controlled write: a create target needs a ledger that can reserve a create and resolve")
		}
	}
	if dt := cfg.DeleteTarget; dt != nil {
		if cfg.CreateTarget == nil {
			return nil, fmt.Errorf("controlled write: a delete target needs a create target: a delete releases the logical target a create occupies")
		}
		if dt.Operation == "" || dt.Method != "DELETE" || !approvalid.ValidDigest(dt.BindingDigest) || !strings.HasPrefix(dt.PathTemplate, "/") ||
			strings.Count(dt.PathTemplate, ResourcePlaceholder) != 1 || dt.AbsenceOperation == "" || dt.MinObservations < 1 {
			return nil, fmt.Errorf("controlled write: the delete target needs an operation, the method DELETE, a binding digest, a path template with exactly one %s, an absence read and at least one observation", ResourcePlaceholder)
		}
		if dt.Operation == cfg.Target.Operation || dt.Operation == cfg.CreateTarget.Operation {
			return nil, fmt.Errorf("controlled write: the delete operation must differ from the update and the create operation")
		}
		if !validStatusPins(dt.AcceptedStatuses, dt.RefusedStatuses) {
			return nil, fmt.Errorf("controlled write: the delete target needs the statuses the provider accepts and refuses it with, as sorted, unique, disjoint lists: no other status decides anything")
		}
		for i, e := range dt.Effects {
			if i > 0 && dt.Effects[i-1] >= e {
				return nil, fmt.Errorf("controlled write: the declared effects of the delete target must be sorted and unique")
			}
		}
		if _, ok := cfg.Ledger.(DeleteLedger); !ok {
			return nil, fmt.Errorf("controlled write: a delete target needs a ledger that can reserve a delete and release it")
		}
		if dt.DependentsDigestPath != "" {
			if cfg.DependentsJudge == nil {
				return nil, fmt.Errorf("controlled write: a delete target that pins the dependents evidence needs a judge of it")
			}
			if _, ok := cfg.Ledger.(DependentsLedger); !ok {
				return nil, fmt.Errorf("controlled write: a delete target that pins the dependents evidence needs a ledger that can say what it records as dependent")
			}
			if dt.DependentsDigestPath == dt.DependentsPath {
				return nil, fmt.Errorf("controlled write: the dependents digest and the caller's dependents list are different members of the observed state")
			}
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Controller{cfg: cfg}, nil
}

// ModuleRequest is what a module proposes for the write. It is only compared with the host's own derivation, never sent.
type ModuleRequest struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    []byte
}

// Input is one execution request: the Decision and the Approval as presented, the SCS and the observe#1 projection the
// Decision refers to, and the module's proposed request.
type Input struct {
	DecisionRaw []byte
	ApprovalRaw []byte
	SCSRaw      []byte
	ObservedRaw []byte
	Module      ModuleRequest
}

// Record is the proof record of one execution: every digest an offline verifier recomputes from the retained bytes.
type Record struct {
	DecisionDigest       string `json:"decision_digest"`
	ApprovalDigest       string `json:"approval_digest"`
	ObserveDigest        string `json:"observe_digest"`
	SCSDigest            string `json:"scs_digest"`
	MemberContractDigest string `json:"member_contract_digest"`
	DerivationID         string `json:"derivation_id"`
	// Measured is the contract's measured marker; a synthetic contract is recorded as synthetic.
	Measured string `json:"measured"`
	// ExpectedPRRDigest is the canonical_prr_digest the host derived; ActualPRRDigest the one computed from the module's body.
	ExpectedPRRDigest string `json:"expected_prr_digest"`
	ActualPRRDigest   string `json:"actual_prr_digest"`
	// RequestBodySHA256 is the digest of the exact bytes sent; SerializerID the serializer that produced them.
	RequestBodySHA256 string `json:"request_body_sha256"`
	SerializerID      string `json:"serializer_id"`
	Method            string `json:"method"`
	Path              string `json:"path"`
	IfMatch           string `json:"if_match"`
	BundleVersion     uint64 `json:"bundle_version"`
	BundleDigest      string `json:"bundle_digest"`
	// Status, ETag and OpcRequestID are the provider's answer; zero for an uncertain outcome.
	Status       int    `json:"status"`
	ETag         string `json:"etag"`
	OpcRequestID string `json:"opc_request_id"`
	// InteractionDigest is the digest of the host's interaction record of the send; "" where the sender did not report it.
	InteractionDigest string `json:"interaction_digest,omitempty"`
	// ResponseDate is the provider's Date response header, when the host kept it; an evidence package needs it.
	ResponseDate string `json:"response_date,omitempty"`
	// LedgerSeq and LedgerHead are the ledger position after the outcome was recorded.
	LedgerSeq  uint64 `json:"ledger_seq"`
	LedgerHead string `json:"ledger_head"`
}

// Outcome is the result of an execution that reached the provider.
type Outcome struct {
	// State is StateCompleted or StateUncertain, as recorded in the ledger.
	State string
	// Conflict is true when the provider answered 412 (the resource changed since the observation); nothing is retried.
	Conflict bool
	// Reason says why the outcome is uncertain; empty for a completed one.
	Reason string
	Record Record
	// Sent is the exact bytes handed to the sender (the host's serialization) of a write that reached the sender: completed or
	// uncertain. An evidence package, or the record of an uncertain attempt, retains them. Absent for a refusal.
	Sent []byte `json:"-"`
}

// Succeeded reports whether the provider confirmed the write: a completed outcome with a 2xx status.
func (o *Outcome) Succeeded() bool {
	return o != nil && o.State == StateCompleted && o.Record.Status >= 200 && o.Record.Status < 300
}

// allowedHeaders are the only request headers a module may propose; the host sets the others itself.
var allowedHeaders = map[string]bool{"if-match": true, "content-type": true}

// Execute runs the sequence for one request. Before anything is reserved, signed or sent it checks, in this order: the
// Approval through approval.Verify (its eight steps); the contract digest the Decision names; the derivation id; the SCS
// digest; the observe#1 digest; the pinned target; the derivation of the expected body; the module's envelope (method, path,
// headers, If-Match) and body against it; the emitted bytes against the carried-subset-of-preserve rule and the pinned
// serializer. Only then is the Approval reserved in the ledger, and only after that does the Sender run. A refusal is
// returned as a *Denial and leaves the ledger untouched. A sender error, a 3xx, 5xx or 429 answer, an answer outside 100..599
// or a panic of the sender is recorded as UNCERTAIN and never retried; any other answer is recorded as COMPLETED with its status.
func (c *Controller) Execute(ctx context.Context, in Input) (*Outcome, error) {
	view, err := c.cfg.View()
	if err != nil {
		return nil, denyf(StageAuthorization, approvalid.CodeHistoricalBundleUnavailable, "no verification view: %v", err)
	}
	// 1. Authorization: the eight normative steps, the first failing one decides.
	ref, err := approval.Verify(in.ApprovalRaw, in.DecisionRaw, view, c.cfg.Now())
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	dec, err := approval.ParseDecision(in.DecisionRaw)
	if err != nil {
		return nil, fromApproval(StageAuthorization, err)
	}
	// 2. Binding: the Decision's digests against what the host recomputes from the bytes it holds.
	if err := c.cfg.Contract.MatchesDecision(dec.MemberContractDigest); err != nil {
		return nil, fromRealization(StageBinding, err)
	}
	if dec.DerivationID != realizationrel.DerivationID {
		return nil, denyf(StageBinding, approvalid.CodeDerivationUnsupported, "derivation_id %q is not the derivation this relay reproduces (%s)", dec.DerivationID, realizationrel.DerivationID)
	}
	scs, err := realizationrel.ParseSCS(in.SCSRaw)
	if err != nil {
		return nil, fromRealization(StageBinding, err)
	}
	scsDigest, err := scs.Digest()
	if err != nil {
		return nil, fromRealization(StageBinding, err)
	}
	if scsDigest != dec.SCSDigest {
		return nil, denyf(StageBinding, approvalid.CodeSCSDigestMismatch, "the Decision names scs_digest %s, the SCS presented is %s", dec.SCSDigest, scsDigest)
	}
	observed, err := realizationrel.ParseObserved(in.ObservedRaw)
	if err != nil {
		return nil, fromRealization(StageBinding, err)
	}
	observeDigest, err := realizationrel.ObservedDigest(observed)
	if err != nil {
		return nil, fromRealization(StageBinding, err)
	}
	if observeDigest != dec.ObserveDigest {
		return nil, denyf(StageBinding, approvalid.CodeObserveDigestUnbound, "the Decision names observe_digest %s, the observe#1 projection presented is %s", dec.ObserveDigest, observeDigest)
	}
	if dec.Target.Operation != c.cfg.Target.Operation || dec.Target.BindingDigest != c.cfg.Target.BindingDigest {
		return nil, denyf(StageBinding, CodeTargetMismatch, "the Decision's operation or binding digest is not the pinned write target")
	}
	// 3. Derivation: the host derives the expected body; a module is only compared with it.
	expected, err := realizationrel.Derive(c.cfg.Contract, observed, scs)
	if err != nil {
		return nil, fromRealization(StageDerivation, err)
	}
	// 4. Enforcement: the module's envelope, then its body; the bytes to send are the host's own.
	path := strings.Replace(c.cfg.Target.PathTemplate, ResourcePlaceholder, dec.Target.ResourceID, 1)
	if err := c.checkEnvelope(in.Module, path, dec.ETag); err != nil {
		return nil, err
	}
	sendable, err := realizationrel.Compare(c.cfg.Contract, expected, in.Module.Body)
	if err != nil {
		return nil, fromRealization(StageEnforcement, err)
	}
	actual, err := realizationrel.CandidatePRRDigest(in.Module.Body)
	if err != nil {
		return nil, fromRealization(StageEnforcement, err)
	}
	if err := realizationrel.CheckEmittedCarried(c.cfg.Contract, sendable.Bytes, scs); err != nil {
		return nil, fromRealization(StageEnforcement, err)
	}
	if err := realizationrel.VerifySent(c.cfg.Contract, expected.CanonicalPRRDigest, sendable.Bytes, sendable.Digests); err != nil {
		return nil, fromRealization(StageEnforcement, err)
	}
	if c.cfg.Sender == nil {
		return nil, denyf(StageReservation, CodeSenderUnavailable, "the runtime has no provider sender; nothing is reserved")
	}
	// 5. Reservation: durable before anything is signed or sent.
	if err := c.cfg.Ledger.ReserveObject(ctx, ref, ObjectKey(dec.Target.ResourceID)); err != nil {
		return nil, fromLedger(StageReservation, err)
	}
	rec := Record{
		DecisionDigest: ref.DecisionDigest, ApprovalDigest: ref.ApprovalDigest, ObserveDigest: observeDigest, SCSDigest: scsDigest,
		MemberContractDigest: dec.MemberContractDigest, DerivationID: dec.DerivationID, Measured: c.cfg.Contract.Measured(),
		ExpectedPRRDigest: expected.CanonicalPRRDigest, ActualPRRDigest: actual,
		RequestBodySHA256: sendable.Digests.RequestBodySHA256, SerializerID: sendable.Digests.SerializerID,
		Method: c.cfg.Target.Method, Path: path, IfMatch: dec.ETag, BundleVersion: view.BundleVersion, BundleDigest: view.BundleDigest,
	}
	// 6. Execute: the Sender gets the host's bytes and the host's headers, never the module's.
	res, sendErr := c.send(ctx, SendRequest{
		Method: c.cfg.Target.Method, Path: path, Body: sendable.Bytes,
		Headers: map[string]string{"if-match": dec.ETag, "content-type": "application/json"},
		Intent: SendIntent{Operation: c.cfg.Target.Operation, ResourceID: dec.Target.ResourceID, BindingDigest: c.cfg.Target.BindingDigest,
			ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest},
	})
	// 7. Proof record. A refusal the sender proves was made before the transport is a refusal, not an unknown outcome; every other
	// answer that is not a definite provider answer is uncertain, for good.
	if rl, code, digest, ok := refusedBeforeSend(c.cfg.Ledger, sendErr); ok {
		if err := rl.MarkRefused(ref, code, digest); err != nil {
			return &Outcome{State: StateUncertain, Reason: "the ledger could not record the refusal", Record: rec}, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = c.cfg.Ledger.Head()
		return &Outcome{State: StateRefused, Reason: code, Record: rec}, nil
	}
	if reason := uncertainReason(res, sendErr); reason != "" {
		if err := c.cfg.Ledger.MarkUncertain(ref, reason); err != nil {
			return &Outcome{State: StateUncertain, Reason: reason, Record: rec, Sent: sendable.Bytes}, fromLedger(StageRecord, err)
		}
		rec.LedgerSeq, rec.LedgerHead = c.cfg.Ledger.Head()
		return &Outcome{State: StateUncertain, Reason: reason, Record: rec, Sent: sendable.Bytes}, nil
	}
	rec.Status, rec.ETag, rec.OpcRequestID, rec.InteractionDigest, rec.ResponseDate = res.Status, res.ETag, res.OpcRequestID, res.InteractionDigest, res.Date
	if err := c.cfg.Ledger.Complete(ref, res.Status, res.ETag, res.OpcRequestID); err != nil {
		return &Outcome{State: StateUncertain, Reason: "the ledger could not record the answer", Record: rec, Sent: sendable.Bytes}, fromLedger(StageRecord, err)
	}
	rec.LedgerSeq, rec.LedgerHead = c.cfg.Ledger.Head()
	return &Outcome{State: StateCompleted, Conflict: res.Status == http.StatusPreconditionFailed, Record: rec, Sent: sendable.Bytes}, nil
}

// checkEnvelope compares the module's method, path and headers with the pinned target and the Decision's etag.
func (c *Controller) checkEnvelope(m ModuleRequest, path, etag string) error {
	if m.Method != c.cfg.Target.Method {
		return denyf(StageEnforcement, CodeMethodMismatch, "the module proposes method %q, the pinned write is %q", m.Method, c.cfg.Target.Method)
	}
	if m.Path != path {
		return denyf(StageEnforcement, CodePathMismatch, "the module proposes path %q, the pinned target resolves to %q", m.Path, path)
	}
	var ifMatch string
	seen := false
	for k, v := range m.Headers {
		lk := strings.ToLower(k)
		if !allowedHeaders[lk] {
			return denyf(StageEnforcement, CodeHeaderForbidden, "header %q is set by the host or is not allowed", lk)
		}
		if lk == "if-match" {
			if seen {
				return denyf(StageEnforcement, CodeHeaderForbidden, "if-match is given twice")
			}
			seen, ifMatch = true, v
		}
		if lk == "content-type" && v != "application/json" {
			return denyf(StageEnforcement, CodeHeaderForbidden, "content-type must be application/json")
		}
	}
	if !seen {
		return denyf(StageEnforcement, CodeIfMatchMissing, "the module's request has no If-Match")
	}
	if ifMatch != etag {
		return denyf(StageEnforcement, CodeIfMatchMismatch, "the module's If-Match is not the etag the Decision was made on")
	}
	return nil
}

// send calls the Sender and turns a panic into an error: a sender that crashed leaves the outcome unknown.
func (c *Controller) send(ctx context.Context, req SendRequest) (res SendResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = SendResult{}, fmt.Errorf("the sender panicked: %v", r)
		}
	}()
	return c.cfg.Sender.Send(ctx, req)
}

// uncertainReason returns why an answer leaves the outcome unknown, or "" when it is a definite provider answer. A transport
// error, a status outside 100..599, any 1xx or 3xx, a 408, a 429 and any 5xx are unknown; a 2xx and the other 4xx are definite.
func uncertainReason(res SendResult, err error) string {
	if err != nil {
		return "the sender reported an error: " + clipReason(err.Error())
	}
	if res.Status < 200 || res.Status > 599 {
		return fmt.Sprintf("the status %d is not a final provider answer", res.Status)
	}
	if res.Status >= 300 && res.Status < 400 {
		return fmt.Sprintf("the provider answered %d (redirect): nothing was confirmed", res.Status)
	}
	if res.Status == http.StatusRequestTimeout || res.Status == http.StatusTooManyRequests {
		return fmt.Sprintf("the provider answered %d: the write may have been applied", res.Status)
	}
	if res.Status >= 500 {
		return fmt.Sprintf("the provider answered %d: the write may have been applied", res.Status)
	}
	return ""
}

// clipReason bounds a free-text reason to what the ledger accepts.
func clipReason(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "")
}
