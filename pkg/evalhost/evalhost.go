// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package evalhost is the host side of one evaluation (WP4-HOST): it checks that the calling step may ask, runs the
// operator's evaluator for the requested contract, and writes a CICEVALINTv1 record of every call, the refused and the
// failed ones too. It names no evaluator: which executable answers a contract is the operator's configuration, and whether it
// may is the admitted policy's.
package evalhost

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/strictjson"
)

// The codes the host itself writes; a failed run carries the code of the evaluator client.
const (
	// CodeUnauthorized: the step was not granted an evaluation.
	CodeUnauthorized = "BINDING_MODULE_UNAUTHORIZED"
	// CodeAlreadyAttempted: the step already used its one attempt (WP4-FAIL-1a).
	CodeAlreadyAttempted = "EVALUATION_ALREADY_ATTEMPTED"
	// CodeRequestInvalid: the call is not of the host function's request form.
	CodeRequestInvalid = "EVALUATION_REQUEST_INVALID"
	// CodeBindingMismatch: the request is not the one the input binding closed.
	CodeBindingMismatch = "EVALUATION_BINDING_MISMATCH"
	// CodeEvaluatorUnauthorized: no executable is configured for the contract, or the policy does not allow it.
	CodeEvaluatorUnauthorized = "EVALUATOR_UNAUTHORIZED"
	// CodeMissing: a granted step ended without having asked.
	CodeMissing = "EVALUATION_MISSING"
	// CodeFailed: the run failed without a code of the evaluator client.
	CodeFailed = "EVALUATOR_FAILED"
	// CodeNotRecorded: the record of the call could not be written, so the call proves nothing.
	CodeNotRecorded = "EVALUATION_NOT_RECORDED"
	// CodeReferencesUnavailable: the host has no reference source, or the step already took its resolution.
	CodeReferencesUnavailable = "REFERENCES_UNAVAILABLE"
	// CodeNotKept: an object of the evidence could not be collected.
	CodeNotKept = "EVIDENCE_NOT_STORED"
)

// unknownContract stands in a record for a contract id that was not readable.
const unknownContract = "unknown"

// contractRE is an evaluation contract id.
var contractRE = regexp.MustCompile(`^cic-eval/[a-z0-9][a-z0-9-]{0,63}@[1-9][0-9]{0,8}$`)

// Scope is what the host knows about one recorded step: the content of its evaluation record that does not come from the
// guest, the policy if the step was granted an evaluation, and how that went. The cabinet creates it.
type Scope struct {
	// ExecutionID is the identity of the execution.
	ExecutionID string
	// WorkflowID is the workflow of the step.
	WorkflowID string
	// StepIndex is the position of the step.
	StepIndex int
	// InputDigest is the digest of the step's input.
	InputDigest string
	// Operation is the step's operation.
	Operation string
	// EnvelopeDigest and ProfileDigest are the calling module's; empty for a module without a profile binding.
	EnvelopeDigest, ProfileDigest string
	// Policy is the admitted evaluator policy; nil means the step was not granted an evaluation.
	Policy *evalpolicy.Policy

	mu                 sync.Mutex
	attempted, allowed bool
	failure            string
	// refs are the bytes of the reference resolution the host gave this step, nil until it did.
	refs []byte
}

// ReferencesContract is the evaluation contract whose input binding closes a reference resolution the host made. The policy that lists it
// and not the earlier one admits that data path and no other; a request that carries a resolution under the earlier contract, or none
// under this one, is refused.
const ReferencesContract = "cic-eval/engine-process@3"

// ReferenceSource makes the resolution a step is given. It reads the host's own ledger; the guest cannot name what it reads.
type ReferenceSource interface {
	// Resolution is the bytes of the reference resolution of the ledger as it stands now.
	Resolution(ctx context.Context) ([]byte, error)
}

// issue takes the step's one resolution.
func (s *Scope) issue(b []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refs != nil {
		return false
	}
	s.refs = b
	return true
}

// issued is the resolution the step was given.
func (s *Scope) issued() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refs
}

// claim takes the step's one attempt: true for the first caller only.
func (s *Scope) claim() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := !s.attempted
	s.attempted = true
	return first
}

// conclude notes the outcome of a call: "" for an accepted answer, else its code. The first failure stays.
func (s *Scope) conclude(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if code == "" {
		s.allowed = true
	} else if s.failure == "" {
		s.failure = code
	}
}

// fail notes a failure of the step that is not the outcome of an evaluation.
func (s *Scope) fail(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure == "" {
		s.failure = code
	}
}

// Failure is why the step must fail, or "" if it need not: any refused or failed call, or a granted step without an accepted
// answer.
func (s *Scope) Failure() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != "" {
		return s.failure
	}
	if s.Policy != nil && !s.allowed {
		return CodeMissing
	}
	return ""
}

// Keep collects one object the calling module hands to the step's evidence (WP4-STORE). Only a step that was granted an
// evaluation may; an object that can not be collected fails the step.
func (s *Scope) Keep(g *evidencestore.Bag, object []byte) (digest, code string) {
	if s.Policy == nil {
		code = CodeUnauthorized
	} else if g == nil {
		code = CodeNotKept
	} else if d, err := g.Add(object); err != nil {
		code = CodeNotKept
	} else {
		return d, ""
	}
	s.fail(code)
	return "", code
}

// Runner runs one evaluator executable; *enginecli.Client is one.
type Runner interface {
	Evaluate(ctx context.Context, request []byte) (*enginecli.Result, error)
}

// Evaluator is the operator's executable for a contract.
type Evaluator struct {
	// BinarySHA256 is the pin of the executable, the same the runner enforces.
	BinarySHA256 string
	// Runner runs it.
	Runner Runner
}

// Host serves the evaluate calls.
type Host struct {
	evaluators map[string]Evaluator
	references ReferenceSource
}

// SetReferences gives the host the source of the reference resolutions; without one the host gives none.
func (h *Host) SetReferences(r ReferenceSource) { h.references = r }

// ReferencesAnswer is what the guest gets back from a references call.
type ReferencesAnswer struct {
	// OK is true when the host gave the resolution.
	OK bool `json:"ok"`
	// Code is the refusal when not.
	Code string `json:"code,omitempty"`
	// Resolution is the document, and Digest its digest.
	Resolution []byte `json:"references_b64,omitempty"`
	Digest     string `json:"references_sha256,omitempty"`
}

// References gives a granted step the reference resolution of the host's ledger, once. The step's evaluation then has to close exactly
// these bytes; the document is evidence of the step, collected with the other objects of the call.
func (h *Host) References(ctx context.Context, s *Scope) ReferencesAnswer {
	if s.Policy == nil {
		s.fail(CodeUnauthorized)
		return ReferencesAnswer{Code: CodeUnauthorized}
	}
	if h.references == nil {
		s.fail(CodeReferencesUnavailable)
		return ReferencesAnswer{Code: CodeReferencesUnavailable}
	}
	raw, err := h.references.Resolution(ctx)
	if err != nil || len(raw) == 0 || !s.issue(raw) {
		s.fail(CodeReferencesUnavailable)
		return ReferencesAnswer{Code: CodeReferencesUnavailable}
	}
	return ReferencesAnswer{OK: true, Resolution: raw, Digest: sha(raw)}
}

// New takes the configured executables by contract id.
func New(evaluators map[string]Evaluator) (*Host, error) {
	h := &Host{evaluators: map[string]Evaluator{}}
	for id, e := range evaluators {
		if !contractRE.MatchString(id) || e.BinarySHA256 == "" || e.Runner == nil {
			return nil, fmt.Errorf("evaluator for %q needs a contract id, a pinned digest and a runner", id)
		}
		h.evaluators[id] = e
	}
	return h, nil
}

// requestShape is the exact form of a call.
var requestShape = &strictjson.Shape{
	Keys:     map[string]*strictjson.Shape{"contract_id": nil, "input_binding_b64": nil, "request_b64": nil},
	Required: []string{"contract_id", "input_binding_b64", "request_b64"},
}

// call is a decoded call.
type call struct {
	contract         string
	binding, request []byte
}

// decode reads a call; the contract id is returned as far as it was readable.
func decode(wire []byte) (call, error) {
	c := call{contract: unknownContract}
	if err := strictjson.Scan(wire, requestShape); err != nil {
		return c, err
	}
	var w struct {
		Contract string `json:"contract_id"`
		Binding  string `json:"input_binding_b64"`
		Request  string `json:"request_b64"`
	}
	if err := json.Unmarshal(wire, &w); err != nil {
		return c, err
	}
	if !contractRE.MatchString(w.Contract) {
		return c, errors.New("contract_id is not an evaluation contract id")
	}
	c.contract = w.Contract
	var berr, rerr error
	c.binding, berr = base64.StdEncoding.Strict().DecodeString(w.Binding)
	c.request, rerr = base64.StdEncoding.Strict().DecodeString(w.Request)
	return c, errors.Join(berr, rerr)
}

// Answer is what the guest gets back. It carries nothing that names this execution (WP4-EXEC-4).
type Answer struct {
	// OK is true only for an accepted answer of the evaluator.
	OK bool `json:"ok"`
	// Code is the refusal or failure code when not OK.
	Code string `json:"code,omitempty"`
	// Response and Verdict are the raw answer and the verdict bytes.
	Response []byte `json:"response_b64,omitempty"`
	Verdict  []byte `json:"verdict_b64,omitempty"`
	// RequestSHA256, ResponseSHA256, VerdictDigest and BinarySHA256 are computed or pinned by the host.
	RequestSHA256  string `json:"request_sha256,omitempty"`
	ResponseSHA256 string `json:"response_sha256,omitempty"`
	VerdictDigest  string `json:"verdict_digest,omitempty"`
	BinarySHA256   string `json:"binary_sha256,omitempty"`
	// EngineName, EngineVersion and EngineSource are the evaluator's own report; they identify nothing.
	EngineName    string `json:"engine_name,omitempty"`
	EngineVersion string `json:"engine_version,omitempty"`
	EngineSource  string `json:"engine_source,omitempty"`
}

// sha is sha256:<hex> of b.
func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// opt is a record member: nil for something that did not exist.
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Evaluate serves one call of the step s and writes its record into log. Every path writes a record and notes the outcome in
// the scope; an answer whose record can not be written is not given out.
func (h *Host) Evaluate(ctx context.Context, s *Scope, log *hostsign.Log, wire []byte) Answer {
	c, derr := decode(wire)
	rec := evalrecord.Record{Operation: s.Operation, ContractID: c.contract, ExecutionID: s.ExecutionID, WorkflowID: s.WorkflowID,
		StepIndex: s.StepIndex, InputDigest: s.InputDigest, ModuleEnvelopeDigest: opt(s.EnvelopeDigest), ProfileDigest: opt(s.ProfileDigest)}
	if s.Policy != nil {
		rec.EvaluatorPolicyDigest = opt(s.Policy.Digest())
	}
	var held [][]byte // the bytes behind the record's digests (WP4-FAIL-2)
	if s.Policy != nil {
		held = append(held, s.Policy.Bytes())
	}
	answer := h.serve(ctx, s, c, derr, &rec, &held)
	if answer.OK {
		rec.Decision = evalrecord.Allowed
	} else {
		rec.Code = opt(answer.Code)
	}
	if err := keep(ctx, held); err != nil {
		// a failed evaluation names no answer (WP4-FAIL-3)
		answer, rec.Decision, rec.Code = Answer{Code: CodeNotKept}, evalrecord.Failed, opt(CodeNotKept)
		rec.ResponseSHA256, rec.VerdictDigest = nil, nil
	}
	if err := write(log, rec); err != nil {
		answer = Answer{Code: CodeNotRecorded}
	}
	s.conclude(answer.Code)
	return answer
}

// keep collects the objects of one call into the step's bag; a step without a bag keeps nothing (its evidence is not
// persisted by this relay).
func keep(ctx context.Context, objects [][]byte) error {
	g, ok := evidencestore.BagFrom(ctx)
	if !ok {
		return nil
	}
	for _, o := range objects {
		if _, err := g.Add(o); err != nil {
			return err
		}
	}
	return nil
}

// write appends the record at the next position of the step's list.
func write(log *hostsign.Log, rec evalrecord.Record) error {
	if log == nil {
		return errors.New("the step has no interaction list")
	}
	return log.AppendSealed(evalrecord.Header, func(seq int) ([]byte, error) {
		rec.Seq = seq
		rec.InteractionID = fmt.Sprintf("%s/%d/%d", rec.ExecutionID, rec.StepIndex, seq)
		return evalrecord.Bytes(rec)
	})
}

// serve decides and runs one call, filling the record with what existed.
func (h *Host) serve(ctx context.Context, s *Scope, c call, derr error, rec *evalrecord.Record, held *[][]byte) Answer {
	deny := func(code string) Answer {
		rec.Decision = evalrecord.Denied
		return Answer{Code: code}
	}
	if !s.claim() {
		return deny(CodeAlreadyAttempted)
	}
	if s.Policy == nil {
		return deny(CodeUnauthorized)
	}
	if derr != nil {
		return deny(CodeRequestInvalid)
	}
	rec.RequestSHA256 = opt(sha(c.request))
	*held = append(*held, c.request)
	input, err := boundrecord.ParseInput(c.binding)
	if err != nil {
		return deny(CodeRequestInvalid)
	}
	rec.BindingDigest = opt(input.Digest())
	*held = append(*held, c.binding)
	if input.Request.Digest != *rec.RequestSHA256 {
		return deny(CodeBindingMismatch)
	}
	// the data path of a reference resolution: the contract that has one closes exactly the document the host gave this step, and the
	// one that has none closes none
	if given := s.issued(); c.contract == ReferencesContract {
		if given == nil || input.References == nil || input.References.Digest != sha(given) {
			return deny(CodeBindingMismatch)
		}
		*held = append(*held, given)
	} else if input.References != nil || given != nil {
		return deny(CodeBindingMismatch)
	}
	e, configured := h.evaluators[c.contract]
	if !configured {
		return deny(CodeEvaluatorUnauthorized)
	}
	rec.EvaluatorBinarySHA256 = opt(e.BinarySHA256)
	if !s.Policy.MayAnswer(c.contract, e.BinarySHA256) {
		return deny(CodeEvaluatorUnauthorized)
	}
	res, err := e.Runner.Evaluate(ctx, c.request)
	if err != nil {
		rec.Decision = evalrecord.Failed
		var refused *enginecli.Error
		if !errors.As(err, &refused) {
			return Answer{Code: CodeFailed}
		}
		if refused.Response != nil {
			rec.ResponseSHA256 = opt(sha(refused.Response))
			*held = append(*held, refused.Response)
		}
		return Answer{Code: refused.Code}
	}
	rec.ResponseSHA256, rec.VerdictDigest = opt(sha(res.Response)), opt(sha(res.Verdict))
	*held = append(*held, res.Response, res.Verdict)
	return Answer{OK: true, Response: res.Response, Verdict: res.Verdict, RequestSHA256: *rec.RequestSHA256, ResponseSHA256: *rec.ResponseSHA256,
		VerdictDigest: *rec.VerdictDigest, BinarySHA256: e.BinarySHA256,
		EngineName: res.Engine.Name, EngineVersion: res.Engine.Version, EngineSource: res.Engine.Source}
}
