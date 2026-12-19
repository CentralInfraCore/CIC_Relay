// Package hostsender is the controlled write's Sender over the relay's existing sign+send engine (pkg/hostsign.Engine). It
// adds no way to reach a provider: the request is built from what the controller already verified, handed to the same engine
// that checks every other send (the operator's policy, the realization context, egress, the signing profile, the key the module
// is granted), and recorded in the same interaction log. What it adds is only the translation between the two seams.
//
// The step authority of the engine is set here, and only here, from the pinned operation of the verified Decision: the
// controller has passed Authorization, Binding, Derivation, Enforcement and Reservation before it calls the Sender, and that is
// the authorization a step authority stands for. A module cannot reach this function and cannot set the authority itself.
//
// An answer other than a completed one is an error. When the engine itself says that every step that decided the answer ran
// before the request was handed to the transport (HandleWithPhase) and the host wrote an interaction record, the error also
// proves that nothing was sent (NotSent), and the controller records a refusal: the target is free and nothing needs resolving.
// Every other error, a transport failure or an answer after the transport above all, leaves the outcome unknown and the controller
// records it UNCERTAIN. The code of an answer is never the proof: EGRESS_BLOCKED is raised on both sides of the transport.
package hostsender

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
)

// Sender sends controlled writes through a hostsign.Engine.
type Sender struct {
	// Engine is the relay's sign+send engine, configured by the operator.
	Engine *hostsign.Engine
	// Host is the provider host every request is addressed to.
	Host string
	// SigningProfile is the signing profile id the request names.
	SigningProfile string
	// KeyRef is the manifest key handle the engine resolves to a key; it is not a key identifier.
	KeyRef string
	// Keep, when set, retains the host's interaction record of every write that reached the transport, durably, BEFORE the answer is handed
	// to the controller. The same mechanism serves create, update and delete: the sender knows no operation. A record that cannot be kept
	// makes the send an error, so the controller records the write UNCERTAIN: nothing is sent again, and the write is not claimed.
	Keep func(ctx context.Context, rec hostsign.Record) error
}

// ErrNotRetained is the code of a send whose answer the host received but could not keep.
const ErrNotRetained = "RECORD_NOT_RETAINED"

// record returns the host's interaction record with the digest, when the host admitted the request: "allowed", or "failed" (admitted, and
// the transport or the answer failed). A denial is a record of a request that was refused, not of one that was made.
func (s *Sender) record(digest string) (hostsign.Record, bool) {
	for _, r := range s.Engine.Log().Records() {
		if d, err := hostsign.RecordDigest(r); err == nil && d == digest && (r.Decision == "allowed" || r.Decision == "failed") {
			return r, true
		}
	}
	return hostsign.Record{}, false
}

// keep retains the record of an answer; nil when the sender keeps nothing.
func (s *Sender) keep(ctx context.Context, digest string) error {
	if s.Keep == nil || digest == "" {
		return nil
	}
	r, ok := s.record(digest)
	if !ok {
		return nil
	}
	return s.Keep(ctx, r)
}

// Error is the error of a send that did not complete.
type Error struct {
	// Outcome is "denied" (the host refused), "failed" (admitted, did not complete) or "invalid".
	Outcome string
	// Code is the engine's code for it.
	Code string
	// Interaction is the digest of the host's interaction record of the answer; empty when there is none.
	Interaction string
	// BeforeTransport is true when the engine reports that the request was never handed to the transport.
	BeforeTransport bool
}

// Error renders the outcome and the code.
func (e *Error) Error() string { return fmt.Sprintf("send %s: %s", e.Outcome, e.Code) }

// NotSent implements controlledwrite.NotSentError: true only for an answer the engine made before the transport and recorded.
func (e *Error) NotSent() (string, string, bool) {
	if e.BeforeTransport && e.Interaction != "" && (e.Outcome == "denied" || e.Outcome == "failed") {
		return e.Code, e.Interaction, true
	}
	return "", "", false
}

// wireBody is the body member of a send request.
type wireBody struct {
	Base64 string `json:"base64"`
}

// wire is the structured request of cic-flow.send, version 1.
type wire struct {
	V              int    `json:"v"`
	SigningProfile string `json:"signing_profile"`
	KeyRef         string `json:"key_ref"`
	Request        struct {
		Method  string            `json:"method"`
		Host    string            `json:"host"`
		Path    string            `json:"path"`
		Query   map[string]string `json:"query,omitempty"`
		Headers map[string]string `json:"headers,omitempty"`
		Body    *wireBody         `json:"body,omitempty"`
	} `json:"request"`
	Intent struct {
		Operation     string `json:"operation"`
		ResourceID    string `json:"resource_id"`
		BindingDigest string `json:"binding_digest"`
		// the write link, always sent: the host refuses it where its policy records none, which is the safe direction
		ApprovalDigest string `json:"approval_digest,omitempty"`
		DecisionDigest string `json:"decision_digest,omitempty"`
	} `json:"intent"`
}

// ObserveRequest is one read of the provider the controlled write makes to observe the present state of a scope.
type ObserveRequest struct {
	// Operation is the policy operation of the read; it must be a GET the operator's policy retains.
	Operation string
	// Path is the collection path; Query its parameters.
	Path  string
	Query map[string]string
	// ResourceID and BindingDigest are the target the policy binds the read to.
	ResourceID, BindingDigest string
}

// Observation is what a read leaves: the host's own interaction record and the exact objects the engine's retention kept beside it.
type Observation struct {
	// Record is the host's interaction record of the read and Digest its digest.
	Record hostsign.Record
	Digest string
	// Body is the exact response body and HeadersDoc the response-headers document the record digests.
	Body, HeadersDoc []byte
	// Objects are everything the step's retention collected (the policy, the realization context, the body, the headers document).
	Objects [][]byte
}

// Observe reads through the same engine, with the same checks and the same retention as every other read of the relay: an external
// read authority, the operator's policy, the realization context, egress and the signing profile. It is not an observer of its own;
// it only translates the request and collects what the engine kept. An answer other than a completed one is an error.
func (s *Sender) Observe(ctx context.Context, req ObserveRequest) (*Observation, error) {
	if s == nil || s.Engine == nil {
		return nil, errors.New("hostsender: no engine")
	}
	var w wire
	w.V, w.SigningProfile, w.KeyRef = 1, s.SigningProfile, s.KeyRef
	w.Request.Method, w.Request.Host, w.Request.Path, w.Request.Query = "GET", s.Host, req.Path, req.Query
	w.Intent.Operation, w.Intent.ResourceID, w.Intent.BindingDigest = req.Operation, req.ResourceID, req.BindingDigest
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	bag := evidencestore.NewBag()
	ctx = evidencestore.WithBag(hostsign.WithStepAuthority(ctx, hostsign.StepAuthority{
		Operation: req.Operation, Effect: hostsign.EffectExternalRead, HostBoundary: hostsign.BoundarySignSend}), bag)
	out, _ := s.Engine.HandleWithPhase(ctx, raw)
	var resp hostsign.Response
	if err := json.Unmarshal(out, &resp); err != nil || resp.Outcome == "" {
		var inv hostsign.InvalidResponse
		_ = json.Unmarshal(out, &inv)
		return nil, &Error{Outcome: "invalid", Code: inv.Code}
	}
	switch {
	case resp.Denial != nil:
		return nil, &Error{Outcome: "denied", Code: resp.Denial.Code, Interaction: resp.InteractionDigest}
	case resp.Failure != nil:
		return nil, &Error{Outcome: "failed", Code: resp.Failure.Code, Interaction: resp.InteractionDigest}
	case resp.Outcome != "completed" || resp.HTTP == nil:
		return nil, &Error{Outcome: resp.Outcome}
	}
	body, err := base64.StdEncoding.Strict().DecodeString(resp.HTTP.BodyBase64)
	if err != nil {
		return nil, &Error{Outcome: "invalid", Code: "BODY_ENCODING"}
	}
	for _, r := range s.Engine.Log().Records() {
		d, derr := hostsign.RecordDigest(r)
		if derr != nil || d != resp.InteractionDigest {
			continue
		}
		o := &Observation{Record: r, Digest: d, Body: body, Objects: bag.Objects()}
		if r.ResponseHeadersSHA256 != nil {
			for _, ob := range o.Objects {
				if evidencestore.Digest(ob) == *r.ResponseHeadersSHA256 {
					o.HeadersDoc = ob
				}
			}
		}
		return o, nil
	}
	return nil, &Error{Outcome: "invalid", Code: "NO_RECORD"}
}

// Send implements controlledwrite.Sender.
func (s *Sender) Send(ctx context.Context, req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	if s == nil || s.Engine == nil {
		return controlledwrite.SendResult{}, errors.New("hostsender: no engine")
	}
	var w wire
	w.V, w.SigningProfile, w.KeyRef = 1, s.SigningProfile, s.KeyRef
	w.Request.Method, w.Request.Host, w.Request.Path, w.Request.Headers = req.Method, s.Host, req.Path, req.Headers
	if len(req.Body) > 0 {
		w.Request.Body = &wireBody{Base64: base64.StdEncoding.EncodeToString(req.Body)}
	}
	w.Intent.Operation, w.Intent.ResourceID, w.Intent.BindingDigest = req.Intent.Operation, req.Intent.ResourceID, req.Intent.BindingDigest
	w.Intent.ApprovalDigest, w.Intent.DecisionDigest = req.Intent.ApprovalDigest, req.Intent.DecisionDigest
	raw, err := json.Marshal(w)
	if err != nil {
		return controlledwrite.SendResult{}, err
	}
	ctx = hostsign.WithStepAuthority(ctx, hostsign.StepAuthority{
		Operation: req.Intent.Operation, Effect: hostsign.EffectExternalWrite, HostBoundary: hostsign.BoundarySignSend})
	out, reached := s.Engine.HandleWithPhase(ctx, raw)
	var resp hostsign.Response
	if err := json.Unmarshal(out, &resp); err != nil || resp.Outcome == "" {
		var inv hostsign.InvalidResponse
		_ = json.Unmarshal(out, &inv)
		return controlledwrite.SendResult{}, &Error{Outcome: "invalid", Code: inv.Code}
	}
	if resp.Outcome == "completed" && resp.HTTP != nil {
		if err := s.keep(ctx, resp.InteractionDigest); err != nil {
			return controlledwrite.SendResult{}, &Error{Outcome: "failed", Code: ErrNotRetained, Interaction: resp.InteractionDigest}
		}
	} else if resp.Failure != nil && !reached {
		// nothing reached the transport: there is no answer to keep
	} else {
		// admitted, and the transport may have been reached: the record of what the host did is kept whatever became of the answer; the
		// send is an error either way, so a failure to keep changes nothing for the controller
		_ = s.keep(ctx, resp.InteractionDigest)
	}
	switch {
	case resp.Outcome == "completed" && resp.HTTP != nil:
		return controlledwrite.SendResult{InteractionDigest: resp.InteractionDigest, Date: resp.HTTP.Headers["date"], Status: resp.HTTP.Status, ETag: resp.HTTP.Headers["etag"], OpcRequestID: resp.HTTP.Headers["opc-request-id"]}, nil
	case resp.Denial != nil:
		return controlledwrite.SendResult{}, &Error{Outcome: "denied", Code: resp.Denial.Code, Interaction: resp.InteractionDigest, BeforeTransport: !reached}
	case resp.Failure != nil:
		return controlledwrite.SendResult{}, &Error{Outcome: "failed", Code: resp.Failure.Code, Interaction: resp.InteractionDigest, BeforeTransport: !reached}
	}
	return controlledwrite.SendResult{}, &Error{Outcome: resp.Outcome}
}
