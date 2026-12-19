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
