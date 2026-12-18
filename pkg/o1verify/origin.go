// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"

	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/strictjson"
)

// ORIGIN-1: the observed state of an evaluated step is that of a provider response the host of this execution recorded, in
// the scope that was asked for. The chain is: the observation of the bound record, an earlier step of the same artifact whose
// host-written send record asked for that object under a pinned send policy and a pinned realization context, the raw
// response behind the record's digest, and the equality of its document with the observed state. Nothing the guest derived
// (effective configuration, provider metadata, header values, times) is covered.

// The reasons of an observation that is not bound.
const (
	// ReasonNoSendRecord: no earlier successful step recorded an answered read of the requested object.
	ReasonNoSendRecord = "NO_SEND_RECORD"
	// ReasonSendPolicyNotPinned: the policy the read was made under is not one the operator pinned.
	ReasonSendPolicyNotPinned = "SEND_POLICY_NOT_PINNED"
	// ReasonSignedAtMissing: the pinned policy records the signing time, and the record has none or a malformed one.
	ReasonSignedAtMissing = "SIGNED_AT_MISSING"
	// ReasonRealizationNotPinned: the two steps do not name one realization context the operator pinned.
	ReasonRealizationNotPinned = "REALIZATION_NOT_PINNED"
	// ReasonEvidenceNotRetained: the policy, the context or the raw response is not in the evidence.
	ReasonEvidenceNotRetained = "EVIDENCE_NOT_RETAINED"
	// ReasonEvidenceAltered: the bytes found under a digest are not the digest's.
	ReasonEvidenceAltered = "EVIDENCE_ALTERED"
	// ReasonQueryMismatch: the pinned policy records the query (record form 2) and the record has no query digest, a malformed one,
	// or one that is not the query the operation allows for the requested object; or the record has one under a policy that does
	// not record it.
	ReasonQueryMismatch = "QUERY_MISMATCH"
	// ReasonTargetMismatch: the recorded request or the answer is not about the requested object under the pinned documents.
	ReasonTargetMismatch = "TARGET_MISMATCH"
	// ReasonScopeMismatch: the requested scope, the context's and the answer's are not one.
	ReasonScopeMismatch = "SCOPE_MISMATCH"
	// ReasonDuplicateKey: the answer or the observation holds one key twice, or is not a readable document.
	ReasonDuplicateKey = "AMBIGUOUS_DOCUMENT"
	// ReasonStateMismatch: the observed state is not the document of the recorded response.
	ReasonStateMismatch = "STATE_MISMATCH"
)

// observed is what the bound record of one evaluated step says was observed.
type observed struct {
	pos               int
	result            []byte
	resourceID, scope string
}

// observationOrigin is the outcome over all evaluated steps: the first reason one of them is not bound, or "" with the pins
// the binding rests on.
type observationOrigin struct {
	reason string
	basis  []string
}

// bindObservations binds the observation of every evaluated step; one that has none to bind is not bound.
func bindObservations(steps []any, opt Options, evaluated []int, observations []observed) observationOrigin {
	if len(observations) != len(evaluated) {
		return observationOrigin{reason: ReasonNoSendRecord}
	}
	var basis []string
	for _, o := range observations {
		pins, reason := bindObservation(steps, opt, o)
		if reason != "" {
			return observationOrigin{reason: reason}
		}
		basis = append(basis, pins...)
	}
	slices.Sort(basis)
	return observationOrigin{basis: slices.Compact(basis)}
}

// latestRead finds the last answered read of the object that an earlier successful, allowed step recorded; the observation
// is bound to that one, never to an older answer that happens to suit it better.
func latestRead(steps []any, opt Options, o observed) (step map[string]any, record map[string]any) {
	for pos := o.pos - 1; pos >= 0; pos-- {
		st, ok := steps[pos].(map[string]any)
		if !ok || str(st, "outcome.execution") != "SUCCEEDED" || str(st, "outcome.authorization") != "ALLOWED" {
			continue
		}
		list := opt.HostInteractions[str(st, "references.host_interactions.digest")]
		for i := len(list) - 1; i >= 0; i-- {
			r := list[i]
			if str(r, "decision") == "allowed" && str(r, "method") == "GET" && str(r, "intent.resource_id") == o.resourceID {
				return st, r
			}
		}
	}
	return nil, nil
}

// retained reads an object of the evidence and digests it again.
func retained(opt Options, digest string) ([]byte, string) {
	if opt.Evidence == nil {
		return nil, ReasonEvidenceNotRetained
	}
	b, err := opt.Evidence.Get(digest)
	if err != nil {
		var ee *evidencestore.Error
		if errors.As(err, &ee) && ee.Code == evidencestore.CodeMismatch {
			return nil, ReasonEvidenceAltered
		}
		return nil, ReasonEvidenceNotRetained
	}
	if sha(b) != digest {
		return nil, ReasonEvidenceAltered
	}
	return b, ""
}

// document reads an unambiguous JSON object, numbers kept as written.
func document(raw []byte) (map[string]any, bool) {
	if strictjson.Unique(raw) != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// bindObservation binds one observation and returns the pins used, or the reason it is not bound.
func bindObservation(steps []any, opt Options, o observed) ([]string, string) {
	step, record := latestRead(steps, opt, o)
	if record == nil {
		return nil, ReasonNoSendRecord
	}
	if status, ok := record["status"].(json.Number); !ok || status.String() != "200" {
		return nil, ReasonNoSendRecord
	}
	policyDigest := str(record, "policy_digest")
	if !slices.Contains(opt.AcceptedSendPolicies, policyDigest) {
		return nil, ReasonSendPolicyNotPinned
	}
	sendCtx := opt.ExecutionContexts[str(step, "references.execution_context.digest")]
	evalStep, _ := steps[o.pos].(map[string]any)
	contextDigest := str(sendCtx, "realization_context_digest")
	if contextDigest != str(opt.ExecutionContexts[str(evalStep, "references.execution_context.digest")], "realization_context_digest") ||
		!slices.Contains(opt.AcceptedRealizationContexts, contextDigest) {
		return nil, ReasonRealizationNotPinned
	}
	policyBytes, reason := retained(opt, policyDigest)
	if reason != "" {
		return nil, reason
	}
	contextBytes, reason := retained(opt, contextDigest)
	if reason != "" {
		return nil, reason
	}
	admitted, err := realization.Admit(contextBytes, contextDigest)
	if err != nil {
		return nil, ReasonTargetMismatch
	}
	if reason := requested(policyBytes, admitted.Context, record, o); reason != "" {
		return nil, reason
	}
	body, reason := retained(opt, str(record, "response_body_sha256"))
	if reason != "" {
		return nil, reason
	}
	answer, ok := document(body)
	result, readable := document(o.result)
	if !ok || !readable {
		return nil, ReasonDuplicateKey
	}
	if str(answer, "id") != o.resourceID {
		return nil, ReasonTargetMismatch
	}
	if str(answer, "compartmentId") != o.scope {
		return nil, ReasonScopeMismatch
	}
	if !reflect.DeepEqual(result["state"], any(answer)) {
		return nil, ReasonStateMismatch
	}
	return []string{"realization_context=" + contextDigest, "send_policy=" + policyDigest}, ""
}

// requested checks that the recorded request is the pinned policy's read of the requested object, inside the pinned context,
// and that the context's scope is the requested one.
func requested(policyBytes []byte, c realization.Context, record map[string]any, o observed) string {
	var p hostsign.Policy
	canonical, ok := strings.CutPrefix(string(policyBytes), hostsign.PolicyHeader)
	if !ok || json.Unmarshal([]byte(canonical), &p) != nil {
		return ReasonTargetMismatch
	}
	op, known := p.Operations[str(record, "intent.operation")]
	binding, bound := p.Bindings[o.resourceID]
	if !known || !bound || len(op.QueryKeys) != 0 || binding != str(record, "intent.binding_digest") {
		return ReasonTargetMismatch
	}
	path := strings.Replace(op.PathTemplate, "{resource_id}", o.resourceID, 1)
	host := str(record, "host")
	inside := (&hostsign.Realization{Host: c.Host, BasePath: c.BasePath}).Permits(host, path)
	if _, hasBody := record["request_body_sha256"].(string); hasBody || !inside || sha([]byte(path)) != str(record, "path_sha256") {
		return ReasonTargetMismatch
	}
	if c.ScopeID != o.scope {
		return ReasonScopeMismatch
	}
	if reason := RecordQueryReason(p, op, o.resourceID, record); reason != "" {
		return reason
	}
	// a pinned policy that records the signing time requires it in the record, in the form the host writes
	if p.RecordSignedAt {
		at, ok := record["signed_at"].(string)
		if !ok || !validSignedAt(at) {
			return ReasonSignedAtMissing
		}
	}
	return ""
}

// RecordQueryReason checks the record's form-2 query digest against the pinned policy and the operation's allowed queries for
// the requested object, and returns the refusal reason or "". Under a policy with record_query the record must carry a
// well-formed query_sha256 that is the digest of one of the queries the operation allows (a bound key takes the object, a pinned
// key one of its pinned values); an operation whose queries cannot be enumerated (free values, too many) is not checkable and is
// refused. Under a policy without it the record must not carry one: a record that has the member is of the other form.
func RecordQueryReason(p hostsign.Policy, op hostsign.OperationPolicy, resourceID string, record map[string]any) string {
	got, has := record["query_sha256"].(string)
	if _, present := record["query_sha256"]; present && !has {
		return ReasonQueryMismatch
	}
	if !p.RecordQuery {
		if has {
			return ReasonQueryMismatch
		}
		return ""
	}
	allowed, ok := op.QueryDigests(resourceID)
	if !has || !ok || !slices.Contains(allowed, got) { // a malformed digest is not in the list of well-formed ones
		return ReasonQueryMismatch
	}
	return ""
}
