// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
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
	// ReasonQueryMismatch: the record's form is not the pinned policy's record_version, or, in form 2, its query digest is not the
	// digest of the query this execution's request determines (the requested object and the context's scope), or that query is
	// not determined by them.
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
	// effective is the outcome of the check of the effective configuration, made only for a bound observation.
	effective effectiveOutcome
}

// bindObservations binds the observation of every evaluated step; one that has none to bind is not bound.
func bindObservations(steps []any, opt Options, evaluated []int, observations []observed) observationOrigin {
	if len(observations) != len(evaluated) {
		return observationOrigin{reason: ReasonNoSendRecord}
	}
	var basis []string
	var effective effectiveOutcome
	for _, o := range observations {
		pins, reason, eff := bindObservation(steps, opt, o)
		if reason != "" {
			return observationOrigin{reason: reason}
		}
		basis = append(basis, pins...)
		if eff.checked {
			effective.checked = true
			if effective.reason == "" {
				effective.reason = eff.reason
			}
			effective.basis = append(effective.basis, eff.basis...)
		}
	}
	slices.Sort(basis)
	slices.Sort(effective.basis)
	effective.basis = slices.Compact(effective.basis)
	return observationOrigin{basis: slices.Compact(basis), effective: effective}
}

// latestRead finds the last answered read an earlier successful, allowed step recorded for the object and that want accepts; the
// observation is bound to that one, never to an older answer that happens to suit it better.
func latestRead(steps []any, opt Options, o observed, want func(record map[string]any) bool) (step map[string]any, record map[string]any) {
	for pos := o.pos - 1; pos >= 0; pos-- {
		st, ok := steps[pos].(map[string]any)
		if !ok || str(st, "outcome.execution") != "SUCCEEDED" || str(st, "outcome.authorization") != "ALLOWED" {
			continue
		}
		list := opt.HostInteractions[str(st, "references.host_interactions.digest")]
		for i := len(list) - 1; i >= 0; i-- {
			r := list[i]
			if str(r, "decision") == "allowed" && str(r, "method") == "GET" && str(r, "intent.resource_id") == o.resourceID && want(r) {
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
func bindObservation(steps []any, opt Options, o observed) ([]string, string, effectiveOutcome) {
	// the observed object's own read is the latest one that is not a list: a list read of the same object (its attachments) is
	// another read and is judged where a profile asks for it
	read, reason := bindRead(steps, opt, o, func(r map[string]any) bool { return !pinnedCompanion(opt, r) }, false)
	if reason != "" {
		return nil, reason, effectiveOutcome{}
	}
	body, reason := retained(opt, str(read.record, "response_body_sha256"))
	if reason != "" {
		return nil, reason, effectiveOutcome{}
	}
	answer, ok := document(body)
	result, readable := document(o.result)
	if !ok || !readable {
		return nil, ReasonDuplicateKey, effectiveOutcome{}
	}
	if str(answer, "id") != o.resourceID {
		return nil, ReasonTargetMismatch, effectiveOutcome{}
	}
	if str(answer, "compartmentId") != o.scope {
		return nil, ReasonScopeMismatch, effectiveOutcome{}
	}
	if !reflect.DeepEqual(result["state"], any(answer)) {
		return nil, ReasonStateMismatch, effectiveOutcome{}
	}
	if len(opt.AcceptedEffectiveConfigProfiles) == 0 {
		return read.pins, "", effectiveOutcome{}
	}
	reason, basis := checkEffective(steps, opt, o, str(read.record, "intent.operation"), body, o.result)
	return read.pins, "", effectiveOutcome{checked: true, reason: reason, basis: basis}
}

// boundRead is a read of the execution that is bound to the pinned documents: its record, the policy it was made under and the
// operation of that policy, the context's scope and the pins the binding rests on.
type boundRead struct {
	record map[string]any
	// step is the step the read was made in.
	step   map[string]any
	policy hostsign.Policy
	op     hostsign.OperationPolicy
	pins   []string
}

// pinnedCompanion reports whether the record's operation, in the policy the record names, is a list read or a related read (the read of an
// object a list named): neither is the read of the object itself. A policy that is not retained or not readable answers false and fails
// later in its own binding.
func pinnedCompanion(opt Options, record map[string]any) bool {
	raw, reason := retained(opt, str(record, "policy_digest"))
	if reason != "" {
		return false
	}
	p, ok := parsePolicy(raw)
	op := p.Operations[str(record, "intent.operation")]
	return ok && (op.Collection || op.RelatedFrom != "")
}

// parsePolicy reads a retained send policy.
func parsePolicy(raw []byte) (hostsign.Policy, bool) {
	var p hostsign.Policy
	canonical, ok := strings.CutPrefix(string(raw), hostsign.PolicyHeader)
	if !ok || json.Unmarshal([]byte(canonical), &p) != nil {
		return p, false
	}
	return p, true
}

// bindRead finds the latest answered read of the observed object that want accepts and binds it to the pinned send policy and
// realization context of the execution: the policy and the context are pinned and retained, the request is the policy's own for
// the object in the context's scope, and its record is of the form the policy says. collection says the read must be a list.
func bindRead(steps []any, opt Options, o observed, want func(map[string]any) bool, collection bool) (boundRead, string) {
	step, record := latestRead(steps, opt, o, want)
	if record == nil {
		return boundRead{}, ReasonNoSendRecord
	}
	return bindRecord(steps, opt, o, step, record, collection, "")
}

// bindRecord binds one recorded read (of the step it was made in) as bindRead does. relatedID is the identifier in the path of a related
// read, and empty for every other read.
func bindRecord(steps []any, opt Options, o observed, step, record map[string]any, collection bool, relatedID string) (boundRead, string) {
	if status, ok := record["status"].(json.Number); !ok || status.String() != "200" {
		return boundRead{}, ReasonNoSendRecord
	}
	policyDigest := str(record, "policy_digest")
	if !slices.Contains(opt.AcceptedSendPolicies, policyDigest) {
		return boundRead{}, ReasonSendPolicyNotPinned
	}
	sendCtx := opt.ExecutionContexts[str(step, "references.execution_context.digest")]
	evalStep, _ := steps[o.pos].(map[string]any)
	contextDigest := str(sendCtx, "realization_context_digest")
	if contextDigest != str(opt.ExecutionContexts[str(evalStep, "references.execution_context.digest")], "realization_context_digest") ||
		!slices.Contains(opt.AcceptedRealizationContexts, contextDigest) {
		return boundRead{}, ReasonRealizationNotPinned
	}
	policyBytes, reason := retained(opt, policyDigest)
	if reason != "" {
		return boundRead{}, reason
	}
	contextBytes, reason := retained(opt, contextDigest)
	if reason != "" {
		return boundRead{}, reason
	}
	admitted, err := realization.Admit(contextBytes, contextDigest)
	if err != nil {
		return boundRead{}, ReasonTargetMismatch
	}
	p, ok := parsePolicy(policyBytes)
	if !ok {
		return boundRead{}, ReasonTargetMismatch
	}
	op := p.Operations[str(record, "intent.operation")]
	if op.Collection != collection {
		return boundRead{}, ReasonTargetMismatch
	}
	if reason := requested(p, admitted.Context, record, o, relatedID); reason != "" {
		return boundRead{}, reason
	}
	return boundRead{record: record, step: step, policy: p, op: op, pins: []string{"realization_context=" + contextDigest, "send_policy=" + policyDigest}}, ""
}

// requested checks that the recorded request is the pinned policy's read of the requested object, inside the pinned context,
// and that the context's scope is the requested one.
func requested(p hostsign.Policy, c realization.Context, record map[string]any, o observed, relatedID string) string {
	op, known := p.Operations[str(record, "intent.operation")]
	binding, bound := p.Bindings[o.resourceID]
	if !known || !bound || binding != str(record, "intent.binding_digest") {
		return ReasonTargetMismatch
	}
	if len(op.QueryKeys) != 0 && p.RecordVersion == 0 {
		return ReasonQueryMismatch // a query the record does not bind is not a read of this object
	}
	path := ""
	if op.RelatedFrom == "" {
		// the template of the kind the identifier is of: a read the module makes under one operation name for several kinds of object has one
		// template for each, and the binding of one kind is never taken for a read of the path of another
		tmpl, ok := op.TemplateFor(o.resourceID)
		if !ok {
			return ReasonTargetMismatch
		}
		path = strings.Replace(tmpl, "{resource_id}", o.resourceID, 1)
	}
	if (op.RelatedFrom != "") != (relatedID != "") {
		return ReasonTargetMismatch // a related read is bound under the identifier it names, and no other read under one
	}
	if op.RelatedFrom != "" {
		if id, ok := op.RelatedPathID(strings.Replace(op.PathTemplate, "{related_id}", relatedID, 1)); !ok || id != relatedID {
			return ReasonTargetMismatch
		}
		path = strings.Replace(op.PathTemplate, "{related_id}", relatedID, 1)
	}
	host := str(record, "host")
	inside := (&hostsign.Realization{Host: c.Host, BasePath: c.BasePath}).Permits(host, path)
	if _, hasBody := record["request_body_sha256"].(string); hasBody || !inside || sha([]byte(path)) != str(record, "path_sha256") {
		return ReasonTargetMismatch
	}
	if c.ScopeID != o.scope {
		return ReasonScopeMismatch
	}
	if reason := RecordQueryReason(p, op, o.resourceID, c.ScopeID, record); reason != "" {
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

// RecordQueryReason checks the record's form against the pinned policy and, for forms 2 and 3, binds its query to this execution.
// Under a policy whose record_version is 2 or 3 the record must say that version, carry the digest of its headers document if
// and only if the version is 3, and carry the digest of exactly the query this
// execution sent: the one the operation determines from the requested object and the context's scope (ExpectedQuery), not any
// query the operation could allow. An operation whose query is not determined by the execution is not checkable and is refused.
// Under a policy without record_version the record must carry neither member: a record of the other form is not read under
// these rules.
func RecordQueryReason(p hostsign.Policy, op hostsign.OperationPolicy, resourceID, scope string, record map[string]any) string {
	version, hasVersion := record["record_version"]
	query, hasQuery := record["query_sha256"]
	headers, hasHeaders := record["response_headers_sha256"]
	if p.RecordVersion == 0 {
		if hasVersion || hasQuery || hasHeaders {
			return ReasonQueryMismatch
		}
		return ""
	}
	if n, ok := version.(json.Number); !hasVersion || !ok || n.String() != strconv.Itoa(p.RecordVersion) {
		return ReasonQueryMismatch
	}
	if hs, ok := headers.(string); hasHeaders != (p.RecordVersion == hostsign.RecordFormHeaders) || (hasHeaders && (!ok || !digestRE.MatchString(hs))) {
		return ReasonQueryMismatch
	}
	got, ok := query.(string)
	want, determined := op.ExpectedQueryDigest(resourceID, scope)
	if !hasQuery || !ok || !determined || got != want {
		return ReasonQueryMismatch
	}
	return ""
}
