// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/strictjson"
)

// The effective configuration of an observation is a function of the recorded response: the declared fields of the state copied
// as they are, and fields the provider reads back in another shape derived by a rule from one state field. Both are data, a
// profile the operator pins by digest, and one check applies them to every kind of object; nothing in this file knows a field, a
// provider or a resource type. A key the profile does not account for, or a value that is not the one the rules give, leaves the
// claim not established. A value that depends on another read of the same execution (a list of attachments, say) is derived by the
// select-unique rule from that read's recorded response, and only when the list is proven to be one page: the profile names the
// response header that announces a further page, the record must bind its headers document (record form 3), and the header must be
// absent. A header that is present (more pages) or unobservable establishes nothing: completeness over a chain of pages is not
// claimed, because the chain cannot be checked.

// ProfileKind is the document kind of an effective-configuration profile.
const ProfileKind = "CICEffectiveConfigProfileV1"

// ProfileKindV2 is the document kind of a profile that may also derive a value from a related read: it has every rule of version 1 with the
// meaning version 1 gave it, and one more (RuleSelectRelated). A document of version 1 cannot use it, so what a pinned version 1 profile
// accepts, and the evidence it accepted, are unchanged.
const ProfileKindV2 = "CICEffectiveConfigProfileV2"

// The reasons the effective configuration is not established.
const (
	// ReasonEffectiveProfileNotPinned: no pinned profile names the operation the observation was read by (or more than one does).
	ReasonEffectiveProfileNotPinned = "EFFECTIVE_PROFILE_NOT_PINNED"
	// ReasonEffectiveConfigMismatch: the effective configuration is not the one the pinned profile gives from the recorded response:
	// a key the profile does not account for, a missing key, or a different value.
	ReasonEffectiveConfigMismatch = "EFFECTIVE_CONFIG_MISMATCH"
)

// The derivation rules. The set is closed; a profile that names another is not a profile.
const (
	// RuleRename copies the value of the source field.
	RuleRename = "rename"
	// RuleBoolFromNonEmpty is true when the source field holds something: not null, [], "", {}, 0 or false.
	RuleBoolFromNonEmpty = "bool-from-nonempty"
	// RuleBoolInvert is the negation of the source field's truth: false for anything but the literal true.
	RuleBoolInvert = "bool-invert"
	// RuleSelectUnique takes a member of the one element of a list read that matches all the where-conditions, when the list is
	// proven to be a single page; with no match or several, nothing is derived.
	RuleSelectUnique = "select-unique"
	// RuleSelectRelated (version 2) takes the identifier select-unique would take from the single-page list read, then reads the object that
	// identifier names (the related read of the send policy, under the same step) and derives an object {id, <then_pick>}: the identifier,
	// which the answer must name as its own member then_id, and the number the answer holds as then_pick. With no unique element, an answer
	// of another identity, or a member that is no non-negative number, nothing is derived.
	RuleSelectRelated = "select-related"
)

// The reasons a value that depends on another read cannot be derived.
const (
	// ReasonRelatedReadNotBound: the read the profile names was not recorded by this execution, or is not bound to the pinned documents.
	ReasonRelatedReadNotBound = "RELATED_READ_NOT_BOUND"
	// ReasonListNotComplete: the header that announces a further page is present: the list is not shown to be the whole.
	ReasonListNotComplete = "LIST_NOT_PROVEN_COMPLETE"
	// ReasonHeaderUnobservable: the host did not observe the response's headers, so the list's completeness is unknown.
	ReasonHeaderUnobservable = "HEADER_UNOBSERVABLE"
)

// profileShape is the strict shape of a profile document: unknown or missing keys are refused.
var profileShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "resource_kind": nil, "doc": nil, "operations": nil, "projection": nil,
		"derivations": {Elem: &strictjson.Shape{
			Keys: map[string]*strictjson.Shape{"field": nil, "from": nil, "rule": nil, "read": nil, "where": {Free: true}, "require": {Free: true}, "pick": nil, "pattern": nil,
				"single_page_header": nil, "doc": nil, "then_read": nil, "then_id": nil, "then_pick": nil},
			Required: []string{"field", "rule"},
		}},
	},
	Required: []string{"kind", "operations", "projection", "derivations"},
}

// derivation fills one effective-configuration field by a rule: from one state field, or from another read of the execution.
type derivation struct {
	Field string `json:"field"`
	// From is the state field of a state rule.
	From string `json:"from"`
	Rule string `json:"rule"`
	// The members of select-unique: the send-policy operation of the list read, the equalities an element must satisfy (a string
	// "$resource_id" or "$scope" stands for the requested object and the context's scope), the member of the one element to take,
	// the form that member must have, and the response header that announces a further page.
	Read  string                     `json:"read"`
	Where map[string]json.RawMessage `json:"where"`
	// Require are equalities the one matching element must also satisfy; when it does not, nothing is derived (the element that
	// is unique among the live ones, say, must also be the primary one).
	Require          map[string]json.RawMessage `json:"require"`
	Pick             string                     `json:"pick"`
	Pattern          string                     `json:"pattern"`
	SinglePageHeader string                     `json:"single_page_header"`
	Doc              string                     `json:"doc"`
	// The members of select-related (version 2): the send-policy operation of the related read, the member of its answer that has to be the
	// identifier the list named, and the member whose number is taken.
	ThenRead string `json:"then_read"`
	ThenID   string `json:"then_id"`
	ThenPick string `json:"then_pick"`
}

// effectiveProfile is a parsed profile.
type effectiveProfile struct {
	Kind string `json:"kind"`
	// ResourceKind names the kind of object the profile describes; it is the module's own name for it and is not interpreted here.
	ResourceKind string       `json:"resource_kind"`
	Doc          string       `json:"doc"`
	Operations   []string     `json:"operations"`
	Projection   []string     `json:"projection"`
	Derivations  []derivation `json:"derivations"`
}

// parseProfile reads and checks a profile document.
func parseProfile(raw []byte) (*effectiveProfile, bool) {
	if strictjson.Scan(raw, profileShape) != nil {
		return nil, false
	}
	var p effectiveProfile
	if json.Unmarshal(raw, &p) != nil || (p.Kind != ProfileKind && p.Kind != ProfileKindV2) || len(p.Operations) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, p.Projection...), p.Operations...) {
		if name == "" || strings.ContainsAny(name, "\n\r") {
			return nil, false
		}
	}
	for _, f := range p.Projection {
		if seen[f] {
			return nil, false
		}
		seen[f] = true
	}
	derived := map[string]bool{}
	for _, d := range p.Derivations {
		if d.Rule != RuleSelectRelated && (d.ThenRead != "" || d.ThenID != "" || d.ThenPick != "") {
			return nil, false
		}
		switch d.Rule {
		case RuleSelectRelated:
			if p.Kind != ProfileKindV2 || d.From != "" || d.Read == "" || len(d.Where) == 0 || d.Pick == "" || d.SinglePageHeader == "" || !validWhere(d.Where) ||
				!validWhere(d.Require) || d.ThenRead == "" || d.ThenID == "" || d.ThenPick == "" || d.ThenRead == d.Read || d.Pattern == "" {
				return nil, false
			}
			if _, err := regexp.Compile(d.Pattern); err != nil {
				return nil, false
			}
		case RuleRename, RuleBoolFromNonEmpty, RuleBoolInvert:
			if d.From == "" || d.Read != "" || len(d.Where) != 0 || len(d.Require) != 0 || d.Pick != "" || d.Pattern != "" || d.SinglePageHeader != "" {
				return nil, false
			}
		case RuleSelectUnique:
			if d.From != "" || d.Read == "" || len(d.Where) == 0 || d.Pick == "" || d.SinglePageHeader == "" || !validWhere(d.Where) || !validWhere(d.Require) {
				return nil, false
			}
			if d.Pattern != "" {
				if _, err := regexp.Compile(d.Pattern); err != nil {
					return nil, false
				}
			}
		default:
			return nil, false
		}
		if d.Field == "" || derived[d.Field] {
			return nil, false
		}
		derived[d.Field] = true
	}
	return &p, true
}

// validWhere accepts only conditions that compare a member to a scalar: a string, a number or a boolean.
func validWhere(w map[string]json.RawMessage) bool {
	for k, v := range w {
		if k == "" {
			return false
		}
		t := strings.TrimSpace(string(v))
		if t == "" || t == "null" || t[0] == '{' || t[0] == '[' {
			return false
		}
	}
	return true
}

// jsonNonEmpty reports whether a JSON value counts as present: false for null, [], "", {}, 0 and false, judged on the text with
// outer whitespace trimmed, so an empty container written with inner whitespace counts as non-empty.
func jsonNonEmpty(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "[]", `""`, "{}", "0", "false":
		return false
	}
	return true
}

// expected computes the effective configuration the profile gives from a state document: the projected fields that are present,
// then the derived ones whose source is present (a partial read never fabricates a value).
func (p *effectiveProfile) expected(state, related map[string]json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, f := range p.Projection {
		if v, ok := state[f]; ok {
			out[f] = v
		}
	}
	for _, d := range p.Derivations {
		if d.Rule == RuleSelectUnique || d.Rule == RuleSelectRelated {
			if v, ok := related[d.Field]; ok {
				out[d.Field] = v
			}
			continue
		}
		src, ok := state[d.From]
		if !ok {
			continue
		}
		switch d.Rule {
		case RuleRename:
			out[d.Field] = src
		case RuleBoolFromNonEmpty:
			out[d.Field] = boolLiteral(jsonNonEmpty(src))
		case RuleBoolInvert:
			out[d.Field] = boolLiteral(strings.TrimSpace(string(src)) != "true")
		}
	}
	return out
}

// boolLiteral is the JSON literal of b.
func boolLiteral(b bool) json.RawMessage {
	if b {
		return json.RawMessage("true")
	}
	return json.RawMessage("false")
}

// members decodes a JSON object into its members, keeping each value's bytes.
func members(raw []byte) (map[string]json.RawMessage, bool) {
	if strictjson.Unique(raw) != nil {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// sameJSON reports whether two JSON values are the same document, numbers compared by their written form.
func sameJSON(a, b json.RawMessage) bool { return resolutionjudge.SameJSON(a, b) }

// effectiveOutcome is what the check of the effective configuration found over all observations.
type effectiveOutcome struct {
	// checked is false when the operator pinned no profile: there was nothing to check against.
	checked bool
	reason  string
	basis   []string
}

// checkEffective checks the effective configuration of one observation against the pinned profile that names the operation the
// observation was read by. The state is the recorded response, already bound to the observed state; the result is the observation.
func checkEffective(steps []any, opt Options, o observed, operation string, response, result []byte) (string, []string) {
	var matched []*effectiveProfile
	var digests []string
	for _, d := range opt.AcceptedEffectiveConfigProfiles {
		raw, reason := retained(opt, d)
		if reason != "" {
			return reason, nil
		}
		if p, ok := parseProfile(raw); ok && slices.Contains(p.Operations, operation) {
			matched, digests = append(matched, p), append(digests, d)
		}
	}
	if len(matched) != 1 {
		return ReasonEffectiveProfileNotPinned, nil
	}
	state, ok := members(response)
	if !ok {
		return ReasonDuplicateKey, nil
	}
	var obs map[string]json.RawMessage
	if doc, ok := members(result); ok {
		obs = doc
	}
	got, ok := members(obs["effective_config"])
	if !ok {
		return ReasonEffectiveConfigMismatch, nil
	}
	related := map[string]json.RawMessage{}
	for _, d := range matched[0].Derivations {
		if d.Rule != RuleSelectUnique && d.Rule != RuleSelectRelated {
			continue
		}
		relatedFn := relatedValue
		if d.Rule == RuleSelectRelated {
			relatedFn = relatedChainValue
		}
		v, found, reason := relatedFn(steps, opt, o, d)
		if reason != "" {
			return reason, nil
		}
		if found {
			related[d.Field] = v
		}
	}
	want := matched[0].expected(state, related)
	if len(got) != len(want) {
		return ReasonEffectiveConfigMismatch, nil
	}
	for k, w := range want {
		if g, present := got[k]; !present || !sameJSON(g, w) {
			return ReasonEffectiveConfigMismatch, nil
		}
	}
	return "", []string{"effective_config_profile=" + digests[0]}
}

// relatedValue derives the value of a select-unique derivation from the list read of this execution that the profile names. The
// read must be bound as any read is (pinned policy and context, the policy's own request for the object, a record of the form the
// policy says), its response retained, and the header the profile names must be proven absent in the headers document that is bound
// to the same interaction and response. found is false when the list has no single matching element: nothing is derived, and a
// module that derived something has not followed the profile.
func relatedValue(steps []any, opt Options, o observed, d derivation) (value json.RawMessage, found bool, reason string) {
	read, reason := bindRead(steps, opt, o, func(r map[string]any) bool { return str(r, "intent.operation") == d.Read }, true)
	if reason != "" {
		if reason == ReasonNoSendRecord {
			reason = ReasonRelatedReadNotBound
		}
		return nil, false, reason
	}
	states, reason := headerStates(opt, read.policy, read.record)
	if reason != "" {
		return nil, false, reason
	}
	h, recorded := states[d.SinglePageHeader]
	switch {
	case !recorded:
		return nil, false, ReasonHeadersNotRecorded
	case h.State == "unobservable":
		return nil, false, ReasonHeaderUnobservable
	case h.State != "absent":
		return nil, false, ReasonListNotComplete
	}
	raw, reason := retained(opt, str(read.record, "response_body_sha256"))
	if reason != "" {
		return nil, false, reason
	}
	if strictjson.Unique(raw) != nil {
		return nil, false, ReasonDuplicateKey
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil, false, ReasonTargetMismatch
	}
	want, need := bindConditions(d.Where, o), bindConditions(d.Require, o)
	v, ok := resolutionjudge.SelectUnique(list, want, need, d.Pick, d.Pattern)
	if !ok {
		return nil, false, "" // no single matching element, or it is not the one required: nothing is derived
	}
	return v, true, ""
}

// quoted is the JSON string of s.
func quoted(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// bindConditions replaces the placeholders of a condition list by the requested object and the context's scope.
func bindConditions(in map[string]json.RawMessage, o observed) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		switch strings.Trim(string(v), `"`) {
		case "$resource_id":
			v = quoted(o.resourceID)
		case "$scope":
			v = quoted(o.scope)
		}
		out[k] = v
	}
	return out
}

// relatedChainValue derives the value of a select-related derivation. The list read is bound and proven to be one page exactly as
// relatedValue does, and the identifier is the one select-unique takes from it; then the related read the profile names is found in the SAME
// step, after the list read in the step's own order, as the read whose path is the policy's template with that identifier. It is bound as any
// read is (the pinned policy and context, the policy's own request for the object in the context's scope, the form the policy says), its
// answer is retained, names the identifier as its own member, and holds the number the profile picks. The value is {id, <then_pick>}. What
// is not shown is not derived (found is false): a missing related read, an identifier that is not the one the list named, an answer of another
// identity and a member that is no non-negative number each leave the field out, so a module that reported one has not followed the profile.
func relatedChainValue(steps []any, opt Options, o observed, d derivation) (value json.RawMessage, found bool, reason string) {
	listRead, reason := bindRead(steps, opt, o, func(r map[string]any) bool { return str(r, "intent.operation") == d.Read }, true)
	if reason != "" {
		if reason == ReasonNoSendRecord {
			reason = ReasonRelatedReadNotBound
		}
		return nil, false, reason
	}
	id, ok, reason := listIdentifier(opt, listRead, o, d)
	if reason != "" || !ok {
		return nil, false, reason
	}
	op, known := listRead.policy.Operations[d.ThenRead]
	if !known || op.RelatedFrom != d.Read || op.RelatedPick != d.Pick {
		return nil, false, ReasonRelatedReadNotBound
	}
	relatedPath := strings.Replace(op.PathTemplate, "{related_id}", id, 1)
	hostRecords := opt.HostInteractions[str(listRead.step, "references.host_interactions.digest")]
	listAt := -1
	for i, r := range hostRecords {
		if reflect.ValueOf(r).Pointer() == reflect.ValueOf(listRead.record).Pointer() { // the very record the list read was bound to
			listAt = i
		}
	}
	var read map[string]any
	for i := len(hostRecords) - 1; i > listAt && listAt >= 0; i-- {
		r := hostRecords[i]
		if str(r, "decision") == "allowed" && str(r, "method") == "GET" && str(r, "intent.resource_id") == o.resourceID && str(r, "intent.operation") == d.ThenRead &&
			str(r, "path_sha256") == sha([]byte(relatedPath)) {
			read = r
			break
		}
	}
	if read == nil {
		return nil, false, ReasonRelatedReadNotBound
	}
	bound, reason := bindRecord(steps, opt, o, listRead.step, read, false, id)
	if reason != "" {
		if reason == ReasonNoSendRecord {
			reason = ReasonRelatedReadNotBound
		}
		return nil, false, reason
	}
	if bound.policy.Digest() != listRead.policy.Digest() {
		return nil, false, ReasonRelatedReadNotBound
	}
	raw, reason := retained(opt, str(bound.record, "response_body_sha256"))
	if reason != "" {
		return nil, false, reason
	}
	answer, ok := members(raw)
	if !ok {
		return nil, false, ReasonDuplicateKey
	}
	var named string
	if json.Unmarshal(answer[d.ThenID], &named) != nil || named != id {
		return nil, false, ""
	}
	n, isNumber := answer[d.ThenPick]
	if t := strings.TrimSpace(string(n)); !isNumber || t == "" || t[0] == '-' || t[0] == '"' || t == "null" || t[0] == '{' || t[0] == '[' || t == "true" || t == "false" {
		return nil, false, ""
	}
	out, _ := json.Marshal(map[string]json.RawMessage{"id": quoted(id), d.ThenPick: n})
	return out, true, ""
}

// listIdentifier is the identifier the single-page list read names under the profile's conditions: the checks relatedValue makes of the
// list, with the member as a string. ok is false when no unique element names one.
func listIdentifier(opt Options, read boundRead, o observed, d derivation) (id string, ok bool, reason string) {
	states, reason := headerStates(opt, read.policy, read.record)
	if reason != "" {
		return "", false, reason
	}
	h, recorded := states[d.SinglePageHeader]
	switch {
	case !recorded:
		return "", false, ReasonHeadersNotRecorded
	case h.State == "unobservable":
		return "", false, ReasonHeaderUnobservable
	case h.State != "absent":
		return "", false, ReasonListNotComplete
	}
	raw, reason := retained(opt, str(read.record, "response_body_sha256"))
	if reason != "" {
		return "", false, reason
	}
	if strictjson.Unique(raw) != nil {
		return "", false, ReasonDuplicateKey
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return "", false, ReasonTargetMismatch
	}
	v, found := resolutionjudge.SelectUnique(list, bindConditions(d.Where, o), bindConditions(d.Require, o), d.Pick, d.Pattern)
	if !found || json.Unmarshal(v, &id) != nil || id == "" {
		return "", false, ""
	}
	return id, true, ""
}
