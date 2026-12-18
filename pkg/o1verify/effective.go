// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"centralrelay/pkg/strictjson"
)

// The effective configuration of an observation is a function of the recorded response: the declared fields of the state copied
// as they are, and fields the provider reads back in another shape derived by a rule from one state field. Both are data, a
// profile the operator pins by digest, and one check applies them to every kind of object; nothing in this file knows a field, a
// provider or a resource type. A key the profile does not account for, or a value that is not the one the rules give, leaves the
// claim not established. What the profile cannot say, a value that depends on another read (a list of attachments, say), is not
// derived here: its key is unaccounted for, and the claim says so.

// ProfileKind is the document kind of an effective-configuration profile.
const ProfileKind = "CICEffectiveConfigProfileV1"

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
)

// profileShape is the strict shape of a profile document: unknown or missing keys are refused.
var profileShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "operations": nil, "projection": nil,
		"derivations": {Elem: &strictjson.Shape{
			Keys:     map[string]*strictjson.Shape{"field": nil, "from": nil, "rule": nil},
			Required: []string{"field", "from", "rule"},
		}},
	},
	Required: []string{"kind", "operations", "projection", "derivations"},
}

// derivation fills one effective-configuration field from one state field by a rule.
type derivation struct {
	Field string `json:"field"`
	From  string `json:"from"`
	Rule  string `json:"rule"`
}

// effectiveProfile is a parsed profile.
type effectiveProfile struct {
	Kind        string       `json:"kind"`
	Operations  []string     `json:"operations"`
	Projection  []string     `json:"projection"`
	Derivations []derivation `json:"derivations"`
}

// parseProfile reads and checks a profile document.
func parseProfile(raw []byte) (*effectiveProfile, bool) {
	if strictjson.Scan(raw, profileShape) != nil {
		return nil, false
	}
	var p effectiveProfile
	if json.Unmarshal(raw, &p) != nil || p.Kind != ProfileKind || len(p.Operations) == 0 {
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
		switch d.Rule {
		case RuleRename, RuleBoolFromNonEmpty, RuleBoolInvert:
		default:
			return nil, false
		}
		if d.Field == "" || d.From == "" || derived[d.Field] {
			return nil, false
		}
		derived[d.Field] = true
	}
	return &p, true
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
func (p *effectiveProfile) expected(state map[string]json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, f := range p.Projection {
		if v, ok := state[f]; ok {
			out[f] = v
		}
	}
	for _, d := range p.Derivations {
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
func sameJSON(a, b json.RawMessage) bool {
	decode := func(raw json.RawMessage) (any, bool) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			return nil, false
		}
		return v, true
	}
	x, ok1 := decode(a)
	y, ok2 := decode(b)
	return ok1 && ok2 && reflect.DeepEqual(x, y)
}

// effectiveOutcome is what the check of the effective configuration found over all observations.
type effectiveOutcome struct {
	// checked is false when the operator pinned no profile: there was nothing to check against.
	checked bool
	reason  string
	basis   []string
}

// checkEffective checks the effective configuration of one observation against the pinned profile that names the operation the
// observation was read by. The state is the recorded response, already bound to the observed state; the result is the observation.
func checkEffective(opt Options, operation string, response, result []byte) (string, []string) {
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
	want := matched[0].expected(state)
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
