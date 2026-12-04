// Package observation is the Relay's observation admission (O-2 B1): the step between a provider's raw observe answer and a
// state the rest of the pipeline may reason about.
//
// An observe answer is accepted only if (1) it is the object that was asked for, in the scope the realization context names
// (realization.Context.CheckObservation: a successful HTTP answer does not prove the right infrastructure object was observed),
// and then (2) its COVERAGE is derived: per config field, whether it was observed, authoritatively absent, unobserved or unknown.
//
// The coverage rules are the PROVIDER's semantics, supplied as data (Rules) that the operator pins by digest; the Relay applies
// them generically and invents none. The module's own normalizeObserved is the reference these rules were taken from and the
// shared VCN fixture is the differential check. The derivation follows one principle: the absence of a field is not proof of its
// absence from the infrastructure. A field omitted from the answer is "absent" only where the provider's rules say omission means
// "not set"; everywhere else it is "unknown". A value that could not be obtained is "unobserved", never a default. An error
// answer is not authoritative about any field: a transport failure leaves everything "unobserved", any other error leaves
// everything "unknown" (a 404 is the same for a deleted and for a forbidden resource).
//
// Every derived path carries its BASIS, so the derivation can be re-run independently from the answer and the rules (Rederive).
package observation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"centralrelay/pkg/realization"
	"centralrelay/pkg/strictjson"
)

// Coverage is how much of one field a read actually observed.
type Coverage string

// The four coverage values (the Engine's vocabulary).
const (
	// Observed: the field is in the answer with the type the rules say.
	Observed Coverage = "observed"
	// Absent: the provider omitted the field and, for this field, omission means "not set".
	Absent Coverage = "absent"
	// Unobserved: the value could not be obtained (no answer, an input-only field, a missing derivation source).
	Unobserved Coverage = "unobserved"
	// Unknown: something was read but cannot be trusted, or an omission is not declared to mean "not set".
	Unknown Coverage = "unknown"
)

// Bases explain why a path has its coverage.
const (
	// basisPresentTyped: the field is in the answer with the declared type.
	basisPresentTyped = "present-with-the-declared-type"
	// basisWrongType: the field is in the answer with another type.
	basisWrongType = "present-with-another-type"
	// basisOmittedUnset: omitted, and the provider's rules say omission means not set.
	basisOmittedUnset = "omitted-and-omission-means-not-set"
	// basisOmittedOther: omitted, and omission is not declared to mean not set.
	basisOmittedOther = "omitted-and-omission-is-not-declared-to-mean-not-set"
	// basisInputOnly: an input-only field is not returned by a read.
	basisInputOnly = "input-only-not-returned-by-a-read"
	// basisSourcePresent: derived, and its source is present.
	basisSourcePresent = "derived-and-the-source-is-present"
	// basisSourceMissing: derived, and its source is missing.
	basisSourceMissing = "derived-and-the-source-is-missing"
	// basisSourceInvalid: derived, but the source is null, of another type or has an invalid element: nothing can be derived from it.
	basisSourceInvalid = "derived-but-the-source-is-null-or-invalid"
	// basisNoAnswer: the request got no answer.
	basisNoAnswer = "no-answer"
	// basisErrorAnswer: an error answer is not authoritative.
	basisErrorAnswer = "error-answer-is-not-authoritative"
	// basisNotAnObjectBody: the state is not an object.
	basisNotAnObjectBody = "the-state-is-not-an-object"
)

// FieldRule is one config field's coverage rule.
type FieldRule struct {
	Name             string `json:"name"`
	JSONType         string `json:"json_type"`
	InputOnly        bool   `json:"input_only"`
	DerivedFrom      string `json:"derived_from,omitempty"`
	UnsetWhenOmitted bool   `json:"unset_when_omitted,omitempty"`
	// DerivedSourceType is the JSON type the derivation source must have (required when DerivedFrom is set).
	DerivedSourceType string `json:"derived_source_type,omitempty"`
	// DerivedSourceItems, "cidr" or "", is what every element of an array source must be.
	DerivedSourceItems string `json:"derived_source_items,omitempty"`
}

// KindRules are the rules of one resource kind.
type KindRules struct {
	Kind   string      `json:"kind"`
	Fields []FieldRule `json:"fields"`
}

// Rules is the provider's coverage rule set, pinned by the operator by the digest of its exact bytes.
type Rules struct {
	Kind    string      `json:"kind"`
	Version int         `json:"version"`
	Kinds   []KindRules `json:"kinds"`
	digest  string
}

// rulesShape is the exact wire shape of the rules file.
var rulesShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"kind": nil, "version": nil, "kinds": {Elem: &strictjson.Shape{
		Keys: map[string]*strictjson.Shape{"kind": nil, "fields": {Elem: &strictjson.Shape{
			Keys:     map[string]*strictjson.Shape{"name": nil, "json_type": nil, "input_only": nil, "derived_from": nil, "unset_when_omitted": nil, "derived_source_type": nil, "derived_source_items": nil},
			Required: []string{"name", "json_type", "input_only"}}}},
		Required: []string{"kind", "fields"}}}},
	Required: []string{"kind", "version", "kinds"},
}

// jsonTypes are the JSON types a rule may name ("" matches anything).
var jsonTypes = map[string]bool{"": true, "string": true, "integer": true, "number": true, "boolean": true, "array": true, "object": true}

// ParseRules reads rules strictly and checks them against the operator's pinned digest (first, on the raw bytes). The pin is
// required: rules that nobody pinned are not the provider's semantics.
func ParseRules(raw []byte, pinnedDigest string) (*Rules, error) {
	sum := sha256.Sum256(raw)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if pinnedDigest == "" || got != pinnedDigest {
		return nil, fmt.Errorf("RULES_NOT_PINNED: the rules are %s, the operator pinned %q", got, pinnedDigest)
	}
	if err := strictjson.Scan(raw, rulesShape); err != nil {
		return nil, fmt.Errorf("RULES_INVALID: %v", err)
	}
	var r Rules
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("RULES_INVALID: %v", err)
	}
	if r.Kind != "CICCoverageRules" || r.Version != 1 {
		return nil, errors.New("RULES_INVALID: kind must be CICCoverageRules and version 1")
	}
	seenKind := map[string]bool{}
	for _, k := range r.Kinds {
		if k.Kind == "" || seenKind[k.Kind] {
			return nil, fmt.Errorf("RULES_INVALID: kind %q is empty or repeated", k.Kind)
		}
		seenKind[k.Kind] = true
		names := map[string]bool{}
		for _, f := range k.Fields {
			if f.Name == "" || names[f.Name] || !jsonTypes[f.JSONType] {
				return nil, fmt.Errorf("RULES_INVALID: %s: field %q is empty, repeated or has an unknown json_type", k.Kind, f.Name)
			}
			names[f.Name] = true
		}
		for _, f := range k.Fields {
			if f.DerivedFrom != "" && (f.DerivedSourceType == "" || !jsonTypes[f.DerivedSourceType]) {
				return nil, fmt.Errorf("RULES_INVALID: %s: derived field %q does not name a valid derived_source_type", k.Kind, f.Name)
			}
			if f.DerivedSourceItems != "" && f.DerivedSourceItems != "cidr" {
				return nil, fmt.Errorf("RULES_INVALID: %s: field %q has an unknown derived_source_items", k.Kind, f.Name)
			}
			if f.DerivedFrom != "" && f.UnsetWhenOmitted {
				return nil, fmt.Errorf("RULES_INVALID: %s: field %q is both derived and unset-when-omitted", k.Kind, f.Name)
			}
		}
	}
	// the fields of every kind are kept in name order, so that every derivation lists its paths in one order
	for i := range r.Kinds {
		byName := map[string]FieldRule{}
		names := make([]string, 0, len(r.Kinds[i].Fields))
		for _, f := range r.Kinds[i].Fields {
			byName[f.Name] = f
			names = append(names, f.Name)
		}
		sort.Strings(names)
		for j, n := range names {
			r.Kinds[i].Fields[j] = byName[n]
		}
	}
	r.digest = got
	return &r, nil
}

// Digest is the digest of the rules the operator pinned.
func (r *Rules) Digest() string { return r.digest }

// forKind returns the rules of one kind.
func (r *Rules) forKind(kind string) (KindRules, bool) {
	for _, k := range r.Kinds {
		if k.Kind == kind {
			return k, true
		}
	}
	return KindRules{}, false
}

// Outcome is what a read produced: an observe result (the module's `result` member as JSON), or a failure.
type Outcome struct {
	// Result is the observe result `{"state":…,"effective_config":…,"provider_metadata":…}`; nil when the read failed.
	Result []byte
	// ErrorClass is the provider error class of a failed read ("transport", "not-found", "provider", …); "" for a result.
	ErrorClass string
}

// PathCoverage is one path's coverage and the reason for it.
type PathCoverage struct {
	Path     string   `json:"path"`
	Coverage Coverage `json:"coverage"`
	Basis    string   `json:"basis"`
}

// Accepted is an admitted observation: its coverage, the evidence the derivation rests on, and what it is bound to.
type Accepted struct {
	Kind              string
	ResourceID        string
	Paths             []PathCoverage // sorted by path
	State             map[string]json.RawMessage
	EffectiveConfig   map[string]json.RawMessage
	HasState          bool   // false: no state was admitted (the read failed or was untrustworthy), only the coverage says so
	ObservationDigest string // sha256 of the exact result bytes ("" when there was none)
	RulesDigest       string
	DerivationDigest  string // digest of the (path, coverage, basis) list: what an independent re-derivation must reproduce
}

// Coverage returns the coverage map keyed by path, the form the Engine's Observation takes.
func (a *Accepted) Coverage() map[string]Coverage {
	m := map[string]Coverage{}
	for _, p := range a.Paths {
		m[p.Path] = p.Coverage
	}
	return m
}

// Identity errors carry the realization package's codes; the rest are these.
const (
	// CodeKindUnknown: the rules have no entry for the kind.
	CodeKindUnknown = "OBSERVATION_KIND_UNKNOWN"
	// CodeResultInvalid: the observe result cannot be read at all.
	CodeResultInvalid = "OBSERVATION_RESULT_INVALID"
)

// isNull reports whether a raw JSON value is the literal null.
func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

// typeMatches is the coarse JSON-type check of the rules ("" matches anything).
func typeMatches(want string, raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 {
		return false
	}
	switch want {
	case "string":
		return s[0] == '"'
	case "array":
		return s[0] == '['
	case "object":
		return s[0] == '{'
	case "boolean":
		return string(s) == "true" || string(s) == "false"
	case "integer", "number":
		return s[0] == '-' || (s[0] >= '0' && s[0] <= '9')
	}
	return true
}

// sourceValid reports whether a derivation source can be trusted: not null, of the declared type and, for an array with declared
// items, made only of valid elements. Presence alone is not evidence.
func sourceValid(f FieldRule, raw json.RawMessage) bool {
	if isNull(raw) || !typeMatches(f.DerivedSourceType, raw) {
		return false
	}
	if f.DerivedSourceItems != "cidr" {
		return true
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return false
	}
	for _, it := range items {
		var s string
		if err := json.Unmarshal(it, &s); err != nil {
			return false
		}
		if _, err := netip.ParsePrefix(s); err != nil {
			return false
		}
	}
	return true
}

// all gives every field of a kind the same coverage and basis.
func all(k KindRules, c Coverage, basis string) []PathCoverage {
	out := make([]PathCoverage, 0, len(k.Fields))
	for _, f := range k.Fields {
		out = append(out, PathCoverage{Path: "/" + f.Name, Coverage: c, Basis: basis})
	}
	return out
}

// derive computes the coverage of every field of a kind from the read outcome. It is pure.
func derive(k KindRules, o Outcome, state map[string]json.RawMessage, stateOK bool) []PathCoverage {
	if o.Result == nil {
		if o.ErrorClass == "transport" {
			return all(k, Unobserved, basisNoAnswer)
		}
		return all(k, Unknown, basisErrorAnswer)
	}
	if !stateOK {
		return all(k, Unknown, basisNotAnObjectBody)
	}
	out := make([]PathCoverage, 0, len(k.Fields))
	for _, f := range k.Fields {
		path := "/" + f.Name
		if f.DerivedFrom != "" {
			src, has := state[f.DerivedFrom]
			switch {
			case !has:
				out = append(out, PathCoverage{path, Unobserved, basisSourceMissing})
			case sourceValid(f, src):
				out = append(out, PathCoverage{path, Observed, basisSourcePresent})
			default:
				out = append(out, PathCoverage{path, Unknown, basisSourceInvalid})
			}
			continue
		}
		if f.InputOnly {
			out = append(out, PathCoverage{path, Unobserved, basisInputOnly})
			continue
		}
		raw, present := state[f.Name]
		switch {
		case !present || isNull(raw):
			if f.UnsetWhenOmitted {
				out = append(out, PathCoverage{path, Absent, basisOmittedUnset})
			} else {
				out = append(out, PathCoverage{path, Unknown, basisOmittedOther})
			}
		case typeMatches(f.JSONType, raw):
			out = append(out, PathCoverage{path, Observed, basisPresentTyped})
		default:
			out = append(out, PathCoverage{path, Unknown, basisWrongType})
		}
	}
	return out
}

// digestPaths is the digest of the (path, coverage, basis) list.
func digestPaths(ps []PathCoverage) string {
	var b strings.Builder
	b.WriteString("CICCOVERAGEv1\n")
	for _, p := range ps {
		b.WriteString(p.Path + "=" + string(p.Coverage) + ";" + p.Basis + "\n")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// decodeState reads the `state` member of an observe result; ok=false when there is none or it is not an object.
func decodeState(result []byte) (map[string]json.RawMessage, map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(result))
	var r struct {
		State           json.RawMessage            `json:"state"`
		EffectiveConfig map[string]json.RawMessage `json:"effective_config"`
	}
	if err := dec.Decode(&r); err != nil {
		return nil, nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, false
	}
	var st map[string]json.RawMessage
	if err := json.Unmarshal(r.State, &st); err != nil || st == nil {
		return nil, nil, false
	}
	return st, r.EffectiveConfig, true
}

// Accept admits an observation. For a successful read the identity check comes FIRST and its failure refuses the observation
// outright (no coverage is produced for an object that was not the one asked for, or that lies in another scope). A failed read
// is not refused: it is admitted as "no state", with a coverage that says nothing was authoritatively seen.
func Accept(rules *Rules, kind, requestedResourceID string, scope realization.Context, o Outcome) (*Accepted, error) {
	k, ok := rules.forKind(kind)
	if !ok {
		return nil, fmt.Errorf("%s: no coverage rules for kind %q", CodeKindUnknown, kind)
	}
	acc := &Accepted{Kind: kind, ResourceID: requestedResourceID, RulesDigest: rules.Digest()}
	if o.Result == nil {
		acc.Paths = derive(k, o, nil, false)
		acc.DerivationDigest = digestPaths(acc.Paths)
		return acc, nil
	}
	sum := sha256.Sum256(o.Result)
	acc.ObservationDigest = "sha256:" + hex.EncodeToString(sum[:])
	// a key that occurs twice gives different readers different documents: nothing is derived from such an answer
	if err := strictjson.Unique(o.Result); errors.Is(err, strictjson.ErrDuplicate) || errors.Is(err, strictjson.ErrDepth) {
		return nil, fmt.Errorf("%s: the observe result is ambiguous: %v", CodeResultInvalid, err)
	}
	if err := scope.CheckObservation(requestedResourceID, o.Result); err != nil {
		return nil, err
	}
	state, eff, ok := decodeState(o.Result)
	if !ok {
		return nil, fmt.Errorf("%s: the observe result has no readable state", CodeResultInvalid)
	}
	acc.State, acc.EffectiveConfig, acc.HasState = state, eff, true
	acc.Paths = derive(k, o, state, true)
	acc.DerivationDigest = digestPaths(acc.Paths)
	return acc, nil
}

// Rederive re-runs the derivation from the answer and the rules alone and reports whether it reproduces a claimed observation:
// the check an independent party makes of the Relay's coverage.
func Rederive(rules *Rules, kind string, o Outcome, claimed *Accepted) error {
	k, ok := rules.forKind(kind)
	if !ok {
		return fmt.Errorf("%s: no coverage rules for kind %q", CodeKindUnknown, kind)
	}
	var state map[string]json.RawMessage
	stateOK := false
	if o.Result != nil {
		state, _, stateOK = decodeState(o.Result)
	}
	paths := derive(k, o, state, stateOK)
	claimedPaths := claimed.Paths
	if digestPaths(paths) != digestPaths(claimedPaths) {
		return errors.New("DERIVATION_MISMATCH: the claimed coverage is not what the answer and the rules give")
	}
	if claimed.DerivationDigest != digestPaths(paths) {
		return errors.New("DERIVATION_DIGEST_MISMATCH: the claimed derivation digest is not the digest of its own paths")
	}
	if claimed.RulesDigest != rules.Digest() {
		return errors.New("RULES_DIGEST_MISMATCH: the observation was derived under other rules")
	}
	return nil
}
