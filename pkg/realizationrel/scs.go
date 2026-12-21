package realizationrel

import (
	"encoding/json"
	"fmt"

	"centralrelay/pkg/strictjson"
)

// KindSCS is the wire kind of the semantic change set.
const KindSCS = "CICSCSV1"

// Change is one approved change of a logical path. A change without From adds the path; one without To removes it.
type Change struct {
	From    any
	HasFrom bool
	To      any
	HasTo   bool
}

// SCS is the semantic change set: what the owner approves (changes) and what must stay as observed (preserve, with the
// observed value). Paths are logical.
type SCS struct {
	Changes  map[string]Change
	Preserve map[string]any
}

// scsShape is the strict JSON shape of an SCS: unknown or missing keys are refused.
var scsShape = &strictjson.Shape{
	Keys:     map[string]*strictjson.Shape{"kind": nil, "changes": {Free: true}, "preserve": {Free: true}},
	Required: []string{"kind", "changes", "preserve"},
}

// changeShape is the strict JSON shape of one change: only from and to.
var changeShape = &strictjson.Shape{Keys: map[string]*strictjson.Shape{"from": nil, "to": nil}}

// badSCS builds the SCS_MALFORMED refusal.
func badSCS(format string, a ...any) error { return refuse(CodeSCSMalformed, format, a...) }

// ParseSCS reads an SCS strictly: unknown or duplicate keys, a change that is not {from,to}, a float or an invalid path are refused.
func ParseSCS(raw []byte) (*SCS, error) {
	if err := scanNumbers(raw); err != nil {
		return nil, reclass(CodeSCSMalformed, "scs", err)
	}
	if err := strictjson.Unique(raw); err != nil {
		return nil, badSCS("%v", err)
	}
	if err := strictjson.Scan(raw, scsShape); err != nil {
		return nil, badSCS("%v", err)
	}
	var w struct {
		Kind     *string                    `json:"kind"`
		Changes  map[string]json.RawMessage `json:"changes"`
		Preserve map[string]json.RawMessage `json:"preserve"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, badSCS("%v", err)
	}
	if w.Kind == nil || *w.Kind != KindSCS || w.Changes == nil || w.Preserve == nil {
		return nil, badSCS("kind must be %s and changes and preserve must be objects", KindSCS)
	}
	s := &SCS{Changes: map[string]Change{}, Preserve: map[string]any{}}
	for p, cr := range w.Changes {
		if err := strictjson.Scan(cr, changeShape); err != nil {
			return nil, badSCS("change %q: %v", p, err)
		}
		var parts map[string]json.RawMessage
		if err := json.Unmarshal(cr, &parts); err != nil {
			return nil, badSCS("change %q: %v", p, err)
		}
		var ch Change
		var err error
		if r, ok := parts["from"]; ok {
			ch.HasFrom = true
			if ch.From, err = decodeValue(r); err != nil {
				return nil, reclass(CodeSCSMalformed, fmt.Sprintf("change %q from", p), err)
			}
		}
		if r, ok := parts["to"]; ok {
			ch.HasTo = true
			if ch.To, err = decodeValue(r); err != nil {
				return nil, reclass(CodeSCSMalformed, fmt.Sprintf("change %q to", p), err)
			}
		}
		s.Changes[p] = ch
	}
	for p, r := range w.Preserve {
		v, err := decodeValue(r)
		if err != nil {
			return nil, reclass(CodeSCSMalformed, fmt.Sprintf("preserve %q", p), err)
		}
		s.Preserve[p] = v
	}
	if _, err := s.normalize(); err != nil {
		return nil, err
	}
	return s, nil
}

// normalize validates paths and values and returns a deep, closed-form copy.
func (s *SCS) normalize() (*SCS, error) {
	out := &SCS{Changes: map[string]Change{}, Preserve: map[string]any{}}
	for p, ch := range s.Changes {
		if !validConcrete(p) {
			return nil, badSCS("change path %q is not a valid concrete path", p)
		}
		if !ch.HasFrom && !ch.HasTo {
			return nil, badSCS("change %q has neither from nor to", p)
		}
		var err error
		n := Change{HasFrom: ch.HasFrom, HasTo: ch.HasTo}
		if ch.HasFrom {
			if n.From, err = normalizeValue(ch.From, 0); err != nil {
				return nil, reclass(CodeSCSMalformed, fmt.Sprintf("change %q from", p), err)
			}
		}
		if ch.HasTo {
			if n.To, err = normalizeValue(ch.To, 0); err != nil {
				return nil, reclass(CodeSCSMalformed, fmt.Sprintf("change %q to", p), err)
			}
		}
		out.Changes[p] = n
	}
	for p, v := range s.Preserve {
		if !validConcrete(p) {
			return nil, badSCS("preserve path %q is not a valid concrete path", p)
		}
		n, err := normalizeValue(v, 0)
		if err != nil {
			return nil, reclass(CodeSCSMalformed, fmt.Sprintf("preserve %q", p), err)
		}
		out.Preserve[p] = n
	}
	return out, nil
}

// Canonical returns the canonical bytes of the SCS (sorted keys, no whitespace; an absent from or to is omitted).
func (s *SCS) Canonical() ([]byte, error) {
	n, err := s.normalize()
	if err != nil {
		return nil, err
	}
	changes := map[string]any{}
	for p, ch := range n.Changes {
		e := map[string]any{}
		if ch.HasFrom {
			e["from"] = ch.From
		}
		if ch.HasTo {
			e["to"] = ch.To
		}
		changes[p] = e
	}
	preserve := map[string]any{}
	for p, v := range n.Preserve {
		preserve[p] = v
	}
	return canonicalBytes(map[string]any{"kind": KindSCS, "changes": changes, "preserve": preserve})
}

// Digest is the scs_digest a Decision carries: sha256 of the canonical bytes.
func (s *SCS) Digest() (string, error) {
	b, err := s.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// normalizeObserved validates an observed projection: logical concrete paths to values in the closed form.
func normalizeObserved(observed map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(observed))
	for p, v := range observed {
		if !validConcrete(p) {
			return nil, refuse(CodeObservedMalformed, "observed path %q is not a valid concrete path", p)
		}
		n, err := normalizeValue(v, 0)
		if err != nil {
			return nil, reclass(CodeObservedMalformed, fmt.Sprintf("observed %q", p), err)
		}
		out[p] = n
	}
	return out, nil
}

// ParseObserved reads an observed projection (a JSON object of logical path to value) strictly.
func ParseObserved(raw []byte) (map[string]any, error) {
	v, err := decodeValue(raw)
	if err != nil {
		return nil, reclass(CodeObservedMalformed, "observed", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, refuse(CodeObservedMalformed, "observed must be a JSON object")
	}
	return normalizeObserved(m)
}

// WithCorrelation returns the desired state the host derives a create from when the create carries a correlation marker: the SCS the
// caller presented plus one more addition, the marker at its logical path. The marker (the digest of the Approval) is not known when
// the desired state is written and digested, so the host puts it in; a desired state that already says anything about that path is
// refused, so that no caller can choose or hide the marker. The SCS the Decision digests is never changed.
func (s *SCS) WithCorrelation(path, value string) (*SCS, error) {
	if path == "" {
		return s, nil
	}
	if value == "" {
		return nil, badSCS("the correlation marker at %q has no value", path)
	}
	if _, has := s.Changes[path]; has {
		return nil, badSCS("the desired state already sets %q, the path of the correlation marker the host adds", path)
	}
	if _, has := s.Preserve[path]; has {
		return nil, badSCS("the desired state already names %q, the path of the correlation marker the host adds", path)
	}
	out := &SCS{Changes: make(map[string]Change, len(s.Changes)+1), Preserve: s.Preserve}
	for k, v := range s.Changes {
		out.Changes[k] = v
	}
	out.Changes[path] = Change{To: value, HasTo: true}
	return out, nil
}

// WithResolved returns the SCS with the value of the change at path replaced by value: the one place a reference the approver signed (a
// logical name) becomes the provider identifier the host took from verified evidence. The change must exist, set the member ("to") and not
// name a "from", and the value must be a non-empty string. The SCS the Decision digests is never changed.
func (s *SCS) WithResolved(path, value string) (*SCS, error) {
	ch, has := s.Changes[path]
	if !has || !ch.HasTo || ch.HasFrom || value == "" {
		return nil, badSCS("the desired state has no plain addition at %q to resolve a reference in", path)
	}
	if _, isStr := ch.To.(string); !isStr {
		return nil, badSCS("the value at %q is not a string reference", path)
	}
	out := &SCS{Changes: make(map[string]Change, len(s.Changes)), Preserve: s.Preserve}
	for k, v := range s.Changes {
		out.Changes[k] = v
	}
	out.Changes[path] = Change{To: value, HasTo: true}
	return out, nil
}
