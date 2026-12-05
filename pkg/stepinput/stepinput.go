// Package stepinput builds the input of a workflow step from several earlier sources, deterministically, from a
// declaration written in the step text itself (contract: cic-factory docs/poc-origin/input-composition-contract, IC-1..IC-11,
// and ic-d3-number-precision, N-1..N-4).
//
//	binder@1.0.bind({observation_b64=observed.result#b64, scope_id=input.scope_id}) -> bound
//
// The host composes, and a verifier composes again from the retained sources: both use this package, so the same declaration
// over the same bytes yields the same bytes. Nothing is guessed: a missing source, a missing member, a number outside
// cic-poc-numeric/1, a repeated object key or text that a decoder would silently rewrite refuses the composition.
package stepinput

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// Refusal codes. A refusal is always an Error carrying one of them.
const (
	// CodeSyntax: the declaration is not in its one canonical writing.
	CodeSyntax = "COMPOSE_SYNTAX"
	// CodeGraph: the declaration does not fit the steps around it (unknown, later or doubly written source key).
	CodeGraph = "COMPOSE_GRAPH"
	// CodeSource: a source is missing, is not an object where a member is taken, or lacks the member.
	CodeSource = "COMPOSE_SOURCE"
	// CodeText: source bytes that are not one JSON value, repeat a key, or hold text a decoder would rewrite.
	CodeText = "COMPOSE_TEXT"
	// CodeNumber: a number token outside cic-poc-numeric/1.
	CodeNumber = "COMPOSE_NUMERIC_PROFILE"
	// CodeSize: a source or the composed input is larger than the limit.
	CodeSize = "COMPOSE_SIZE"
)

// InputKey is the variable that holds the original workflow input.
const InputKey = "input"

// MaxBytes bounds one source and the composed input.
const MaxBytes = 4 << 20

// maxSafe is the largest magnitude of an integer cic-poc-numeric/1 accepts: 2^53-1.
const maxSafe = 1<<53 - 1

// Error is a refusal.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail says what was refused.
	Detail string
}

// Error returns the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// refuse builds a refusal with a formatted detail.
func refuse(code, format string, args ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Transform says how a source value becomes the value of a target member.
type Transform string

const (
	// Value takes the source value unchanged.
	Value Transform = ""
	// Base64 takes the base64 of the source value's canonical JSON bytes.
	Base64 Transform = "b64"
)

// Member is one `target=source[#transform]` of a declaration.
type Member struct {
	// Target is the member of the composed object.
	Target string
	// Key is the variable the value comes from: InputKey or the output key of an earlier step.
	Key string
	// Field is the top-level member taken from it; empty takes the whole value (never for InputKey).
	Field string
	// Transform is how the value is carried.
	Transform Transform
}

// Caller reports whether the member comes from the original workflow input: bound, but of unproven origin.
func (m Member) Caller() bool { return m.Key == InputKey }

// Declaration is a parsed composition; Members are in byte order of their targets.
type Declaration struct {
	Members []Member
}

// Declares reports whether a step's input text is a composition rather than a variable name.
func Declares(inputText string) bool { return strings.HasPrefix(inputText, "{") }

// Parse reads the one canonical writing: `{t1=k1, t2=k2.f#b64}`, targets strictly increasing in byte order.
func Parse(text string) (*Declaration, error) {
	if len(text) < 2 || text[0] != '{' || text[len(text)-1] != '}' {
		return nil, refuse(CodeSyntax, "a declaration is written between braces")
	}
	d := &Declaration{}
	last := ""
	for _, part := range strings.Split(text[1:len(text)-1], ", ") {
		target, source, ok := strings.Cut(part, "=")
		if !ok || !name(target) {
			return nil, refuse(CodeSyntax, "%q is not target=source", part)
		}
		if target <= last {
			return nil, refuse(CodeSyntax, "targets are unique and in byte order: %q after %q", target, last)
		}
		last = target
		m := Member{Target: target}
		source, transform, has := strings.Cut(source, "#")
		if has {
			if Transform(transform) != Base64 {
				return nil, refuse(CodeSyntax, "unknown transform %q", transform)
			}
			m.Transform = Base64
		}
		key, field, dotted := strings.Cut(source, ".")
		if !name(key) || dotted && !name(field) {
			return nil, refuse(CodeSyntax, "%q is not a key or a key.member", source)
		}
		if key == InputKey && !dotted {
			return nil, refuse(CodeSyntax, "the workflow input is taken by member, not whole")
		}
		m.Key, m.Field = key, field
		d.Members = append(d.Members, m)
	}
	return d, nil
}

// name reports whether s is an ASCII identifier: a letter or underscore, then letters, digits and underscores.
func name(s string) bool {
	for i, r := range s {
		letter := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !letter && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}

// Step is the part of a workflow step the data path is read from.
type Step struct {
	// Input is the text between the parentheses.
	Input string
	// Output is the variable the step writes.
	Output string
}

// Path is the checked data path of a workflow that composes inputs.
type Path struct {
	// Declarations holds the declaration of each composing step, by step index.
	Declarations map[int]*Declaration
	// Lineage marks every step on the data path of a composition: the steps whose output reaches a composed input,
	// directly or through earlier steps, the composing steps themselves, and every later step that takes, directly or
	// indirectly, what a composing step produced. The numeric profile applies to the raw output of each.
	Lineage map[int]bool
	// CallerInput reports that the original workflow input is on that path, by member or whole.
	CallerInput bool
	// Reference is, for each composing step that takes a caller member, the index of the first earlier step that reads
	// the workflow input whole; -1 if none, in which case the caller members cannot be bound afterwards.
	Reference map[int]int
}

// Read checks the declarations of a workflow against its steps (IC-4: every variable on a composition's data path is
// written by exactly one earlier step) and follows that path. It returns nil for a
// workflow that composes nothing.
func Read(steps []Step) (*Path, error) {
	p := &Path{Declarations: map[int]*Declaration{}, Lineage: map[int]bool{}, Reference: map[int]int{}}
	for i, s := range steps {
		if !Declares(s.Input) {
			continue
		}
		d, err := Parse(s.Input)
		if err != nil {
			return nil, err
		}
		p.Declarations[i] = d
	}
	if len(p.Declarations) == 0 {
		return nil, nil
	}
	writers := map[string][]int{}
	for i, s := range steps {
		if s.Output == InputKey {
			return nil, refuse(CodeGraph, "step %d writes the workflow input, which a composing workflow keeps unchanged", i)
		}
		writers[s.Output] = append(writers[s.Output], i)
	}
	var follow func(i int) error
	source := func(i int, key string) error {
		if key == InputKey {
			p.CallerInput = true
			return nil
		}
		w := writers[key]
		if len(w) != 1 || w[0] >= i {
			return refuse(CodeGraph, "step %d takes %q, which is not written by exactly one earlier step", i, key)
		}
		return follow(w[0])
	}
	follow = func(i int) error {
		if p.Lineage[i] {
			return nil
		}
		p.Lineage[i] = true
		d, composing := p.Declarations[i]
		if !composing {
			return source(i, steps[i].Input)
		}
		for _, m := range d.Members {
			if err := source(i, m.Key); err != nil {
				return err
			}
		}
		return nil
	}
	for i := range steps {
		d, composing := p.Declarations[i]
		if !composing {
			continue
		}
		if err := follow(i); err != nil {
			return nil, err
		}
		for _, m := range d.Members {
			if m.Caller() {
				p.Reference[i] = reference(steps[:i])
				break
			}
		}
	}
	if err := p.downstream(steps, follow); err != nil {
		return nil, err
	}
	return p, nil
}

// downstream adds to the lineage every step that takes what a composing step produced, directly or through further
// steps: the path to whatever is decided from a composed input. A variable means its latest earlier writer.
func (p *Path) downstream(steps []Step, follow func(int) error) error {
	latest := map[string]int{}
	derived := map[int]bool{}
	for i, s := range steps {
		_, composing := p.Declarations[i]
		derived[i] = composing
		for _, key := range p.takes(i, s) {
			if j, ok := latest[key]; ok && derived[j] {
				derived[i] = true
			}
		}
		if derived[i] {
			if err := follow(i); err != nil {
				return err
			}
		}
		latest[s.Output] = i
	}
	return nil
}

// takes returns the variables a step reads.
func (p *Path) takes(i int, s Step) []string {
	d, composing := p.Declarations[i]
	if !composing {
		return []string{s.Input}
	}
	keys := make([]string, 0, len(d.Members))
	for _, m := range d.Members {
		keys = append(keys, m.Key)
	}
	return keys
}

// Referenced returns the variables some composition takes from.
func (p *Path) Referenced() map[string]bool {
	keys := map[string]bool{}
	for _, d := range p.Declarations {
		for _, m := range d.Members {
			keys[m.Key] = true
		}
	}
	return keys
}

// reference returns the index of the first step that reads the workflow input whole, or -1.
func reference(earlier []Step) int {
	for i, s := range earlier {
		if s.Input == InputKey {
			return i
		}
	}
	return -1
}

// Admit reads raw bytes as one JSON value without losing anything: valid UTF-8, no repeated object key, no unpaired
// surrogate, and every number token an integer in its one writing within ±(2^53-1) (cic-poc-numeric/1, checked on the
// token before any conversion). The returned value uses encoding/json's types, with numbers as json.Number.
func Admit(raw []byte) (any, error) {
	if len(raw) > MaxBytes {
		return nil, refuse(CodeSize, "%d bytes, more than %d", len(raw), MaxBytes)
	}
	if err := Unambiguous(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, refuse(CodeText, "%v", err)
	}
	return v, numbers(v)
}

// Unambiguous refuses bytes that a decoder would read with a loss or in one of several ways: not one JSON value, not
// valid UTF-8, a repeated object key, or an unpaired surrogate escape. It says nothing about numbers.
func Unambiguous(raw []byte) error {
	if !utf8.Valid(raw) {
		return refuse(CodeText, "not valid UTF-8")
	}
	if err := strictjson.Unique(raw); err != nil {
		return refuse(CodeText, "%v", err)
	}
	if !pairedSurrogates(raw) {
		return refuse(CodeText, "an unpaired surrogate escape")
	}
	return nil
}

// AdmitDecoded admits a value that reaches the host already decoded, so that the writing of its numbers can no longer
// be checked (N-2): it may hold no number at all. It returns the canonical bytes of the value.
func AdmitDecoded(v any) ([]byte, error) {
	b, err := Canonical(v)
	if err != nil {
		return nil, err
	}
	admitted, err := Admit(b)
	if err != nil {
		return nil, err
	}
	if holdsNumber(admitted) {
		return nil, refuse(CodeNumber, "a number in a value whose raw bytes are not available")
	}
	return b, nil
}

// holdsNumber reports whether a value decoded with UseNumber contains a number.
func holdsNumber(v any) bool {
	switch x := v.(type) {
	case json.Number:
		return true
	case []any:
		for _, e := range x {
			if holdsNumber(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if holdsNumber(e) {
				return true
			}
		}
	}
	return false
}

// numbers applies cic-poc-numeric/1 to every number of a value decoded with UseNumber.
func numbers(v any) error {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != string(x) || n > maxSafe || n < -maxSafe {
			return refuse(CodeNumber, "%.40s is not an integer in its one writing within ±(2^53-1)", x)
		}
	case []any:
		for _, e := range x {
			if err := numbers(e); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, e := range x {
			if err := numbers(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// pairedSurrogates reports whether every \u surrogate escape of raw, which must already be known to be valid JSON, is
// part of a high-low pair; encoding/json replaces an unpaired one with U+FFFD without saying so.
func pairedSurrogates(raw []byte) bool {
	high := false
	for i := 0; i < len(raw); i++ {
		var r rune
		if raw[i] == '\\' {
			i++
			if raw[i] == 'u' {
				// valid JSON: four hex digits follow
				n, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 32)
				r = rune(n)
				i += 4
			}
		}
		low := r >= 0xDC00 && r <= 0xDFFF
		if high != low {
			return false
		}
		high = utf16.IsSurrogate(r) && !low
	}
	return !high
}

// Compose builds the input of a declaration from the raw bytes of its sources, keyed by variable, and returns its
// canonical bytes. A source is admitted whole, so nothing beside the taken member can hide a rewritten value.
func Compose(d *Declaration, sources map[string][]byte) ([]byte, error) {
	admitted := map[string]any{}
	out := map[string]any{}
	for _, m := range d.Members {
		v, ok := admitted[m.Key]
		if !ok {
			raw, present := sources[m.Key]
			if !present {
				return nil, refuse(CodeSource, "%q is not available", m.Key)
			}
			var err error
			if v, err = Admit(raw); err != nil {
				return nil, err
			}
			admitted[m.Key] = v
		}
		if m.Field != "" {
			object, isObject := v.(map[string]any)
			if !isObject {
				return nil, refuse(CodeSource, "%q is not an object, so it has no member %q", m.Key, m.Field)
			}
			if v, ok = object[m.Field]; !ok {
				return nil, refuse(CodeSource, "%q has no member %q", m.Key, m.Field)
			}
		}
		if m.Transform == Base64 {
			b, err := Canonical(v)
			if err != nil {
				return nil, err
			}
			v = base64.StdEncoding.EncodeToString(b)
		}
		out[m.Target] = v
	}
	return Canonical(out)
}

// Canonical returns the canonical JSON bytes of an admitted value, in the form the proof chain hashes.
func Canonical(v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, refuse(CodeText, "%v", err)
	}
	var generic any
	if err := json.Unmarshal(plain, &generic); err != nil {
		return nil, refuse(CodeText, "%v", err)
	}
	b, err := canonicaljson.ToJSON(generic)
	if err != nil {
		return nil, refuse(CodeText, "%v", err)
	}
	if len(b) > MaxBytes {
		return nil, refuse(CodeSize, "%d bytes, more than %d", len(b), MaxBytes)
	}
	return b, nil
}

// FromText reads the variables of a step text, `component.function(input) -> output`, split the way the workflow graph
// splits it: the output defaults to "result", the input is what stands between the first parenthesis and the closing one.
func FromText(text string) (Step, error) {
	core, output := text, "result"
	if before, after, arrow := strings.Cut(text, " -> "); arrow {
		core, output = before, strings.TrimSpace(after)
	}
	_, args, open := strings.Cut(core, "(")
	input, closed := strings.CutSuffix(args, ")")
	if !open || !closed || output == "" {
		return Step{}, refuse(CodeSyntax, "%q is not a step text", text)
	}
	return Step{Input: input, Output: output}, nil
}
