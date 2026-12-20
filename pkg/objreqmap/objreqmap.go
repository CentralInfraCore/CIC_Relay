// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package objreqmap is the Go implementation of the contract cic-object-request-map/1 (cic-factory docs/wp4/object-request-map-contract.md): it
// maps a keyed Forms object (its projection) and the schema it was made from to the intent and the plan of an Engine protocol 2 request, and
// builds the request bytes around them. It evaluates nothing and compares nothing: the verdict is the Engine's.
//
// It is an independent second implementation of the reference mapping (tools/poc-measure/objreq_map.py in cic-factory): both are run on the same
// vectors and must give byte-identical canonical documents. The observed side and the observation list are not mapped from the object (the object
// is the intent); the caller gives them.
package objreqmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MapID names the mapping contract; a change of any rule is a new identifier.
const MapID = "cic-object-request-map/1"

// Refusal codes. A shape or a field the map does not cover is an error, never a partial request.
const (
	// CodeSchemaInvalid: the schema cannot be read, or has no config_surface nodes.
	CodeSchemaInvalid = "OBJREQ_SCHEMA_INVALID"
	// CodeShape: the schema holds a shape the map does not cover (composite, set, a list without a key, a key of another type).
	CodeShape = "OBJREQ_SHAPE_UNSUPPORTED"
	// CodeFieldUnknown: the object holds a field (or an element field) the schema does not declare.
	CodeFieldUnknown = "OBJREQ_FIELD_UNKNOWN"
	// CodeInput: the projection is not a well-formed object of this map (repeated field, a list that is not a list, a key missing or of the wrong type).
	CodeInput = "OBJREQ_INPUT_INVALID"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail says what was refused.
	Detail string
}

// Error renders the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// fail builds a refusal with its code.
func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Mapped is the result of the map: the intent, the plan and the two path lists.
type Mapped struct {
	// Intent is the intent member of the request (decoded with numbers kept as text).
	Intent map[string]any
	// Plan is the plan member of the request.
	Plan map[string]any
	// LeafPaths are the paths of the intent's written plan fields, in the order of the map.
	LeafPaths []string
	// PlanPaths are every path the plan compares; an observation must name all of them or the object is INCOMPLETE.
	PlanPaths []string
	// shapes are the schema's fields, kept for the observed side of the lists (MapID4 only).
	shapes map[string]shape
	// CorrespondenceDigest is the provider correspondence the observed side is read through (MapID2); "" under MapID.
	CorrespondenceDigest string
}

// itemField is one field of a list element in the schema.
type itemField struct {
	Name       string `yaml:"name"`
	Role       string `yaml:"role"`
	ScalarType string `yaml:"scalar_type"`
}

// node is one config_surface node of the schema.
type node struct {
	ScalarType        string      `yaml:"scalar_type"`
	SemanticType      string      `yaml:"semantic_type"`
	ReferenceTarget   string      `yaml:"reference_target"`
	Name              string      `yaml:"name"`
	ShapeType         string      `yaml:"shape_type"`
	CollectionVariant string      `yaml:"collection_variant"`
	ItemFields        []itemField `yaml:"item_fields"`
}

// shape is what the map needs of a node: scalar, or keyed list with its key names, key types and element fields.
type shape struct {
	// scalarType and refTarget are what a scalar's mapping under version 3 needs: its type, and the schema it references.
	scalarType, refTarget string
	list                  bool
	keys                  []string
	keyTypes              map[string]string
	fields                []string
}

// schemaShape reads the config_surface nodes of a schema: every node must be a scalar or a keyed list of scalars, or the whole schema is refused.
func schemaShape(schemaYAML []byte) (map[string]shape, error) {
	var doc struct {
		Spec struct {
			ConfigSurface struct {
				Nodes []node `yaml:"nodes"`
			} `yaml:"config_surface"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(schemaYAML, &doc); err != nil {
		return nil, fail(CodeSchemaInvalid, "%v", err)
	}
	nodes := doc.Spec.ConfigSurface.Nodes
	if len(nodes) == 0 {
		return nil, fail(CodeSchemaInvalid, "the schema has no config_surface nodes")
	}
	out := map[string]shape{}
	for _, n := range nodes {
		if n.ShapeType == "scalar" {
			sh := shape{scalarType: n.ScalarType}
			if n.SemanticType == "cic-reference" {
				sh.refTarget = n.ReferenceTarget
			}
			out[n.Name] = sh
		} else if n.ShapeType == "collection" && n.CollectionVariant == "list" {
			s := shape{list: true, keyTypes: map[string]string{}}
			for _, f := range n.ItemFields {
				s.fields = append(s.fields, f.Name)
				if f.Role == "key" {
					if f.ScalarType != "string" && f.ScalarType != "integer" {
						return nil, fail(CodeShape, "%s: key %s has the type %q", n.Name, f.Name, f.ScalarType)
					}
					s.keys = append(s.keys, f.Name)
					s.keyTypes[f.Name] = f.ScalarType
				}
			}
			if len(s.keys) == 0 {
				return nil, fail(CodeShape, "%s: a list without a key", n.Name)
			}
			out[n.Name] = s
		} else {
			return nil, fail(CodeShape, "%s: a shape the map does not cover (%s %s)", n.Name, n.ShapeType, n.CollectionVariant)
		}
	}
	return out, nil
}

// JSONString is the canonical double-quoted JSON text of ADR 0006: the escapes are quote, backslash, b f n r t, and the other controls as \u00xx.
func JSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// decode reads one JSON value with numbers kept as text and nothing after it.
func decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the value")
	}
	return v, nil
}

// elementPath is the ADR 0006 path of one element's identity: $.field[{k1="v",n=1}] in the declared key order.
func elementPath(field string, s shape, rec map[string]any) (string, error) {
	parts := make([]string, 0, len(s.keys))
	for _, k := range s.keys {
		v, ok := rec[k]
		if !ok {
			return "", fail(CodeInput, "%s: an element without its key %s", field, k)
		}
		switch s.keyTypes[k] {
		case "integer":
			n, isNum := v.(json.Number)
			if _, err := strconv.ParseInt(string(n), 10, 64); !isNum || err != nil {
				return "", fail(CodeInput, "%s: key %s is not an integer", field, k)
			}
			parts = append(parts, k+"="+string(n))
		default:
			str, isStr := v.(string)
			if !isStr {
				return "", fail(CodeInput, "%s: key %s is not a string", field, k)
			}
			parts = append(parts, k+"="+JSONString(str))
		}
	}
	return "$." + field + "[{" + strings.Join(parts, ",") + "}]", nil
}

// Map applies the rules M1-M7 of the contract to a schema (YAML) and an object projection (JSON {"fields":[{key, value?}]}).
func Map(schemaYAML, projectionJSON []byte) (*Mapped, error) {
	return mapShapes(schemaYAML, projectionJSON, false)
}

// mapShapes is Map; keyLeaves also compares the key fields of a list element, so that the presence of an element is
// itself compared (MapID4). A repeated element identity is then refused.
func mapShapes(schemaYAML, projectionJSON []byte, keyLeaves bool) (*Mapped, error) {
	shapes, err := schemaShape(schemaYAML)
	if err != nil {
		return nil, err
	}
	doc, err := decode(projectionJSON)
	if err != nil {
		return nil, fail(CodeInput, "the projection: %v", err)
	}
	top, _ := doc.(map[string]any)
	fields, _ := top["fields"].([]any)
	if top == nil || fields == nil {
		return nil, fail(CodeInput, "the projection has no fields member")
	}
	type item struct {
		key      string
		value    any
		hasValue bool
	}
	items := make([]item, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		m, _ := f.(map[string]any)
		key, _ := m["key"].(string)
		if m == nil || key == "" {
			return nil, fail(CodeInput, "a field without a key")
		}
		if seen[key] {
			return nil, fail(CodeInput, "the field %s is repeated", key)
		}
		seen[key] = true
		if _, ok := shapes[key]; !ok {
			return nil, fail(CodeFieldUnknown, "the field %s is not in the schema", key)
		}
		v, has := m["value"]
		items = append(items, item{key, v, has})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].key < items[j].key })

	out := &Mapped{Intent: map[string]any{}, LeafPaths: []string{}, PlanPaths: []string{}}
	scalars, collections := []any{}, []any{}
	for _, it := range items {
		s := shapes[it.key]
		if !s.list {
			scalars = append(scalars, map[string]any{"path": "$." + it.key, "compare": "exact"})
			out.PlanPaths = append(out.PlanPaths, "$."+it.key)
			if it.hasValue {
				out.Intent[it.key] = it.value
				out.LeafPaths = append(out.LeafPaths, "$."+it.key)
			}
			continue
		}
		var keys, elements []any
		keys, elements = []any{}, []any{}
		for _, k := range s.keys {
			keys = append(keys, map[string]any{"name": k, "type": s.keyTypes[k]})
		}
		var plain []string
		for _, n := range s.fields {
			if s.keyTypes[n] == "" || keyLeaves {
				plain = append(plain, n)
				elements = append(elements, map[string]any{"path": "$." + n, "compare": "exact"})
			}
		}
		collections = append(collections, map[string]any{"path": "$." + it.key, "keys": keys, "elements": elements})
		records := []any{}
		if it.hasValue {
			list, ok := it.value.([]any)
			if !ok {
				return nil, fail(CodeInput, "%s: the value of a list is not a list", it.key)
			}
			records = list
		}
		out.Intent[it.key] = records
		identities := map[string]bool{}
		for _, r := range records {
			rec, ok := r.(map[string]any)
			if !ok {
				return nil, fail(CodeInput, "%s: an element is not an object", it.key)
			}
			for name := range rec {
				if !contains(s.fields, name) {
					return nil, fail(CodeFieldUnknown, "%s: the element field %s is not in the schema", it.key, name)
				}
			}
			base, err := elementPath(it.key, s, rec)
			if err != nil {
				return nil, err
			}
			if keyLeaves && identities[base] {
				return nil, fail(CodeInput, "%s: the element %s is repeated", it.key, base)
			}
			identities[base] = true
			for _, n := range plain {
				out.PlanPaths = append(out.PlanPaths, base+"."+n)
				if _, written := rec[n]; written {
					out.LeafPaths = append(out.LeafPaths, base+"."+n)
				}
			}
		}
	}
	out.Plan = map[string]any{"scalars": scalars, "collections": collections}
	return out, nil
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Lists are the paths of the collections the plan names. The intent carries them; nothing derives their observed side yet.
func (m *Mapped) Lists() []string {
	collections, _ := m.Plan["collections"].([]any)
	out := make([]string, 0, len(collections))
	for _, c := range collections {
		entry, _ := c.(map[string]any)
		path, _ := entry["path"].(string)
		out = append(out, path)
	}
	return out
}

// Canonical is the byte form the two implementations must agree on: {"intent","leaf_paths","plan","plan_paths"} with sorted keys, no spaces.
func (m *Mapped) Canonical() []byte {
	var b bytes.Buffer
	doc := map[string]any{
		"intent": m.Intent, "plan": m.Plan,
		"leaf_paths": toAny(m.LeafPaths), "plan_paths": toAny(m.PlanPaths),
	}
	if m.CorrespondenceDigest != "" {
		doc["correspondence_digest"] = m.CorrespondenceDigest
	}
	writeValue(&b, doc)
	return b.Bytes()
}

// toAny widens a string list to the generic JSON form.
func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// writeValue writes a decoded JSON value as canonical bytes: object keys in code point order, no spaces, numbers as they were written.
func writeValue(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		b.WriteString(string(x))
	case string:
		b.WriteString(JSONString(x))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeValue(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		names := make([]string, 0, len(x))
		for k := range x {
			names = append(names, k)
		}
		sort.Strings(names)
		b.WriteByte('{')
		for i, k := range names {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(JSONString(k))
			b.WriteByte(':')
			writeValue(b, x[k])
		}
		b.WriteByte('}')
	default:
		panic(fmt.Sprintf("objreqmap: a value of type %T cannot be written", v))
	}
}

// CanonicalJSON writes any decoded JSON value in the canonical form of this package; the request digest is taken over bytes of this form.
func CanonicalJSON(v any) []byte {
	var b bytes.Buffer
	writeValue(&b, v)
	return b.Bytes()
}

// Coverage is one entry of the request's observation list.
type Coverage struct {
	// Path is an ADR 0006 path of the plan.
	Path string
	// Coverage is observed, absent, unobserved or unknown.
	Coverage string
}

// BuildRequest is the whole protocol 2 request in canonical bytes: the intent and the plan from the map, the observed side and the list from the caller.
func BuildRequest(m *Mapped, observedJSON []byte, observation []Coverage) ([]byte, error) {
	observed, err := decode(observedJSON)
	if err != nil {
		return nil, fail(CodeInput, "the observed side: %v", err)
	}
	list := make([]any, 0, len(observation))
	for _, o := range observation {
		list = append(list, map[string]any{"path": o.Path, "coverage": o.Coverage})
	}
	return CanonicalJSON(map[string]any{
		"protocol": json.Number("2"), "path_scheme": "cic-path/1", "identity_scheme": "cic-elemid/1", "profile": "cic-poc-numeric/1",
		"intent": m.Intent, "observed": observed, "observation": list, "plan": m.Plan,
	}), nil
}
