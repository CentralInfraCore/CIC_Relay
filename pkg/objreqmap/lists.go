// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package objreqmap

import (
	"encoding/json"
	"slices"
	"strings"
)

// CodeNotEmpty: an attribute the mapping requires to be empty holds something.
const CodeNotEmpty = "OBJREQ_ATTRIBUTE_NOT_EMPTY"

// Map3 is the mapping of an object with lists under cic-provider-correspondence/2: the correspondence has to be of the
// schema's identity, map scalars by direct or first-element and lists by rest-records or map-records, and cover every
// field the plan names. A plan that compares a first element also has to name the list of the rest.
func Map3(schemaYAML, projectionJSON []byte, c *Correspondence) (*Mapped, error) {
	if c.Contract != CorrespondenceContract2 && c.Contract != CorrespondenceContract3 && c.Contract != CorrespondenceContract4 {
		return nil, fail(CodeCorrespondenceInvalid, "%s maps under %s, not %s or %s", c.Contract, MapID2, MapID4, MapID5)
	}
	shapes, err := sourceShapes(schemaYAML, c)
	if err != nil {
		return nil, err
	}
	for source, f := range c.fields {
		if s, declared := shapes[source]; !declared || !fits(s, f) {
			return nil, fail(CodeCorrespondenceIdentity, "%s of the schema cannot be mapped by %s", source, f.Operation)
		}
	}
	m, err := mapShapes(schemaYAML, projectionJSON, true)
	if err != nil {
		return nil, err
	}
	if err := covered(m, c); err != nil {
		return nil, err
	}
	m.shapes = shapes
	for source, f := range c.fields {
		if f.Operation != OperationRestRecords {
			continue
		}
		if err := m.wholeList(source, f.Target, c); err != nil {
			return nil, err
		}
	}
	m.CorrespondenceDigest = c.Digest
	return m, nil
}

// wholeList holds the first-element and the rest-records of one attribute together: the plan names both or neither,
// and the intended list they make holds no element twice.
func (m *Mapped) wholeList(rest, target string, c *Correspondence) error {
	var first string
	for source, f := range c.fields {
		if f.Target == target && source != rest {
			first = source
		}
	}
	listed, scalar := slices.Contains(m.Lists(), "$."+rest), slices.Contains(m.PlanPaths, "$."+first)
	if listed != scalar {
		return fail(CodeUnmapped, "%s and %s read %s together and the plan names only one of them", first, rest, target)
	}
	head, written := m.Intent[first].(string)
	if !listed || !written {
		return nil
	}
	records, _ := m.Intent[rest].([]any)
	for _, r := range records {
		if rec, _ := r.(map[string]any); rec[m.shapes[rest].keys[0]] == head {
			return fail(CodeInput, "%s: the value of %s is repeated in it", rest, first)
		}
	}
	return nil
}

// fits reports whether an operation can read a field of this shape.
func fits(s shape, f FieldMapping) bool {
	switch f.Operation {
	case OperationInvert:
		return !s.list && s.scalarType == "boolean"
	case OperationReference:
		return !s.list && s.refTarget != "" && s.refTarget == f.Parent
	case OperationRestRecords:
		return s.list && len(s.fields) == 1 && len(s.keys) == 1 && s.keyTypes[s.keys[0]] == "string"
	case OperationMapRecords:
		return s.list && len(s.fields) == 2 && len(s.keys) == 1 && s.keyTypes[s.keys[0]] == "string"
	default:
		return !s.list
	}
}

// ObserveList is the observed side of a list of a MapID4 object, from the value of the provider attribute it is mapped
// to: the records, and the coverage of every field of every element either side names. An element the attribute does not
// hold is absent, which only an observed attribute can say: the caller gives a value only of an observed one.
func (m *Mapped) ObserveList(name string, f FieldMapping, value json.RawMessage) ([]byte, []Coverage, error) {
	s, ok := m.shapes[name]
	if !ok || !s.list {
		return nil, nil, fail(CodeInput, "%s is not a list of a %s object", name, MapID4)
	}
	var records []any
	var err error
	if f.Operation == OperationRestRecords {
		records, err = restRecords(s, value)
	} else {
		records, err = mapRecords(s, value)
	}
	if err != nil {
		return nil, nil, err
	}
	observed := map[string]bool{}
	for _, r := range records {
		// the key is a string by construction
		base, _ := elementPath(name, s, r.(map[string]any))
		observed[base] = true
	}
	all := map[string]bool{}
	for base := range observed {
		all[base] = true
	}
	intended, _ := m.Intent[name].([]any)
	for _, r := range intended {
		rec, _ := r.(map[string]any)
		base, err := elementPath(name, s, rec)
		if err != nil {
			return nil, nil, err
		}
		all[base] = true
	}
	var coverage []Coverage
	for base := range all {
		state := "absent"
		if observed[base] {
			state = "observed"
		}
		for _, field := range s.fields {
			coverage = append(coverage, Coverage{Path: base + "." + field, Coverage: state})
		}
	}
	slices.SortFunc(coverage, func(a, b Coverage) int { return strings.Compare(a.Path, b.Path) })
	return CanonicalJSON(records), coverage, nil
}

// restRecords are the records of the elements from position 1 on of a non-empty list of strings that holds none twice.
func restRecords(s shape, value json.RawMessage) ([]any, error) {
	var list []*string
	if err := json.Unmarshal(value, &list); err != nil || len(list) == 0 {
		return nil, fail(CodeInput, "%s: the attribute is not a non-empty list of strings", OperationRestRecords)
	}
	seen := map[string]bool{}
	records := []any{}
	for i, e := range list {
		if e == nil || seen[*e] {
			return nil, fail(CodeInput, "%s: element %d is not a string or is repeated", OperationRestRecords, i)
		}
		seen[*e] = true
		if i > 0 {
			records = append(records, map[string]any{s.keys[0]: *e})
		}
	}
	return records, nil
}

// mapRecords are the records of an object of string values, in the order of the member names.
func mapRecords(s shape, value json.RawMessage) ([]any, error) {
	var members map[string]*string
	if err := json.Unmarshal(value, &members); err != nil || members == nil {
		return nil, fail(CodeInput, "%s: the attribute is not an object of strings", OperationMapRecords)
	}
	other := s.fields[0]
	if other == s.keys[0] {
		other = s.fields[1]
	}
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	slices.Sort(names)
	records := []any{}
	for _, name := range names {
		if members[name] == nil {
			return nil, fail(CodeInput, "%s: the member %s is not a string", OperationMapRecords, name)
		}
		records = append(records, map[string]any{s.keys[0]: name, other: *members[name]})
	}
	return records, nil
}

// EmptyObject refuses a value that is not the empty JSON object.
func EmptyObject(value json.RawMessage) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(value, &members); err != nil || members == nil || len(members) != 0 {
		return fail(CodeNotEmpty, "the attribute is not an empty object")
	}
	return nil
}
