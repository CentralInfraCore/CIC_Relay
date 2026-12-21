// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package objreqmap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// MapID2 names the mapping contract of an object whose fields reach the provider through a declared correspondence. The
// intent and the plan keep the schema's names; only the observed side is read from the provider's attributes.
const MapID2 = "cic-object-request-map/2"

// CorrespondenceContract names the closed form of a provider correspondence this map reads. It is not a transformation
// language: there are two operations and everything else is refused.
const CorrespondenceContract = "cic-provider-correspondence/1"

// CorrespondenceContract2 names the form that also maps lists (MapID4). It has the operations of version 1 and two for
// lists; a first-element and a rest-records read one attribute together, and neither without the other.
const CorrespondenceContract2 = "cic-provider-correspondence/2"

// CorrespondenceContract3 names the form that also reads an explicit boolean inverted and maps a provider identifier to a semantic
// reference. It has every operation of version 2 with the meaning version 2 gave it, and two more: an invert and a reference. It is
// not a transformation language: each of the two is one fixed rule, and a document of version 1 or 2 cannot use either.
const CorrespondenceContract3 = "cic-provider-correspondence/3"

// CorrespondenceContract4 names the form that also reads one scalar out of an observed provider object, reads a number out of one in
// a declared unit and states it in another declared unit, and states that a schema field cannot be formed from what the provider
// reports. It has every operation of version 3 with the meaning version 3 gave it, and three more: a nested, a scaled and an
// unprovable. It is not a transformation language: each is one fixed rule over a closed table, and a document of version 1, 2 or 3
// cannot use any of them.
const CorrespondenceContract4 = "cic-provider-correspondence/4"

// MapID6 names the mapping contract of an object whose correspondence is of version 4. The map of an object under version 3 is MapID5,
// unchanged.
const MapID6 = "cic-object-request-map/6"

// MapID5 names the mapping contract of an object whose correspondence is of version 3. The map of an object under version 2 is MapID4,
// unchanged.
const MapID5 = "cic-object-request-map/5"

// MapID4 names the mapping contract of an object with lists: the key fields of an element are compared themselves, the
// observed side of a list is derived from the provider attribute it is mapped to, and the request names the coverage of
// the list itself, taken from that attribute's coverage. It replaces cic-object-request-map/3, whose requests said
// nothing about a list as a whole.
const MapID4 = "cic-object-request-map/4"

// The operations of cic-provider-correspondence/2 for lists.
const (
	// OperationRestRecords: the provider attribute is a list of strings, no string twice, and the schema list has one
	// field, its string key: the elements from position 1 on, one record each.
	OperationRestRecords = "rest-records"
	// OperationMapRecords: the provider attribute is an object of string values and the schema list has a string key and
	// one other field: one record per member, the member name in the key and its value in the other field.
	OperationMapRecords = "map-records"
)

// The operations of cic-provider-correspondence/4.
const (
	// OperationNested: the provider attribute is an observed JSON object, Path names members down into it (objects only, no list index),
	// and the schema field is the scalar found there: the same JSON value. A member that is missing, null, an object or a list, and a
	// path through a value that is not an object, give no value: the field is then "unknown", never a default.
	OperationNested = "nested"
	// OperationScaled: a nested whose value is a JSON number in FromUnit, and the schema field is that quantity in ToUnit, an integer. The
	// pair has to be in the closed table of units (unitFactors): a name that looks alike is not an identity, so a quantity stated in
	// GB is never read as GiB and a count of OCPUs is never read as a count of cores. A result that is not an exact integer gives no
	// value ("unknown"): nothing is rounded.
	OperationScaled = "scaled"
	// OperationUnprovable: the schema field cannot be formed from what the provider reports, for the reason the mapping states (one of
	// the closed reasons). It reads no attribute, and the field is "unknown" in every answer, so that no verdict can call it conformant.
	OperationUnprovable = "unprovable"
)

// The reasons an unprovable field states.
const (
	// ReasonShapeDependentRatio: the schema's unit and the provider's unit are related by a ratio that depends on the instance shape, and
	// the answer does not give it.
	ReasonShapeDependentRatio = "shape-dependent-ratio"
	// ReasonNotReported: the provider's answer does not carry the quantity at all.
	ReasonNotReported = "not-reported"
)

// unitFactors is the closed table of the unit pairs a scaled may name: the quantity in the first unit times Num over Den is the quantity
// in the second. Decimal and binary prefixes are different units, and no pair joins them.
var unitFactors = map[[2]string][2]int64{
	{"GB", "MB"}:   {1000, 1},
	{"GiB", "MiB"}: {1024, 1},
	{"GB", "GB"}:   {1, 1},
	{"GiB", "GiB"}: {1, 1},
	{"MB", "MB"}:   {1, 1},
	{"MiB", "MiB"}: {1, 1},
	// A SYNTHETIC pair, for a provider simulation that declares its own CPU ratio (one synthetic OCPU is two synthetic cores). The names are
	// not those of any real provider's unit, and no real "ocpu" or "core" is in the table: the pair says nothing about a real service, and a
	// correspondence that uses it is a statement about the simulation only.
	{"synthetic-ocpu", "synthetic-core"}: {2, 1},
}

// The operations of a field mapping.
const (
	// OperationDirect: the schema field is the provider attribute: the same JSON value.
	OperationDirect = "direct"
	// OperationInvert (version 3): the provider attribute is an explicit JSON boolean and the schema field is its negation. An attribute
	// that is not observed, an absent one, an unknown one and a value that is not a boolean never become a boolean: the field then has
	// no observed value, and the coverage of the attribute decides what that is.
	OperationInvert = "invert"
	// OperationReference (version 3): the provider attribute is the identifier of another object, as the provider returned it, and the
	// schema field is the semantic reference of that object. The reference is not computed here: it is what the input's reference
	// resolution holds for that identifier under the parent schema this mapping names, and nothing else.
	OperationReference = "reference"
	// OperationFirstElement: the provider attribute is a list of strings and the schema field is its element 0, in the
	// order the provider reported. An empty list, a value that is not a list and a first element that is not a string are
	// refused. Further elements are neither compared nor asserted: the verdict says nothing about them.
	OperationFirstElement = "first-element"
)

// The refusal codes of a correspondence.
const (
	// CodeCorrespondenceInvalid: the document is not a closed cic-provider-correspondence/1.
	CodeCorrespondenceInvalid = "OBJREQ_CORRESPONDENCE_INVALID"
	// CodeCorrespondenceIdentity: the correspondence is of another schema than the one the object was made from.
	CodeCorrespondenceIdentity = "OBJREQ_CORRESPONDENCE_SCHEMA"
	// CodeUnmapped: a field the plan compares has no mapping.
	CodeUnmapped = "OBJREQ_FIELD_UNMAPPED"
)

// FieldMapping says where one schema field is found among the provider's attributes.
type FieldMapping struct {
	Source    string `yaml:"source"`
	Target    string `yaml:"target"`
	Operation string `yaml:"operation"`
	// RequireEmpty names the provider attributes that hold what the schema list also stands for and this mapping does
	// not read: each has to be observed as an empty object. Required, possibly empty, for map-records; not allowed else.
	RequireEmpty []string `yaml:"require_empty"`
	// Parent is the schema (namespace:kind) the referenced object is of: required for a reference, not allowed else.
	Parent string `yaml:"parent"`
	// Read says where in the provider's answer the attribute is read: empty is the answer's state, ReadEffectiveConfig the effective
	// configuration the module derives (a relation the state does not hold, such as the subnet of an instance). Only a reference of
	// version 3 may name it, and an attribute the module did not derive is "unobserved", never absent.
	Read string `yaml:"read"`
	// Path (version 4) names the members under the provider attribute for a nested and a scaled: plain names, one to three.
	Path []string `yaml:"path"`
	// FromUnit and ToUnit (version 4) are the units of a scaled, a pair of unitFactors.
	FromUnit string `yaml:"from_unit"`
	ToUnit   string `yaml:"to_unit"`
	// Reason (version 4) is the closed reason of an unprovable.
	Reason string `yaml:"reason"`
}

// ReadEffectiveConfig is the Read of an attribute that the effective configuration carries.
const ReadEffectiveConfig = "effective_config"

// Correspondence is a parsed provider correspondence.
type Correspondence struct {
	// Digest is sha256:<hex> over the whole document, signature blocks included.
	Digest string
	// Schema and Version are the identity of the source representation: namespace:kind and version of the schema.
	Schema, Version string
	// Representation names the target representation and ObservedKind the observation kind it is read from.
	Representation, ObservedKind string
	// Contract is CorrespondenceContract or CorrespondenceContract2.
	Contract string
	fields   map[string]FieldMapping
}

// Field is the mapping of a schema field.
func (c *Correspondence) Field(source string) (FieldMapping, bool) {
	f, ok := c.fields[source]
	return f, ok
}

// correspondenceSpec is the closed spec member of the document.
type correspondenceSpec struct {
	Kind     string `yaml:"kind"`
	Contract string `yaml:"contract"`
	Source   struct {
		Schema  string `yaml:"schema"`
		Version string `yaml:"version"`
	} `yaml:"source"`
	Target struct {
		Representation string `yaml:"representation"`
		ObservedKind   string `yaml:"observed_kind"`
	} `yaml:"target"`
	Fields []FieldMapping `yaml:"fields"`
}

// ParseCorrespondence reads a provider correspondence: a YAML document whose spec member is closed. The other top level
// members (metadata and the signature blocks of a registry release) are not read here.
func ParseCorrespondence(raw []byte) (*Correspondence, error) {
	var doc struct {
		Spec yaml.Node `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fail(CodeCorrespondenceInvalid, "%v", err)
	}
	body, err := yaml.Marshal(&doc.Spec)
	if err != nil {
		return nil, fail(CodeCorrespondenceInvalid, "%v", err)
	}
	var spec correspondenceSpec
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	if err := dec.Decode(&spec); err != nil {
		return nil, fail(CodeCorrespondenceInvalid, "the spec: %v", err)
	}
	if spec.Kind != "ProviderCorrespondence" || (spec.Contract != CorrespondenceContract && spec.Contract != CorrespondenceContract2 && spec.Contract != CorrespondenceContract3 && spec.Contract != CorrespondenceContract4) {
		return nil, fail(CodeCorrespondenceInvalid, "kind %q, contract %q", spec.Kind, spec.Contract)
	}
	for _, s := range []string{spec.Source.Schema, spec.Source.Version, spec.Target.Representation, spec.Target.ObservedKind} {
		if s == "" {
			return nil, fail(CodeCorrespondenceInvalid, "the source and the target identity are required")
		}
	}
	if len(spec.Fields) == 0 {
		return nil, fail(CodeCorrespondenceInvalid, "no field mapping")
	}
	sum := sha256.Sum256(raw)
	c := &Correspondence{Contract: spec.Contract, Digest: "sha256:" + hex.EncodeToString(sum[:]), Schema: spec.Source.Schema, Version: spec.Source.Version,
		Representation: spec.Target.Representation, ObservedKind: spec.Target.ObservedKind, fields: map[string]FieldMapping{}}
	for _, f := range spec.Fields {
		if err := checkMapping(spec.Contract, f); err != nil {
			return nil, err
		}
		if _, twice := c.fields[f.Source]; twice {
			return nil, fail(CodeCorrespondenceInvalid, "%s is mapped twice", f.Source)
		}
		c.fields[f.Source] = f
	}
	if err := checkTargets(spec.Fields); err != nil {
		return nil, err
	}
	return c, nil
}

// checkMapping judges one field mapping under its contract.
func checkMapping(contract string, f FieldMapping) error {
	v3Plus := contract == CorrespondenceContract3 || contract == CorrespondenceContract4
	withLists := contract == CorrespondenceContract2 || v3Plus
	lists := withLists && (f.Operation == OperationRestRecords || f.Operation == OperationMapRecords)
	v3 := v3Plus && (f.Operation == OperationInvert || f.Operation == OperationReference)
	v4 := contract == CorrespondenceContract4 && (f.Operation == OperationNested || f.Operation == OperationScaled || f.Operation == OperationUnprovable)
	if err := checkV4Members(f, v4); err != nil {
		return err
	}
	if f.Operation == OperationUnprovable {
		if f.Target != "" {
			return fail(CodeCorrespondenceInvalid, "%s: an %s reads no attribute", f.Source, OperationUnprovable)
		}
		return nil
	}
	if !plainName(f.Source) || !plainName(f.Target) {
		return fail(CodeCorrespondenceInvalid, "a mapping needs a plain source and target name, not %q and %q", f.Source, f.Target)
	}
	if !lists && !v3 && !v4 && f.Operation != OperationDirect && f.Operation != OperationFirstElement {
		return fail(CodeCorrespondenceInvalid, "%s: the operation %q is not supported by %s", f.Source, f.Operation, contract)
	}
	if (f.Parent != "") != (f.Operation == OperationReference) || (f.Operation == OperationReference && !plainSchemaName(f.Parent)) {
		return fail(CodeCorrespondenceInvalid, "%s: parent belongs to %s, and to it always, as namespace:kind", f.Source, OperationReference)
	}
	readsEffective := f.Operation == OperationReference && (contract == CorrespondenceContract3 || contract == CorrespondenceContract4) ||
		(f.Operation == OperationNested || f.Operation == OperationScaled) && contract == CorrespondenceContract4
	if f.Read != "" && (f.Read != ReadEffectiveConfig || !readsEffective) {
		return fail(CodeCorrespondenceInvalid, "%s: read %q belongs to a %s of %s or %s and a %s or %s of %s, and is %s only", f.Source, f.Read, OperationReference, CorrespondenceContract3, CorrespondenceContract4, OperationNested, OperationScaled, CorrespondenceContract4, ReadEffectiveConfig)
	}
	if (f.RequireEmpty != nil) != (f.Operation == OperationMapRecords) {
		return fail(CodeCorrespondenceInvalid, "%s: require_empty belongs to %s, and to it always", f.Source, OperationMapRecords)
	}
	for _, name := range f.RequireEmpty {
		if !plainName(name) {
			return fail(CodeCorrespondenceInvalid, "%s: %q is not an attribute name", f.Source, name)
		}
	}
	return nil
}

// checkV4Members judges the members only version 4 has: each belongs to its operation, and to it always, and a scaled names a pair of the
// closed table.
func checkV4Members(f FieldMapping, v4 bool) error {
	path := f.Operation == OperationNested || f.Operation == OperationScaled
	if !plainName(f.Source) {
		return fail(CodeCorrespondenceInvalid, "a mapping needs a plain source name, not %q", f.Source)
	}
	if (f.Operation == OperationNested || f.Operation == OperationScaled || f.Operation == OperationUnprovable) && !v4 {
		return fail(CodeCorrespondenceInvalid, "%s: the operation %q belongs to %s", f.Source, f.Operation, CorrespondenceContract4)
	}
	if (len(f.Path) > 0) != path || len(f.Path) > 3 {
		return fail(CodeCorrespondenceInvalid, "%s: path belongs to %s and %s, and to them always, one to three names", f.Source, OperationNested, OperationScaled)
	}
	for _, name := range f.Path {
		if !plainName(name) {
			return fail(CodeCorrespondenceInvalid, "%s: %q is not a member name", f.Source, name)
		}
	}
	if (f.FromUnit != "" || f.ToUnit != "") != (f.Operation == OperationScaled) {
		return fail(CodeCorrespondenceInvalid, "%s: from_unit and to_unit belong to %s, and to it always", f.Source, OperationScaled)
	}
	if f.Operation == OperationScaled {
		if factor, ok := unitFactors[[2]string{f.FromUnit, f.ToUnit}]; !ok || factor[1] == 0 {
			return fail(CodeCorrespondenceInvalid, "%s: %q to %q is not a unit pair of the table", f.Source, f.FromUnit, f.ToUnit)
		}
	}
	if (f.Reason != "") != (f.Operation == OperationUnprovable) {
		return fail(CodeCorrespondenceInvalid, "%s: reason belongs to %s, and to it always", f.Source, OperationUnprovable)
	}
	if f.Operation == OperationUnprovable && f.Reason != ReasonShapeDependentRatio && f.Reason != ReasonNotReported {
		return fail(CodeCorrespondenceInvalid, "%s: %q is not a reason of the closed set", f.Source, f.Reason)
	}
	return nil
}

// disjointMembers says whether the mappings read members of one object attribute and no member is the same as another or inside it: each is a
// nested or a scaled, on the same side of the answer, and no path is a prefix of another.
func disjointMembers(group []FieldMapping) bool {
	for i, a := range group {
		if (a.Operation != OperationNested && a.Operation != OperationScaled) || a.Read != group[0].Read {
			return false
		}
		for _, b := range group[i+1:] {
			n := min(len(a.Path), len(b.Path))
			if slices.Equal(a.Path[:n], b.Path[:n]) {
				return false
			}
		}
	}
	return true
}

// checkTargets requires every attribute to be read by one mapping, except a first-element and a rest-records, which
// read one attribute together and cover it whole, and the nested and scaled reads of one object attribute, which read
// members of it that do not contain one another (the attribute is one answer, covered once); an attribute required empty
// is read by no mapping.
func checkTargets(fields []FieldMapping) error {
	read := map[string][]string{}
	members := map[string][]FieldMapping{}
	for _, f := range fields {
		if f.Operation != OperationUnprovable {
			read[f.Target] = append(read[f.Target], f.Operation)
			members[f.Target] = append(members[f.Target], f)
		}
	}
	for _, f := range fields {
		if f.Operation == OperationUnprovable {
			continue
		}
		ops := read[f.Target]
		pair := len(ops) == 2 && slices.Contains(ops, OperationFirstElement) && slices.Contains(ops, OperationRestRecords)
		if len(ops) > 1 && !pair && !disjointMembers(members[f.Target]) {
			return fail(CodeCorrespondenceInvalid, "two fields are read from %s", f.Target)
		}
		if f.Operation == OperationRestRecords && !pair {
			return fail(CodeCorrespondenceInvalid, "%s: %s needs the %s of %s", f.Source, OperationRestRecords, OperationFirstElement, f.Target)
		}
		for _, name := range f.RequireEmpty {
			if len(read[name]) > 0 {
				return fail(CodeCorrespondenceInvalid, "%s is required empty and read", name)
			}
		}
	}
	return nil
}

// plainName reports whether s is a non-empty attribute name of letters, digits and underscores.
func plainName(s string) bool {
	for _, r := range s {
		if r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return s != ""
}

// plainSchemaName reports whether s is namespace:kind of letters, digits, colons and underscores, with at least one colon.
func plainSchemaName(s string) bool {
	return strings.Contains(s, ":") && plainName(strings.ReplaceAll(s, ":", "_"))
}

// Invert is the negation of a provider value that is an explicit JSON boolean. Anything else (null, a string, a number, an object) is
// refused: an invert never makes a boolean of what the provider did not say as one.
func Invert(value json.RawMessage) (json.RawMessage, error) {
	switch strings.TrimSpace(string(value)) {
	case "true":
		return json.RawMessage("false"), nil
	case "false":
		return json.RawMessage("true"), nil
	}
	return nil, fail(CodeInput, "%s: the attribute is not an explicit boolean", OperationInvert)
}

// Map2 is Map under a correspondence: the correspondence has to be of the schema's identity, name only scalar fields of
// it, and cover every field the plan compares. Keyed lists have no mapping in this contract.
func Map2(schemaYAML, projectionJSON []byte, c *Correspondence) (*Mapped, error) {
	if c.Contract != CorrespondenceContract {
		return nil, fail(CodeCorrespondenceInvalid, "%s maps under %s, not %s", c.Contract, MapID4, MapID2)
	}
	shapes, err := sourceShapes(schemaYAML, c)
	if err != nil {
		return nil, err
	}
	for source := range c.fields {
		if s, declared := shapes[source]; !declared || s.list {
			return nil, fail(CodeCorrespondenceIdentity, "%s is not a scalar field of the schema", source)
		}
	}
	m, err := Map(schemaYAML, projectionJSON)
	if err != nil {
		return nil, err
	}
	if lists := m.Lists(); len(lists) > 0 {
		return nil, fail(CodeUnmapped, "the plan names the list %s and this contract maps no list", lists[0])
	}
	if err := covered(m, c); err != nil {
		return nil, err
	}
	m.CorrespondenceDigest = c.Digest
	return m, nil
}

// sourceShapes reads the schema's fields and requires its identity to be the correspondence's source.
func sourceShapes(schemaYAML []byte, c *Correspondence) (map[string]shape, error) {
	var doc struct {
		Spec struct {
			Identity struct {
				Namespace string `yaml:"namespace"`
				Kind      string `yaml:"kind"`
				Version   string `yaml:"version"`
			} `yaml:"identity"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(schemaYAML, &doc); err != nil {
		return nil, fail(CodeSchemaInvalid, "%v", err)
	}
	id := doc.Spec.Identity
	if name := id.Namespace + ":" + id.Kind; name != c.Schema || id.Version != c.Version {
		return nil, fail(CodeCorrespondenceIdentity, "the schema is %s %s, the correspondence is of %s %s", name, id.Version, c.Schema, c.Version)
	}
	return schemaShape(schemaYAML)
}

// covered requires a mapping for every scalar the plan compares and for every list it names.
func covered(m *Mapped, c *Correspondence) error {
	names := m.Lists()
	for _, p := range m.PlanPaths {
		if !strings.Contains(p, "[") {
			names = append(names, p)
		}
	}
	for _, p := range names {
		if _, ok := c.fields[p[len("$."):]]; !ok {
			return fail(CodeUnmapped, "the plan compares %s and the correspondence does not map it", p)
		}
	}
	return nil
}

// FirstElement is element 0 of a provider value that has to be a non-empty list of which the first element is a string.
func FirstElement(value json.RawMessage) (json.RawMessage, error) {
	var list []json.RawMessage
	if err := json.Unmarshal(value, &list); err != nil || len(list) == 0 {
		return nil, fail(CodeInput, "%s: the attribute is not a non-empty list", OperationFirstElement)
	}
	var s *string
	if err := json.Unmarshal(list[0], &s); err != nil || s == nil {
		return nil, fail(CodeInput, "%s: the first element is not a string", OperationFirstElement)
	}
	return list[0], nil
}

// jsonNumber is the grammar of a JSON number (RFC 8259).
var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// NestedValue is the scalar found by path in a provider object: the member values down the path, which has to be objects all the way
// until the last member, a JSON string, number or boolean. A value that is null, an object or a list, a missing member and a path
// through a value that is not an object give no value (ok false): nothing is defaulted.
func NestedValue(object json.RawMessage, path []string) (json.RawMessage, bool) {
	cur := object
	for _, name := range path {
		var members map[string]json.RawMessage
		if json.Unmarshal(cur, &members) != nil || members == nil {
			return nil, false
		}
		next, held := members[name]
		if !held {
			return nil, false
		}
		cur = next
	}
	trimmed := strings.TrimSpace(string(cur))
	if trimmed == "" || trimmed == "null" || trimmed[0] == '{' || trimmed[0] == '[' {
		return nil, false
	}
	return cur, true
}

// ScaledValue is the quantity a nested number states in FromUnit, stated in ToUnit: an integer, exactly. A value that is not a JSON number,
// that is negative, or whose product with the table's factor is not an exact integer gives no value (ok false): nothing is rounded. The
// number is read as an exact decimal, never through a float.
func ScaledValue(value json.RawMessage, fromUnit, toUnit string) (json.RawMessage, bool) {
	factor, known := unitFactors[[2]string{fromUnit, toUnit}]
	if !known || factor[1] == 0 {
		return nil, false
	}
	text := strings.TrimSpace(string(value))
	if len(text) > 32 || !jsonNumber.MatchString(text) {
		return nil, false
	}
	num, ok := new(big.Rat).SetString(text)
	if !ok || num.Sign() < 0 {
		return nil, false
	}
	num.Mul(num, big.NewRat(factor[0], factor[1]))
	if !num.IsInt() {
		return nil, false
	}
	return json.RawMessage(num.Num().String()), true
}
