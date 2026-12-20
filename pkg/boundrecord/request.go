// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/refresolve"
)

// mapObject maps the material's object: under its correspondence when it carries one (objreqmap.MapID2), by the schema's
// own names otherwise. A correspondence is of one observation kind.
func mapObject(m InputMaterial, observedKind string) (*objreqmap.Mapped, *objreqmap.Correspondence, string, error) {
	if m.Correspondence == nil {
		mapped, err := objreqmap.Map(m.SchemaYAML, m.ObjectProjection)
		return mapped, nil, objreqmap.MapID, err
	}
	c, err := objreqmap.ParseCorrespondence(m.Correspondence)
	if err != nil {
		return nil, nil, objreqmap.MapID2, err
	}
	if c.ObservedKind != observedKind {
		return nil, nil, objreqmap.MapID2, fmt.Errorf("the correspondence is of the kind %q, the observation of %q", c.ObservedKind, observedKind)
	}
	if c.Contract == objreqmap.CorrespondenceContract4 {
		mapped, err := objreqmap.Map3(m.SchemaYAML, m.ObjectProjection, c)
		return mapped, c, objreqmap.MapID6, err
	}
	if c.Contract == objreqmap.CorrespondenceContract3 {
		mapped, err := objreqmap.Map3(m.SchemaYAML, m.ObjectProjection, c)
		return mapped, c, objreqmap.MapID5, err
	}
	if c.Contract == objreqmap.CorrespondenceContract2 {
		mapped, err := objreqmap.Map3(m.SchemaYAML, m.ObjectProjection, c)
		return mapped, c, objreqmap.MapID4, err
	}
	mapped, err := objreqmap.Map2(m.SchemaYAML, m.ObjectProjection, c)
	return mapped, c, objreqmap.MapID2, err
}

// ReadsReferences says whether the correspondence of the material maps a reference through a reference resolution, so that the input
// has to close one (the map is of MapID5).
func ReadsReferences(m InputMaterial, observedKind string) (bool, error) {
	_, _, id, err := mapObject(m, observedKind)
	return mapReadsReferences(id), err
}

// mapReadsReferences says whether a mapping contract reads a reference resolution: the maps of versions 3 and 4.
func mapReadsReferences(id string) bool { return id == objreqmap.MapID5 || id == objreqmap.MapID6 }

// correspondenceReadsLists says whether a correspondence of this contract maps lists: version 2 does, and versions 3 and 4 have every
// operation of version 2 with the meaning version 2 gave it.
func correspondenceReadsLists(contract string) bool {
	return contract == objreqmap.CorrespondenceContract2 || contract == objreqmap.CorrespondenceContract3 || contract == objreqmap.CorrespondenceContract4
}

// mapDerivesLists says whether a map of this contract derives the observed side of its lists: MapID4, and MapID5 and MapID6, which keep the
// meaning of MapID4 for them.
func mapDerivesLists(id string) bool {
	return id == objreqmap.MapID4 || id == objreqmap.MapID5 || id == objreqmap.MapID6
}

// attribute is where the answer holds the value of a plan path: the Relay coverage path of the field itself, or of the
// provider attribute the correspondence maps it to, with the operation that reads it.
func attribute(c *objreqmap.Correspondence, plan string) (relay, operation string, ok bool) {
	relay, f, ok := mapping(c, plan)
	return relay, f.Operation, ok
}

// mapping is attribute with the whole field mapping (the parent schema of a reference is in it).
func mapping(c *objreqmap.Correspondence, plan string) (relay string, f objreqmap.FieldMapping, ok bool) {
	relay, ok = relayPath(plan)
	if !ok || c == nil {
		return relay, objreqmap.FieldMapping{Operation: objreqmap.OperationDirect}, ok
	}
	f, ok = c.Field(relay[1:])
	return "/" + f.Target, f, ok
}

// scalarSide is what the answer gives for one scalar plan path: its coverage as the request carries it, and the value on the observed side
// when there is one. For a direct and a first-element read it is the attribute's own coverage and value. For an invert (version 3) a
// value is given only for an attribute observed as an explicit boolean; an absent, unknown or unobserved one keeps its coverage and has
// no value, and an observed one that is not a boolean is "unknown", never a boolean. For a reference (version 3) a value is given only
// for an identifier the reference resolution holds a held binding of, under the parent the mapping names, in this realization; an
// identifier it does not hold, or whose binding has ended, makes the path "unknown", so that no verdict can call it conformant; a
// resolution of another realization is refused.
func scalarSide(correspondence *objreqmap.Correspondence, p string, acc *observation.Accepted, refs *refresolve.Doc, scope string) (coverage string, value json.RawMessage, has bool, err *Error) {
	relay, f, ok := mapping(correspondence, p)
	var raw json.RawMessage
	if f.Operation == objreqmap.OperationUnprovable {
		// the correspondence states that this field cannot be formed from the provider's answer: it is "unknown" in every answer
		return string(observation.Unknown), nil, false, nil
	}
	if f.Read == objreqmap.ReadEffectiveConfig {
		// the value lives in the effective configuration the module derived, and only there: a member the module did not derive is not
		// observed, and one that is not what the operation reads is unknown
		held := false
		if raw, held = acc.EffectiveConfig[relay[1:]]; !ok || !held {
			return string(observation.Unobserved), nil, false, nil
		}
		if f.Operation == objreqmap.OperationReference {
			return referenceSide(f, raw, refs, scope)
		}
		return pathSide(f, raw, string(observation.Observed))
	}
	c, found := acc.Coverage()[relay]
	if !ok || !found {
		return "", nil, false, fail(CodeCoverage, "the plan path %s has no coverage (relay path %q)", p, relay)
	}
	if c != observation.Observed {
		return string(c), nil, false, nil
	}
	raw, held := acc.State[relay[1:]]
	if !held {
		return "", nil, false, fail(CodeObservation, "%s is covered observed and the state has no value of its own for it", p)
	}
	switch f.Operation {
	case objreqmap.OperationFirstElement:
		first, ferr := objreqmap.FirstElement(raw)
		if ferr != nil {
			return "", nil, false, fail(CodeObservation, "%s: %v", p, ferr)
		}
		return string(c), first, true, nil
	case objreqmap.OperationInvert:
		inverted, ierr := objreqmap.Invert(raw)
		if ierr != nil {
			return string(observation.Unknown), nil, false, nil
		}
		return string(c), inverted, true, nil
	case objreqmap.OperationReference:
		return referenceSide(f, raw, refs, scope)
	case objreqmap.OperationNested, objreqmap.OperationScaled:
		return pathSide(f, raw, string(c))
	}
	return string(c), raw, true, nil
}

// pathSide is the observed side of a nested and a scaled: the scalar the path finds in the observed object (the effective configuration's
// member or the state's attribute), in the declared unit for a scaled. What is not found, or is not a number that converts to an exact
// integer, is "unknown": never a default, never a rounded number.
func pathSide(f objreqmap.FieldMapping, raw json.RawMessage, coverage string) (string, json.RawMessage, bool, *Error) {
	inner, found := objreqmap.NestedValue(raw, f.Path)
	if found && f.Operation == objreqmap.OperationScaled {
		inner, found = objreqmap.ScaledValue(inner, f.FromUnit, f.ToUnit)
	}
	if !found {
		return string(observation.Unknown), nil, false, nil
	}
	return coverage, canonical(inner), true, nil
}

// referenceSide is the observed side of a reference: the semantic reference the resolution holds a held binding of the identifier for,
// under the parent the mapping names. An identifier the resolution does not hold, whose binding has ended or that is not one is "unknown",
// so that no verdict can call it conformant.
func referenceSide(f objreqmap.FieldMapping, raw json.RawMessage, refs *refresolve.Doc, scope string) (coverage string, value json.RawMessage, has bool, err *Error) {
	var id *string
	if json.Unmarshal(raw, &id) != nil || id == nil || *id == "" || refs == nil {
		return string(observation.Unknown), nil, false, nil
	}
	ref, resolved, rerr := refs.Resolve(scope, *id, f.Parent)
	if rerr != nil {
		return "", nil, false, fail(CodeReferences, "%v", rerr)
	}
	if !resolved {
		return string(observation.Unknown), nil, false, nil
	}
	return string(observation.Observed), canonical(ref), true, nil
}

// derivedRequest is the one request an object and an admitted answer give: intent and plan from the map, the coverage of every
// plan path from the derivation, and on the observed side exactly the answer's own values of the paths covered "observed",
// under the schema's names. Only top-level scalars have a coverage; a plan with another path, or a path covered "observed"
// for which the state itself has no value (a derived field), has no request in this version.
func derivedRequest(mapped *objreqmap.Mapped, correspondence *objreqmap.Correspondence, acc *observation.Accepted, refs *refresolve.Doc, scope string) (observed, request []byte, err *Error) {
	// a list that the plan names and the observed side does not carry would be compared nowhere, so a plan with one has
	// a request only under a map that derives it (the lists of version 2 keep their meaning in versions 3 and 4)
	withLists := correspondence != nil && correspondenceReadsLists(correspondence.Contract)
	if lists := mapped.Lists(); len(lists) > 0 && !withLists {
		return nil, nil, fail(CodeCoverage, "the plan names the list %s and a list has no coverage in this version", lists[0])
	}
	cov := acc.Coverage()
	side := map[string]json.RawMessage{}
	var list []objreqmap.Coverage
	for _, p := range mapped.PlanPaths {
		if strings.Contains(p, "[") && withLists {
			continue // an element of a list: derived with its list below
		}
		coverage, value, has, serr := scalarSide(correspondence, p, acc, refs, scope)
		if serr != nil {
			return nil, nil, serr
		}
		list = append(list, objreqmap.Coverage{Path: p, Coverage: coverage})
		if has {
			side[p[len("$."):]] = value
		}
	}
	var lists []objreqmap.Coverage
	for _, p := range mapped.Lists() {
		name := p[len("$."):]
		f, _ := correspondence.Field(name)
		value, err := observedAttribute(acc, cov, f.Target)
		if err != nil {
			return nil, nil, err
		}
		for _, other := range f.RequireEmpty {
			held, err := observedAttribute(acc, cov, other)
			if err != nil {
				return nil, nil, err
			}
			if eerr := objreqmap.EmptyObject(held); eerr != nil {
				return nil, nil, fail(CodeObservation, "%s: %s: %v", p, other, eerr)
			}
		}
		records, elements, lerr := mapped.ObserveList(name, f, value)
		if lerr != nil {
			return nil, nil, fail(CodeObservation, "%s: %v", p, lerr)
		}
		side[name] = records
		// the list's own coverage is the coverage of the attribute it was derived from, never what a verdict would need
		lists = append(lists, objreqmap.Coverage{Path: p, Coverage: string(cov["/"+f.Target])})
		list = append(list, elements...)
	}
	// judged after the lists: an element only the observed side names is compared too
	// the list's own entries come first: an observed list with no element on either side is judged by the evaluator (a verdict of
	// its own), so a plan that names only such a list compares a path
	list = append(list, lists...)
	if len(list) == 0 {
		return nil, nil, fail(CodeCoverage, "the plan compares no path")
	}
	slices.SortFunc(list, func(a, b objreqmap.Coverage) int { return strings.Compare(a.Path, b.Path) })
	observed = canonical(side)
	request, berr := objreqmap.BuildRequest(mapped, observed, list)
	if berr != nil {
		return nil, nil, fail(CodeRequest, "%v", berr)
	}
	return observed, request, nil
}

// observedAttribute is the value of a provider attribute the answer holds as observed. A list and an attribute required
// empty are used only so: one that was not observed is not one that is empty.
func observedAttribute(acc *observation.Accepted, cov map[string]observation.Coverage, name string) (json.RawMessage, *Error) {
	if c := cov["/"+name]; c != observation.Observed {
		return nil, fail(CodeCoverage, "the attribute %s is %q, not observed", name, c)
	}
	value, has := acc.State[name]
	if !has {
		return nil, fail(CodeObservation, "%s is covered observed and the state has no value of its own for it", name)
	}
	return value, nil
}

// DeriveRequest builds the protocol 2 request of the material (its Request member is not read). The caller of an evaluation
// uses this and nothing else: VerifyInput accepts no other bytes.
func DeriveRequest(m InputMaterial, observedKind, requestedResourceID string) ([]byte, error) {
	mapped, correspondence, _, err := mapObject(m, observedKind)
	if err != nil {
		return nil, fail(CodeMap, "%v", err)
	}
	acc, err := observation.Accept(m.Rules, observedKind, requestedResourceID, m.Scope, observation.Outcome{Result: m.OracleResponse})
	if err != nil {
		e := fail(CodeObservation, "the answer is not an admissible observation: %v", err)
		e.Cause = causeOf(err)
		return nil, e
	}
	refs, rerr := parseReferences(m.References)
	if rerr != nil {
		return nil, rerr
	}
	_, request, derr := derivedRequest(mapped, correspondence, acc, refs, m.Scope.ScopeID)
	if derr != nil {
		return nil, derr
	}
	return request, nil
}

// MappedDocument is the canonical mapped document of the material, the bytes behind a record's map link.
func MappedDocument(m InputMaterial, observedKind string) ([]byte, error) {
	mapped, _, _, err := mapObject(m, observedKind)
	if err != nil {
		return nil, err
	}
	return mapped.Canonical(), nil
}

// parseReferences reads the input's reference resolution; none is nil.
func parseReferences(raw []byte) (*refresolve.Doc, *Error) {
	if len(raw) == 0 {
		return nil, nil
	}
	d, err := refresolve.Parse(raw)
	if err != nil {
		return nil, fail(CodeReferences, "%v", err)
	}
	return d, nil
}
