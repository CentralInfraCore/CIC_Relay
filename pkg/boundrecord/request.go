// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"fmt"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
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
	mapped, err := objreqmap.Map2(m.SchemaYAML, m.ObjectProjection, c)
	return mapped, c, objreqmap.MapID2, err
}

// attribute is where the answer holds the value of a plan path: the Relay coverage path of the field itself, or of the
// provider attribute the correspondence maps it to, with the operation that reads it.
func attribute(c *objreqmap.Correspondence, plan string) (relay, operation string, ok bool) {
	relay, ok = relayPath(plan)
	if !ok || c == nil {
		return relay, objreqmap.OperationDirect, ok
	}
	f, ok := c.Field(relay[1:])
	return "/" + f.Target, f.Operation, ok
}

// derivedRequest is the one request an object and an admitted answer give: intent and plan from the map, the coverage of every
// plan path from the derivation, and on the observed side exactly the answer's own values of the paths covered "observed",
// under the schema's names. Only top-level scalars have a coverage; a plan with another path, or a path covered "observed"
// for which the state itself has no value (a derived field), has no request in this version.
func derivedRequest(mapped *objreqmap.Mapped, correspondence *objreqmap.Correspondence, acc *observation.Accepted) (observed, request []byte, err *Error) {
	// a list that the plan names and the observed side does not carry would be compared nowhere: the Engine gives
	// CONFORMANT for elements that no element comparison reaches, so such a plan has no request here
	if lists := mapped.Lists(); len(lists) > 0 {
		return nil, nil, fail(CodeCoverage, "the plan names the list %s and a list has no coverage in this version", lists[0])
	}
	if len(mapped.PlanPaths) == 0 {
		return nil, nil, fail(CodeCoverage, "the plan compares no path")
	}
	cov := acc.Coverage()
	side := map[string]json.RawMessage{}
	var list []objreqmap.Coverage
	for _, p := range mapped.PlanPaths {
		relay, operation, ok := attribute(correspondence, p)
		c, found := cov[relay]
		if !ok || !found {
			return nil, nil, fail(CodeCoverage, "the plan path %s has no coverage (relay path %q)", p, relay)
		}
		list = append(list, objreqmap.Coverage{Path: p, Coverage: string(c)})
		if c != observation.Observed {
			continue
		}
		value, has := acc.State[relay[1:]]
		if !has {
			return nil, nil, fail(CodeObservation, "%s is covered observed and the state has no value of its own for it", p)
		}
		if operation == objreqmap.OperationFirstElement {
			first, ferr := objreqmap.FirstElement(value)
			if ferr != nil {
				return nil, nil, fail(CodeObservation, "%s: %v", p, ferr)
			}
			value = first
		}
		side[p[len("$."):]] = value
	}
	observed = canonical(side)
	request, berr := objreqmap.BuildRequest(mapped, observed, list)
	if berr != nil {
		return nil, nil, fail(CodeRequest, "%v", berr)
	}
	return observed, request, nil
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
	_, request, derr := derivedRequest(mapped, correspondence, acc)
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
