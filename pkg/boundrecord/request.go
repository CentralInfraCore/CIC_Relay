// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
)

// derivedRequest is the one request an object and an admitted answer give: intent and plan from the map, the coverage of every
// plan path from the derivation, and on the observed side exactly the answer's own values of the paths covered "observed".
// Only top-level scalars have a coverage; a plan with another path, or a path covered "observed" for which the state itself
// has no value (a derived field), has no request in this version.
func derivedRequest(mapped *objreqmap.Mapped, acc *observation.Accepted) (observed, request []byte, err *Error) {
	cov := acc.Coverage()
	side := map[string]json.RawMessage{}
	var list []objreqmap.Coverage
	for _, p := range mapped.PlanPaths {
		relay, ok := relayPath(p)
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
		side[relay[1:]] = value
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
	mapped, err := objreqmap.Map(m.SchemaYAML, m.ObjectProjection)
	if err != nil {
		return nil, fail(CodeMap, "%v", err)
	}
	acc, err := observation.Accept(m.Rules, observedKind, requestedResourceID, m.Scope, observation.Outcome{Result: m.OracleResponse})
	if err != nil {
		e := fail(CodeObservation, "the answer is not an admissible observation: %v", err)
		e.Cause = causeOf(err)
		return nil, e
	}
	_, request, derr := derivedRequest(mapped, acc)
	if derr != nil {
		return nil, derr
	}
	return request, nil
}
