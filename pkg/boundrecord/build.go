// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"centralrelay/pkg/observation"
)

// Meta is what the material cannot say about itself: where each piece can be fetched again, who verified it, and what was asked.
type Meta struct {
	// Locators maps a link kind (schema, object, receipt, evidence, map, request, observation) to where its bytes can be fetched.
	Locators map[string]string
	// Verifiers maps a link kind to the verifier that recomputes it. The map's verifier ID is always objreqmap.MapID.
	Verifiers map[string]Verifier
	// RegistryCommit is the registry commit the schema was read from.
	RegistryCommit string
	// ObservedKind is the key into the coverage rules.
	ObservedKind string
	// RequestedResourceID is what the observe call asked for.
	RequestedResourceID string
}

// link builds one link of a kind from its digest and the meta.
func (m Meta) link(kind, digest string) Link {
	return Link{Kind: kind, Digest: digest, Locator: m.Locators[kind], Verifier: m.Verifiers[kind], Outcome: "verified"}
}

// NewInput builds the input binding from the material by recomputing every digest and the observation admission itself, and then verifies it
// against the same material: a binding that does not verify is never returned.
func NewInput(m InputMaterial, meta Meta) (InputBinding, error) {
	mapped, _, mapID, err := mapObject(m, meta.ObservedKind)
	if err != nil {
		return InputBinding{}, fail(CodeMap, "%v", err)
	}
	object, err := receiptOutputDigest(m.Receipt)
	if err != nil {
		return InputBinding{}, fail(CodeReceipt, "%v", err)
	}
	acc, err := observation.Accept(m.Rules, meta.ObservedKind, meta.RequestedResourceID, m.Scope, observation.Outcome{Result: m.OracleResponse})
	if err != nil {
		e := fail(CodeObservation, "the answer is not an admissible observation: %v", err)
		e.Cause = causeOf(err)
		return InputBinding{}, e
	}
	mapLink := meta.link("map", Digest(mapped.Canonical()))
	mapLink.Verifier = Verifier{ID: mapID, Version: meta.Verifiers["map"].Version, SourcePin: meta.Verifiers["map"].SourcePin}
	b := InputBinding{
		Schema:  SchemaLink{Link: meta.link("schema", Digest(m.SchemaYAML)), RegistryCommit: meta.RegistryCommit},
		Object:  ObjectLink{Link: meta.link("object", object), ProjectionDigest: Digest(m.ObjectProjection)},
		Receipt: meta.link("receipt", Digest(m.Receipt)), Evidence: meta.link("evidence", Digest(m.Evidence)),
		Map: mapLink, Request: meta.link("request", Digest(m.Request)),
		Observation: ObservationLink{
			Link: meta.link("observation", Digest(m.OracleResponse)), ObservedKind: meta.ObservedKind,
			RequestedResourceID: meta.RequestedResourceID, RequestedScope: m.Scope.ScopeID,
			ReportedID: unquote(string(acc.State["id"])), ReportedScope: unquote(string(acc.State["compartmentId"])),
			RulesDigest: acc.RulesDigest, DerivationDigest: acc.DerivationDigest,
		},
	}
	if len(m.References) > 0 {
		refs, rerr := parseReferences(m.References)
		if rerr != nil {
			return InputBinding{}, rerr
		}
		l := meta.link("references", refs.Digest)
		b.References = &l
	}
	if err := VerifyInput(b, m); err != nil {
		return InputBinding{}, err
	}
	return b, nil
}
