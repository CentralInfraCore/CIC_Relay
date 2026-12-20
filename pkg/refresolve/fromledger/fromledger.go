// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package fromledger makes the reference resolution of a realization from the consumption ledger, and nothing else. The host calls it to
// give the evaluation its document; the offline verifier calls the same function over the retained ledger to recompute it. A document
// is therefore what the ledger says at one position of it, never what a caller put there.
package fromledger

import (
	"encoding/json"
	"fmt"
	"strings"

	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/refresolve"
)

// Source is what a resolution is made of: the ledger bytes, the position the bindings are read after, the realization they must have been
// bound under, its scope, and which create operation makes an object of which schema.
type Source struct {
	// Ledger is the bytes of the consumption ledger.
	Ledger []byte
	// Through is the entry after which the bindings are read; 0 is the last.
	Through uint64
	// Realization is the digest of the realization context a binding must carry.
	Realization string
	// ScopeID is the scope (compartment) of the realization.
	ScopeID string
	// ParentSchemas maps the create operation of an object (for example create_vcn) to the schema its semantic reference points at.
	ParentSchemas map[string]string
}

// Make is the document's bytes. An object bound under another realization or scope, or by an operation the source does not name, is not in it.
func Make(src Source) ([]byte, error) {
	bs, head, err := m5evidence.LedgerBindings(src.Ledger, src.Through)
	if err != nil {
		return nil, err
	}
	seq := src.Through
	if seq == 0 {
		seq = ledgerLen(src.Ledger)
	}
	doc := struct {
		Kind     string             `json:"kind"`
		Contract string             `json:"contract"`
		ScopeID  string             `json:"scope_id"`
		Seq      uint64             `json:"ledger_seq"`
		Head     string             `json:"ledger_head"`
		Entries  []refresolve.Entry `json:"entries"`
	}{refresolve.Kind, refresolve.Contract, src.ScopeID, seq, head, []refresolve.Entry{}}
	for _, b := range bs {
		op, rest, ok := strings.Cut(b.Logical, "|create@")
		schema, named := src.ParentSchemas[op]
		scope, name, split := strings.Cut(rest, "/")
		id, isObj := strings.CutPrefix(b.Object, "obj|")
		if !ok || !named || !split || scope != src.ScopeID || name == "" || !isObj || id == "" || b.Realization != src.Realization {
			continue
		}
		state := refresolve.StateHeld
		if b.State == m5evidence.BindingEnded {
			state = refresolve.StateEnded
		}
		origin := refresolve.OriginCreated
		if b.Origin == m5evidence.BindingAdopted {
			origin = refresolve.OriginAdopted
		}
		doc.Entries = append(doc.Entries, refresolve.Entry{ProviderID: id, ParentSchema: schema, SemanticRef: "cic-ref:" + scope + ":" + name,
			BindingDigest: b.Approval, BindingOrigin: origin, BindingState: state, EvidenceDigest: b.Evidence})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if _, err := refresolve.Parse(raw); err != nil {
		return nil, fmt.Errorf("the resolution made from the ledger is not a valid document: %w", err)
	}
	return raw, nil
}

// ledgerLen counts the lines of the ledger.
func ledgerLen(raw []byte) uint64 {
	n := uint64(0)
	for _, c := range raw {
		if c == '\n' {
			n++
		}
	}
	return n
}
