// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"io/fs"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/refresolve"
	"centralrelay/pkg/refresolve/fromledger"
)

// codeResolution: the reference resolution an evaluation closed is not the one the verified ledger gives.
const codeResolution = "REFERENCE_RESOLUTION_NOT_DERIVED"

// ReferencePolicy is the operator's pin of what a reference resolution is recomputed under: the realization the bindings must carry, its
// scope and which create operation makes an object of which schema. None of it is read from the evidence being checked.
type ReferencePolicy struct {
	// Realization is the digest of the realization context.
	Realization string
	// ScopeID is the scope of the realization.
	ScopeID string
	// ParentSchemas maps a create operation to the schema its objects are the parents of.
	ParentSchemas map[string]string
}

// resolutionHolds checks the resolution an evaluation closed against the ledger of the verified write evidence: the document is made again
// from that ledger at the position it names, with the verifier's own pin, and must be the very same bytes. A ledger that does not reach the
// position, or that holds another state at it, derives another document. Nothing is passed on the digest alone.
func (e *evalStep) resolutionHolds(m boundrecord.InputMaterial, scope string) bool {
	pin := e.opt.ReferencePolicy
	if pin == nil || pin.Realization == "" || pin.ScopeID == "" || len(pin.ParentSchemas) == 0 {
		e.refuse(codeResolution, "the evaluation closed a reference resolution and the verifier was given no pin to recompute it under")
		return false
	}
	doc, err := refresolve.Parse(m.References)
	if err != nil {
		e.refuse(codeResolution, "%v", err)
		return false
	}
	if doc.ScopeID != scope || doc.ScopeID != pin.ScopeID {
		e.refuse(codeResolution, "the resolution is of the scope %s, the observation's is %s and the pin's %s", doc.ScopeID, scope, pin.ScopeID)
		return false
	}
	ledgers, ok := e.verifiedLedgers()
	if !ok {
		return false
	}
	for _, l := range ledgers {
		again, err := fromledger.Make(fromledger.Source{Ledger: l, Through: doc.LedgerSeq, Realization: pin.Realization, ScopeID: pin.ScopeID, ParentSchemas: pin.ParentSchemas})
		if err == nil && bytes.Equal(again, m.References) {
			return true
		}
	}
	e.refuse(codeResolution, "no verified ledger gives this resolution at the position %d", doc.LedgerSeq)
	return false
}

// verifiedLedgers are the ledgers of the write evidence packages that verify under the operator's policies.
func (e *evalStep) verifiedLedgers() ([][]byte, bool) {
	var out [][]byte
	for _, p := range e.opt.WriteEvidence {
		verify, known := writeVerifiers[p.Kind]
		if !known {
			continue
		}
		if res := verify(p.FS, p.Policy); !res.Accepted {
			e.refuse(codeResolution, "a write evidence package of the kind %s is refused (%s)", p.Kind, res.Code)
			return nil, false
		}
		raw, err := fs.ReadFile(p.FS, "ledger.log")
		if err != nil {
			e.refuse(codeResolution, "a verified package kept no ledger")
			return nil, false
		}
		out = append(out, raw)
	}
	if len(out) == 0 {
		e.refuse(codeResolution, "no write evidence was supplied to derive the resolution from")
		return nil, false
	}
	return out, true
}
