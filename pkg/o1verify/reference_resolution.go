// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"io/fs"
	"slices"
	"strings"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/m5evidence"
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
	// Relations are the graph relations the operator pinned, judged as the claim ClaimRelationConformance.
	Relations []RelationPin
}

// resolutionHolds checks the resolution an evaluation closed against the ledger of the verified write evidence: the document is made again
// from that ledger at the position it names, with the verifier's own pin, and must be the very same bytes. A ledger that does not reach the
// position, or that holds another state at it, derives another document. Nothing is passed on the digest alone.
func (e *evalStep) resolutionHolds(m boundrecord.InputMaterial, scope, resourceID string) bool {
	doc, ok := e.derivedFromLedger(m, scope)
	return ok && e.atTheObservedRead(doc, resourceID) && e.entriesAreEvidenced(doc)
}

// derivedFromLedger is the first of the three: the document is the ledger's own at the position it names.
func (e *evalStep) derivedFromLedger(m boundrecord.InputMaterial, scope string) (*refresolve.Doc, bool) {
	pin := e.opt.ReferencePolicy
	if pin == nil || pin.Realization == "" || pin.ScopeID == "" || len(pin.ParentSchemas) == 0 {
		e.refuse(codeResolution, "the evaluation closed a reference resolution and the verifier was given no pin to recompute it under")
		return nil, false
	}
	doc, err := refresolve.Parse(m.References)
	if err != nil {
		e.refuse(codeResolution, "%v", err)
		return nil, false
	}
	if doc.ScopeID != scope || doc.ScopeID != pin.ScopeID {
		e.refuse(codeResolution, "the resolution is of the scope %s, the observation's is %s and the pin's %s", doc.ScopeID, scope, pin.ScopeID)
		return nil, false
	}
	ledgers, ok := e.verifiedLedgers()
	if !ok {
		return nil, false
	}
	for _, l := range ledgers {
		again, err := fromledger.Make(fromledger.Source{Ledger: l, Through: doc.LedgerSeq, Realization: pin.Realization, ScopeID: pin.ScopeID, ParentSchemas: pin.ParentSchemas})
		if err == nil && bytes.Equal(again, m.References) {
			return doc, true
		}
	}
	e.refuse(codeResolution, "no verified ledger gives this resolution at the position %d", doc.LedgerSeq)
	return nil, false
}

// atTheObservedRead is the second: the position the document names is the one the host recorded in the list of the step that made the
// read this observation is the origin of, in the place immediately before that read's record. The place in the list is the order: the
// ledger had this position before the read, and no state of it after is the one the document shows. It says nothing about time.
func (e *evalStep) atTheObservedRead(doc *refresolve.Doc, resourceID string) bool {
	if rec, ok := e.positionBeforeRead(resourceID); ok {
		if rec.LedgerSeq != doc.LedgerSeq || rec.LedgerHead != doc.LedgerHead {
			e.refuse(codeResolution, "the resolution names the ledger position %d, the observation's read recorded %d", doc.LedgerSeq, rec.LedgerSeq)
			return false
		}
		return true
	}
	for pos := e.pos - 1; pos >= 0; pos-- {
		st, ok := e.steps[pos].(map[string]any)
		if !ok || str(st, "outcome.execution") != "SUCCEEDED" || str(st, "outcome.authorization") != "ALLOWED" {
			continue
		}
		list := e.opt.HostInteractions[str(st, "references.host_interactions.digest")]
		for i := len(list) - 1; i >= 0; i-- {
			r := list[i]
			if str(r, "decision") != "allowed" || str(r, "method") != "GET" || str(r, "intent.resource_id") != resourceID {
				continue
			}
			if i == 0 {
				e.refuse(codeResolution, "the observation's read has no ledger position recorded before it")
				return false
			}
			text, _ := list[i-1][ledgerpos.Header].(string)
			rec, err := ledgerpos.Parse([]byte(text))
			if err != nil || rec.Seq != i-1 {
				e.refuse(codeResolution, "the record before the observation's read is not a ledger position of its place")
				return false
			}
			if rec.LedgerSeq != doc.LedgerSeq || rec.LedgerHead != doc.LedgerHead {
				e.refuse(codeResolution, "the resolution names the ledger position %d, the observation's read recorded %d", doc.LedgerSeq, rec.LedgerSeq)
				return false
			}
			return true
		}
	}
	e.refuse(codeResolution, "no read of the observed object precedes the evaluation")
	return false
}

// entriesAreEvidenced is the third: every binding the document shows is the one a verified adoption or binding package proves. The package
// is verified under the operator's policy, is of the approval the entry names, and its own ledger holds the binding of that object under
// the entry's evidence digest. An entry no such package supports is refused, held or ended.
func (e *evalStep) entriesAreEvidenced(doc *refresolve.Doc) bool {
	type proof struct{ approval, evidence, object string }
	var proven []proof
	for _, p := range e.opt.WriteEvidence {
		if p.Kind != WriteAdoption && p.Kind != WriteBinding {
			continue
		}
		res, facts := m5evidence.VerifyFacts(p.Kind, p.FS, p.Policy)
		if !res.Accepted {
			e.refuse(codeResolution, "a binding package of the kind %s is refused (%s)", p.Kind, res.Code)
			return false
		}
		raw, err := fs.ReadFile(p.FS, "ledger.log")
		if err != nil {
			e.refuse(codeResolution, "a verified binding package kept no ledger")
			return false
		}
		bs, _, err := m5evidence.LedgerBindings(raw, 0)
		if err != nil {
			e.refuse(codeResolution, "%v", err)
			return false
		}
		for _, b := range bs {
			if b.Approval == facts.Approval {
				proven = append(proven, proof{b.Approval, b.Evidence, strings.TrimPrefix(b.Object, "obj|")})
			}
		}
	}
	for _, en := range doc.Entries {
		if !slices.Contains(proven, proof{en.BindingDigest, en.EvidenceDigest, en.ProviderID}) {
			e.refuse(codeResolution, "no verified adoption or binding package proves the binding of %s under %s", en.ProviderID, en.SemanticRef)
			return false
		}
	}
	return true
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

// readLedger is the ledger a write package retained.
func readLedger(p WritePackage) ([]byte, error) { return fs.ReadFile(p.FS, "ledger.log") }
