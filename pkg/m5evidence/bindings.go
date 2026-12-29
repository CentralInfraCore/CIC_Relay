// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package m5evidence

import (
	"errors"
	"strconv"
	"strings"
)

// The objects a consumption ledger binds, derived from the ledger alone. It is the one function the host (which makes a reference
// resolution) and the offline verifier (which recomputes it) both call, so that a resolution is what the ledger says and nothing a
// caller chose.

// Binding origins and states of a LedgerBinding.
const (
	// BindingCreated: the object was made by a create of the relay and bound from the host's own read.
	BindingCreated = "created"
	// BindingAdopted: the object existed and the relay adopted it.
	BindingAdopted = "adopted"
	// BindingHeld: the binding stands.
	BindingHeld = "held"
	// BindingEnded: a delete of the object was accepted and released, or the binding was ended on evidence that the object was removed
	// outside the relay (see EndedExternally).
	BindingEnded = "ended"
)

// LedgerBinding is one object bound on the ledger.
type LedgerBinding struct {
	// Object is the ledger's key of the object (obj|<provider id>).
	Object string
	// Logical is the logical target the binding stands for (<operation>|create@<scope>/<name>).
	Logical string
	// Realization is the digest of the realization context the binding was made under.
	Realization string
	// Origin is BindingCreated or BindingAdopted.
	Origin string
	// State is BindingHeld or BindingEnded.
	State string
	// Approval is the digest of the Approval of the create or of the adoption that made the binding.
	Approval string
	// Evidence is the digest of the evidence the binding was made from.
	Evidence string
	// Refs are the parent objects (lock keys) the ledger recorded with the binding: for a created object, those its create was reserved with
	// (the authorised expectation, resolved from the references of the signed desired state); for an adopted one, those the host's own read
	// showed at the adoption (what was observed).
	Refs []string
	// Seq is the sequence number of the entry that made the binding, and EndSeq the one that released it (0 while held).
	Seq, EndSeq uint64
	// EndedExternally is true for a binding that an ENDED entry ended: the object was removed outside the relay and no delete of the relay's
	// own stands behind the ending.
	EndedExternally bool
}

// LedgerBindings reads a ledger and returns every object it binds in the order of the bindings, with the state each binding had after
// entry through (0: after the last entry), and the chain digest of that entry. The ledger is validated whole first: a ledger that is
// corrupt, gapped or forked is refused, never read; a state later than through is never shown.
func LedgerBindings(raw []byte, through uint64) ([]LedgerBinding, string, error) {
	entries, heads, rf := parseLedger(raw)
	if rf != nil {
		return nil, "", errors.New(rf.code + ": " + rf.detail)
	}
	marks := map[string]ledgerEntry{}
	var out []LedgerBinding
	index := map[string]int{} // approval of the create or the adoption -> position in out
	if through == 0 {
		through = uint64(len(entries))
	}
	if through > uint64(len(entries)) {
		return nil, "", errors.New("the ledger has no entry " + strconv.FormatUint(through, 10))
	}
	for _, e := range entries[:through] {
		switch e.state {
		case "RESERVED":
			marks[e.approval] = e
		case "ADOPTED":
			index[e.approval] = len(out)
			out = append(out, LedgerBinding{Object: e.object, Logical: e.logical, Realization: e.realization, Origin: BindingAdopted, State: BindingHeld,
				Approval: e.approval, Evidence: e.evidence, Refs: strings.Fields(e.refs), Seq: e.seq})
		case "BOUND":
			mk := marks[e.approval]
			index[e.approval] = len(out)
			out = append(out, LedgerBinding{Object: e.object, Logical: mk.target, Realization: e.realization, Origin: BindingCreated, State: BindingHeld,
				Approval: e.approval, Evidence: e.evidence, Refs: strings.Fields(mk.refs), Seq: e.seq})
		case "RELEASED":
			mk := marks[e.approval]
			if i, ok := index[mk.creator]; ok && mk.deletes {
				out[i].State, out[i].EndSeq = BindingEnded, e.seq
			}
		case "ENDED":
			if i, ok := index[e.creator]; ok {
				out[i].State, out[i].EndSeq, out[i].EndedExternally = BindingEnded, e.seq, true
			}
		}
	}
	return out, heads[through-1], nil
}
