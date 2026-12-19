package o1verify

import (
	"bytes"
	"io/fs"
	"sort"

	"centralrelay/pkg/m5evidence"
)

// The kinds of write evidence package.
const (
	// WriteUpdate is the evidence of an update of an existing object.
	WriteUpdate = "update"
	// WriteCreate is the evidence of a create.
	WriteCreate = "create"
	// WriteResolution is the evidence that closed an uncertain write.
	WriteResolution = "resolution"
	// WriteDelete is the evidence of a delete the provider accepted, closed on the absence of the object.
	WriteDelete = "delete"
	// WriteWriteResolution is the evidence of a create (refused) or update that was UNCERTAIN and was resolved from the host's own record of
	// its request, with, for an accepted update, optionally the closing on the state after it.
	WriteWriteResolution = "write-resolution"
	// WriteAdoption is the evidence of an authorised binding of an existing object to a logical target. It writes nothing to the provider.
	WriteAdoption = "adoption"
	// WriteBinding is the evidence of which provider object a create made. It writes nothing to the provider.
	WriteBinding = "binding"
)

// ClaimWriteEvidence: every write evidence package of the run verifies offline under the operator's policy, and the packages are
// of one ledger (none is a fork of another). It does not bind a package to a step of the artifact: that link is not claimed.
const ClaimWriteEvidence = "write_evidence_chain"

// The reasons the write evidence claim is not established.
const (
	// ReasonNoWriteEvidence: no write evidence package was supplied.
	ReasonNoWriteEvidence = "NO_WRITE_EVIDENCE"
	// ReasonWriteEvidenceRefused: a package is refused by the write verifier; the basis names which and why.
	ReasonWriteEvidenceRefused = "WRITE_EVIDENCE_REFUSED"
	// ReasonWriteLedgerFork: two packages hold ledgers that are not one chain.
	ReasonWriteLedgerFork = "WRITE_LEDGER_FORK"
	// ReasonWriteKindUnknown: a package is of a kind this verifier does not read.
	ReasonWriteKindUnknown = "WRITE_KIND_UNKNOWN"
)

// WritePackage is one write evidence package and the operator's policy it is verified under.
type WritePackage struct {
	// Kind is WriteUpdate, WriteCreate, WriteResolution, WriteDelete or WriteWriteResolution.
	Kind string
	// FS holds the package.
	FS fs.FS
	// Policy is the operator's pins; none of it is read from the package.
	Policy m5evidence.Policy
}

// writeOutcome is the judgement of the supplied write evidence.
type writeOutcome struct {
	supplied bool
	reason   string
	basis    []string
}

// writeVerifiers are the verifiers of the kinds; a test of the aggregation replaces them, the real ones are tested in m5evidence.
var writeVerifiers = map[string]func(fs.FS, m5evidence.Policy) m5evidence.Result{
	WriteUpdate: m5evidence.Verify, WriteCreate: m5evidence.VerifyCreate, WriteResolution: m5evidence.VerifyResolution,
	WriteDelete: m5evidence.VerifyDelete, WriteWriteResolution: m5evidence.VerifyWriteResolution, WriteAdoption: m5evidence.VerifyAdoption, WriteBinding: m5evidence.VerifyBinding,
}

// judgeWrite verifies every package and requires the ledgers to be one chain: for any two, the shorter is a prefix of the longer.
func judgeWrite(pkgs []WritePackage) writeOutcome {
	if len(pkgs) == 0 {
		return writeOutcome{reason: ReasonNoWriteEvidence}
	}
	out := writeOutcome{supplied: true}
	var ledgers [][]byte
	for _, p := range pkgs {
		verify, known := writeVerifiers[p.Kind]
		if !known {
			return writeOutcome{supplied: true, reason: ReasonWriteKindUnknown, basis: []string{"kind=" + p.Kind}}
		}
		res := verify(p.FS, p.Policy)
		if !res.Accepted {
			return writeOutcome{supplied: true, reason: ReasonWriteEvidenceRefused, basis: []string{"kind=" + p.Kind, "refusal=" + res.Code}}
		}
		out.basis = append(out.basis, "write_package="+p.Kind)
		raw, err := fs.ReadFile(p.FS, "ledger.log")
		if err != nil { // a verified package retained its ledger; unreachable
			return writeOutcome{supplied: true, reason: ReasonWriteEvidenceRefused, basis: []string{"kind=" + p.Kind, "refusal=no ledger"}}
		}
		ledgers = append(ledgers, raw)
	}
	sort.Slice(ledgers, func(i, j int) bool { return len(ledgers[i]) < len(ledgers[j]) })
	for i := 1; i < len(ledgers); i++ {
		if !bytes.HasPrefix(ledgers[i], ledgers[i-1]) {
			return writeOutcome{supplied: true, reason: ReasonWriteLedgerFork, basis: out.basis}
		}
	}
	sort.Strings(out.basis)
	return out
}
