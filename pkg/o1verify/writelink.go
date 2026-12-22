package o1verify

import (
	"encoding/json"
	"sort"

	"centralrelay/pkg/m5evidence"
)

// ClaimWriteLink: every write of the run is tied to its evidence, and every write package to a write of the run. An interaction of
// the artifact that carries a write link (the Approval and the Decision it was authorised by) is covered by a package whose Approval,
// Decision, request digest and answer are the interaction's, or, for a request the host refused before the transport, by a ledger
// REFUSED entry that holds the digest of that very interaction record; an interaction that failed after the transport is covered by an
// UNCERTAIN or RESOLVED ledger entry. A package of format 1 also names the digest of the host's interaction record of the send, and
// it must be the interaction's own; one of format 0 does not, and the basis then says interaction_digest=not_bound. A package that no interaction of the run names, a second interaction under one Approval and a
// resolution of a write the run did not make are refused. The ledger is read for these entries only: that it is complete, or that no
// other branch of it exists, is not claimed.
const ClaimWriteLink = "write_evidence_link"

// The reasons the write link claim is not established.
const (
	// ReasonWriteNotCovered: an interaction of the run that wrote has no package or ledger entry that covers it.
	ReasonWriteNotCovered = "WRITE_INTERACTION_NOT_COVERED"
	// ReasonWritePackageMismatch: a package names the Approval of an interaction but not its Decision, request digest or answer.
	ReasonWritePackageMismatch = "WRITE_PACKAGE_MISMATCH"
	// ReasonWritePackageNotInRun: a package belongs to no write of the artifact (left over, or from another run).
	ReasonWritePackageNotInRun = "WRITE_PACKAGE_NOT_IN_RUN"
	// ReasonWriteApprovalReused: two interactions of the run, or two packages, rest on one Approval.
	ReasonWriteApprovalReused = "WRITE_APPROVAL_REUSED"
	// ReasonWriteInteractionNotBound: the full acceptance was asked for and an allowed write is tied to its package by fields only, the
	// package (format 0) not naming the host's interaction record of the send.
	ReasonWriteInteractionNotBound = "WRITE_INTERACTION_NOT_BOUND"
	// ReasonWriteStillHeld: the full acceptance was asked for and a package says an accepted update is still HELD: the provider accepted the
	// request, and nothing yet shows that the update completed or the state after it.
	ReasonWriteStillHeld = "WRITE_STILL_HELD"
	// ReasonAdoptionReadNotInRun: the read an adoption rests on is not an interaction record of the artifact: the evidence is missing from the
	// run, from another run, or substituted.
	ReasonAdoptionReadNotInRun = "ADOPTION_READ_NOT_IN_RUN"
	// ReasonDependentsReadNotInRun: the host's own dependents read a delete rests on is not an interaction record of the artifact.
	ReasonDependentsReadNotInRun = "DEPENDENTS_READ_NOT_IN_RUN"
	// ReasonBindingReadNotInRun: the read a binding of a create's object rests on is not an interaction record of the artifact.
	ReasonBindingReadNotInRun = "BINDING_READ_NOT_IN_RUN"
	// ReasonBindingNotEvidenced: a binding names a create that is no write of the artifact's run: the origin of the object identity is
	// not tied to the run.
	ReasonBindingNotEvidenced = "BINDING_NOT_EVIDENCED"
	// ReasonAdoptionNotEvidenced: a delete names an adopted binding and no adoption package of that Approval was supplied.
	ReasonAdoptionNotEvidenced = "ADOPTION_NOT_EVIDENCED"
	// ReasonNoWriteInteraction: the artifact records no write link, so there is nothing to tie a package to.
	ReasonNoWriteInteraction = "NO_WRITE_INTERACTION"
)

// writeInteraction is one interaction record of the run that carries a write link.
type writeInteraction struct {
	list, index               string
	approval, decision        string
	outcome                   string // allowed, denied or failed
	requestBody, recordDigest string
	status                    string
}

// appendWriteLinks adds the link-bearing records of one verified list, once per list and position.
func appendWriteLinks(into []writeInteraction, list string, recs []map[string]any, per []string) []writeInteraction {
	for i, r := range recs {
		a := str(r, "intent.approval_digest")
		if a == "" {
			continue
		}
		idx := list + "#" + itoa(i)
		dup := false
		for _, w := range into {
			dup = dup || w.list+"#"+w.index == idx
		}
		if dup {
			continue
		}
		into = append(into, writeInteraction{list: list, index: itoa(i), approval: a, decision: str(r, "intent.decision_digest"), outcome: str(r, "decision"),
			requestBody: str(r, "request_body_sha256"), status: numberOf(r, "status"), recordDigest: per[i]})
	}
	return into
}

// numberOf reads an integer member of a record as the digits it is written with. A record of the artifact decodes numbers exactly
// (json.Number), a scripted one may hold a string; anything else is "".
func numberOf(m map[string]any, path string) string {
	v, _ := walk(m, path)
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case string:
		return x
	}
	return ""
}

// itoa writes a small non-negative integer.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// writeFacts reads the facts of a package the verifier accepts; a test replaces it.
var writeFacts = m5evidence.VerifyFacts

// judgeLink ties the packages to the writes of the run, in both directions.
func judgeLink(pkgs []WritePackage, links []writeInteraction) writeOutcome {
	return judgeLinkMode(pkgs, links, false)
}

// judgeLinkMode is judgeLink; strict refuses an allowed write that a package ties only by fields (the full acceptance).
func judgeLinkMode(pkgs []WritePackage, links []writeInteraction, strict bool) writeOutcome {
	return judgeLinkFull(pkgs, links, nil, strict)
}

// judgeLinkFull is judgeLinkMode that also knows the digests of every interaction record of the artifact (reads nil: none are known, and an
// adoption package, which rests on a read, is then not in the run).
func judgeLinkFull(pkgs []WritePackage, links []writeInteraction, reads map[string]bool, strict bool) writeOutcome {
	if len(pkgs) == 0 {
		return writeOutcome{reason: ReasonNoWriteEvidence}
	}
	var facts []*m5evidence.Facts
	for _, p := range pkgs {
		res, f := writeFacts(p.Kind, p.FS, p.Policy)
		if f == nil || !res.Accepted {
			return writeOutcome{supplied: true, reason: ReasonWriteEvidenceRefused, basis: []string{"kind=" + p.Kind, "refusal=" + res.Code}}
		}
		facts = append(facts, f)
	}
	fail := func(reason string, basis ...string) writeOutcome {
		return writeOutcome{supplied: true, reason: reason, basis: basis}
	}
	var onlyAdoptions = true
	for _, f := range facts {
		onlyAdoptions = onlyAdoptions && (f.Kind == m5evidence.KindAdoption || f.Kind == m5evidence.KindBinding)
	}
	if len(links) == 0 && !onlyAdoptions {
		return fail(ReasonNoWriteInteraction)
	}
	byApproval := map[string]writeInteraction{}
	for _, l := range links {
		if _, again := byApproval[l.approval]; again {
			return fail(ReasonWriteApprovalReused, "approval="+l.approval)
		}
		byApproval[l.approval] = l
	}
	packaged := map[string]*m5evidence.Facts{}
	for _, f := range facts {
		if f.Kind == m5evidence.KindResolution || f.Kind == m5evidence.KindAdoption || f.Kind == m5evidence.KindBinding {
			continue
		}
		if _, again := packaged[f.Approval]; again {
			return fail(ReasonWriteApprovalReused, "approval="+f.Approval)
		}
		packaged[f.Approval] = f
	}
	ledgerOf := func(approval string) (states []m5evidence.LedgerFact) {
		seen := map[uint64]bool{}
		for _, f := range facts {
			for _, e := range f.Ledger {
				if e.Approval == approval && !seen[e.Seq] {
					seen[e.Seq] = true
					states = append(states, e)
				}
			}
		}
		return states
	}
	has := func(entries []m5evidence.LedgerFact, state string, ok func(m5evidence.LedgerFact) bool) bool {
		for _, e := range entries {
			if e.State == state && ok(e) {
				return true
			}
		}
		return false
	}
	// the interactions of the run, each covered
	approvals := make([]string, 0, len(byApproval))
	for a := range byApproval {
		approvals = append(approvals, a)
	}
	sort.Strings(approvals)
	var unbound []string
	for _, a := range approvals {
		l := byApproval[a]
		entries := ledgerOf(a)
		sameDecision := func(e m5evidence.LedgerFact) bool { return e.Decision == l.decision }
		switch l.outcome {
		case "allowed":
			f, ok := packaged[a]
			switch {
			case !ok:
				return fail(ReasonWriteNotCovered, "approval="+a, "interaction=allowed")
			case f.Decision != l.decision || f.RequestBodySHA256 != l.requestBody || itoa(f.Status) != l.status:
				return fail(ReasonWritePackageMismatch, "approval="+a)
			case f.InteractionDigest != "" && f.InteractionDigest != l.recordDigest:
				return fail(ReasonWritePackageMismatch, "approval="+a, "interaction_digest=differs")
			case f.InteractionDigest == "":
				unbound = append(unbound, a)
			}
		case "denied":
			if !has(entries, "REFUSED", func(e m5evidence.LedgerFact) bool { return sameDecision(e) && e.Evidence == l.recordDigest }) {
				return fail(ReasonWriteNotCovered, "approval="+a, "interaction=denied")
			}
		case "failed":
			if !has(entries, "UNCERTAIN", sameDecision) && !has(entries, "RESOLVED", sameDecision) {
				return fail(ReasonWriteNotCovered, "approval="+a, "interaction=failed")
			}
		default:
			return fail(ReasonWriteNotCovered, "approval="+a, "interaction="+l.outcome)
		}
	}
	// the adoptions: each rests on a read that is a record of this run, and a delete of an adopted object has the adoption's package
	adopted := map[string]*m5evidence.Facts{}
	for _, f := range facts {
		if f.Kind != m5evidence.KindAdoption {
			continue
		}
		if _, again := adopted[f.Approval]; again {
			return fail(ReasonWriteApprovalReused, "approval="+f.Approval)
		}
		if !reads[f.ReadInteractionDigest] {
			return fail(ReasonAdoptionReadNotInRun, "approval="+f.Approval)
		}
		adopted[f.Approval] = f
	}
	for _, f := range facts {
		if f.AdoptionApproval != "" && adopted[f.AdoptionApproval] == nil {
			return fail(ReasonAdoptionNotEvidenced, "delete="+f.Approval, "adoption="+f.AdoptionApproval)
		}
	}
	// the packages, each belonging to a write of the run
	// the bindings: each rests on a read that is a record of this run, and on a create (effected or resolved) that is a write of the run;
	// one create has one binding
	bound := map[string]bool{}
	for _, f := range facts {
		if f.Kind != m5evidence.KindBinding {
			continue
		}
		if bound[f.Approval] {
			return fail(ReasonWriteApprovalReused, "binding="+f.Approval)
		}
		bound[f.Approval] = true
		if !reads[f.ReadInteractionDigest] {
			return fail(ReasonBindingReadNotInRun, "approval="+f.Approval)
		}
		if _, ok := byApproval[f.Approval]; !ok {
			return fail(ReasonBindingNotEvidenced, "approval="+f.Approval)
		}
	}
	// the dependents reads: a delete that rests on the host's own read of its object's dependents rests on a record of this run
	for _, f := range facts {
		if f.Kind == m5evidence.KindDelete && f.DependentsReadDigest != "" && !reads[f.DependentsReadDigest] {
			return fail(ReasonDependentsReadNotInRun, "delete="+f.Approval)
		}
	}
	for _, f := range facts {
		if f.Kind == m5evidence.KindAdoption || f.Kind == m5evidence.KindBinding {
			continue
		}
		a := f.Approval
		if f.Kind == m5evidence.KindResolution {
			a = f.ResolvesApproval
		}
		l, ok := byApproval[a]
		if !ok || (f.Kind == m5evidence.KindResolution && (l.outcome != "failed" || l.decision != f.ResolvesDecision)) {
			return fail(ReasonWritePackageNotInRun, "kind="+f.Kind, "approval="+a)
		}
	}
	if strict {
		for _, f := range facts {
			if f.Held {
				return fail(ReasonWriteStillHeld, "approval="+f.Approval)
			}
		}
	}
	if strict && len(unbound) > 0 {
		return fail(ReasonWriteInteractionNotBound, "approval="+unbound[0], "format=0")
	}
	basis := []string{"ledger_completeness=not_claimed"}
	// an allowed write is tied by the exact digest of its interaction record only where the package's format carries it
	for _, a := range unbound {
		basis = append(basis, "interaction_digest=not_bound:"+a)
	}
	for _, a := range approvals {
		basis = append(basis, "linked="+byApproval[a].outcome)
	}
	for range adopted {
		basis = append(basis, "linked=adoption")
	}
	for range bound {
		basis = append(basis, "linked=binding")
	}
	return writeOutcome{supplied: true, basis: basis}
}
