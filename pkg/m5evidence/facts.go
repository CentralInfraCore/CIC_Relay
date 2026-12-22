package m5evidence

import (
	"io/fs"
	"regexp"
	"sort"

	"centralrelay/pkg/approval"
)

// digestForm is the closed form of a sha256 digest.
var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// The kinds of package a verifier reads.
const (
	// KindUpdate is an update package.
	KindUpdate = "update"
	// KindCreate is a create package.
	KindCreate = "create"
	// KindDelete is a delete package: a delete the provider accepted, whose absence was shown and closed.
	KindDelete = "delete"
	// KindResolution is a resolution package.
	KindResolution = "resolution"
	// KindWriteResolution is the package of a create (refused) or update that was UNCERTAIN and was resolved from the host's own record of
	// the request, with, for an accepted update, optionally the closing on the state after it.
	KindWriteResolution = "write-resolution"
	// KindAdoption is the package of an authorised binding of an existing object to a logical target: nothing was written to the provider.
	KindAdoption = "adoption"
	// KindBinding is the package of the identity of the object a create made: nothing was written to the provider.
	KindBinding = "binding"
)

// LedgerFact is one entry of the ledger a verified package retained.
type LedgerFact struct {
	// Seq is the position of the entry in the ledger.
	Seq uint64
	// State is RESERVED, COMPLETED, UNCERTAIN, REFUSED or RESOLVED.
	State string
	// Approval and Decision are the digests the entry names; Target is the ledger target.
	Approval, Decision, Target string
	// Evidence is the evidence digest of a REFUSED entry (the digest of the host's interaction record) or of a RESOLVED one.
	Evidence string
}

// Role is one expected relation: the parent is whatever holds the logical name Token names ("cic-ref:<scope>:<logical name>") of the
// parent kind's create operation Op, when the relation is judged. Member is the answer member for an adoption and the desired-state path for
// a create.
type Role struct {
	Member, Op, Token string
}

// Facts are what a verified package established, for a verifier that ties the package to a run. They are read from a package the
// verifier accepted and from nothing else.
type Facts struct {
	// Roles are the relations the signer expected of the object this package binds, by semantic role (never a provider identifier): for a
	// create, those the signed desired state refers to (each checked against what the ledger reserved the create with); for an adoption,
	// those the signed AdoptDecision states. Nothing the host observed is among them.
	Roles []Role
	// Kind is KindUpdate, KindCreate or KindResolution.
	Kind string
	// Approval and Decision are the digests of the Approval that authorised the write (for a resolution: the resolver's) and of its Decision.
	Approval, Decision string
	// Target is the ledger target of the write.
	Target string
	// RequestBodySHA256, Status, ETag and OpcRequestID are the write's request digest and the provider's answer (update and create only).
	RequestBodySHA256  string
	Status             int
	ETag, OpcRequestID string
	// InteractionDigest is the digest of the host's interaction record of the send, when the package's format carries it ("" for format 0).
	InteractionDigest string
	// Resolves names the uncertain write a resolution closed: its Approval and Decision digests.
	ResolvesApproval, ResolvesDecision string
	// AttemptDigest and ReadInteractionDigest are, for a resolution of format 1, the digest of the retained original attempt and of the
	// observation's interaction record ("" otherwise).
	AttemptDigest, ReadInteractionDigest string
	// ReleaseApproval, ReleaseDecision and AbsenceEvidence are, for a delete package, the closing that released the logical target and the
	// digest of the evidence of the absence it rests on.
	ReleaseApproval, ReleaseDecision, AbsenceEvidence string
	// ResolveApproval is, for a delete that was UNCERTAIN, the Approval of the resolution that stated the provider accepted it ("" when the
	// provider's answer was recorded directly).
	ResolveApproval string
	// DependentsReadDigest is, for a delete that rested on the host's own read of its object's dependents, the digest of the interaction
	// record of that read ("" for a delete that pinned none).
	DependentsReadDigest string
	// Outcome, Held and StateInteractionDigest are, for a write-resolution package, the resolution's outcome (EFFECTED: the provider accepted,
	// NOT_EFFECTED: it refused), whether an accepted update is still HELD (no closing: completion and state not shown), and the digest of the
	// host's own read that shows the state after an update (when closed).
	Outcome                string
	Held                   bool
	StateInteractionDigest string
	// AdoptionApproval is, for a delete of an adopted object, the Approval of the adoption the delete names ("" for any other package). For an
	// adoption package ReadInteractionDigest is the digest of the host's own read that shows the object under the logical name.
	AdoptionApproval string
	// Ledger is every entry of the retained ledger, in order.
	Ledger []LedgerFact
}

// VerifyFacts verifies the package of the kind in fsys under pol and, when it is accepted, returns what it established. A refused
// package has no facts.
func VerifyFacts(kind string, fsys fs.FS, pol Policy) (Result, *Facts) {
	var r *run
	var res Result
	switch kind {
	case KindUpdate:
		r, res = updateRun(fsys, pol)
	case KindCreate:
		r, res = createRun(fsys, pol)
	case KindResolution:
		r, res = resolutionRun(fsys, pol)
	case KindDelete:
		r, res = deleteRun(fsys, pol)
	case KindWriteResolution:
		r, res = writeResolutionRun(fsys, pol)
	case KindAdoption:
		r, res = adoptionRun(fsys, pol)
	case KindBinding:
		r, res = bindingRun(fsys, pol)
	default:
		return Result{Code: ReasonEvidenceMalformed, Detail: "unknown package kind " + kind}, nil
	}
	if !res.Accepted {
		return res, nil
	}
	f := &Facts{Kind: kind, Approval: r.apRef.ApprovalDigest, Decision: r.apRef.DecisionDigest, Target: r.apRef.Target, Roles: r.roles}
	if kind == KindAdoption && r.adopt != nil {
		for member, tok := range r.adopt.ExpectedRelations {
			f.Roles = append(f.Roles, Role{Member: member, Token: tok})
		}
		sort.Slice(f.Roles, func(i, j int) bool { return f.Roles[i].Member < f.Roles[j].Member })
	}
	if kind == KindAdoption || kind == KindBinding {
		f.ReadInteractionDigest, _ = r.record["read_interaction_digest"].(string)
	} else if kind == KindResolution {
		f.ResolvesApproval, f.ResolvesDecision = r.rdec.UncertainApprovalDigest, r.rdec.UncertainDecisionDigest
		f.AttemptDigest, _ = r.record["attempt_digest"].(string)
		f.ReadInteractionDigest, _ = r.record["read_interaction_digest"].(string)
	} else if kind == KindWriteResolution {
		f.RequestBodySHA256, _ = r.record["request_body_sha256"].(string)
		f.Status, f.InteractionDigest = r.execStatus, r.reqDigest
		f.ResolveApproval, f.Outcome, f.StateInteractionDigest = r.delResRef.ApprovalDigest, r.wr.outcome, r.wr.stateDigest
		f.Held = !r.wr.creates && r.wr.outcome == "EFFECTED" && !r.wr.closed
		if r.wr.closed {
			f.ReleaseApproval, f.ReleaseDecision, f.AbsenceEvidence = r.clRef.ApprovalDigest, r.clRef.DecisionDigest, r.ucdec.EvidenceDigest
		}
	} else if kind == KindDelete {
		f.Status, f.ETag, f.OpcRequestID, f.InteractionDigest = r.execStatus, r.execETag, r.execOPC, r.reqDigest
		f.ReleaseApproval, f.ReleaseDecision, f.AbsenceEvidence = r.clRef.ApprovalDigest, r.clRef.DecisionDigest, r.cldec.EvidenceDigest
		if r.resolved {
			f.ResolveApproval = r.delResRef.ApprovalDigest
		}
		f.DependentsReadDigest = r.dependentsRead
		if r.ddec != nil && r.ddec.BindingOrigin == approval.OriginAdopted {
			f.AdoptionApproval = r.ddec.BindingEvidence
		}
	} else {
		f.RequestBodySHA256, _ = r.record["request_body_sha256"].(string)
		f.Status, f.ETag, f.OpcRequestID, f.InteractionDigest = r.execStatus, r.execETag, r.execOPC, r.interaction
	}
	entries, rf := r.ledgerBase()
	if rf != nil { // an accepted package passed this check
		return Result{Code: rf.code, Detail: rf.detail}, nil
	}
	for _, e := range entries {
		f.Ledger = append(f.Ledger, LedgerFact{Seq: e.seq, State: e.state, Approval: e.approval, Decision: e.decision, Target: e.target, Evidence: e.evidence})
	}
	return res, f
}

// readInteraction reads the interaction digest of a record of format 1: a sha256 digest, present exactly when the manifest says
// the package is of that format. Format 0 records are not touched.
func (r *run) readInteraction(m map[string]any) *refusal {
	v, has := m["interaction_digest"]
	if !r.withInteraction {
		return nil
	}
	s, _ := v.(string)
	if !has || !digestForm.MatchString(s) {
		return refuse(ReasonEvidenceMalformed, "record.json: interaction_digest is missing or not sha256:<64 lowercase hex>")
	}
	r.interaction = s
	return nil
}
