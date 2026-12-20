package m5evidence

// create_verify.go verifies the two other packages of the controlled-write mechanism: the evidence of a create and the evidence
// of a resolution. Both run the same checks, in the same style, as the update package (the approval chain, the monotone
// revocations, the recomputed digests, the ledger and the proof chain); only what is specific to the kind differs.
//
// Create package (format "cic-m5-create-evidence/0-scaffold"), besides the files of an update package that apply to it
// (decision, approval, scs, contract, measurement, sent_body.bin, execute_result.json, ledger.*, history, bundles, keys, proof):
//
//	record.json   CICM5CreateRecordV0: the host record of the create, claims to be recomputed, never results
//	absence.json  CICAbsenceEvidenceV0 {scope_id, logical_target}: the evidence the Decision's absence_digest names. A create has
//	              no observation to derive from and no observation afterwards, so there is no observe1/observe2 and no post-state
//
// Resolution package (format "cic-m5-resolution-evidence/0-scaffold"):
//
//	record.json    CICM5ResolutionRecordV0: the approval and decision digests of the resolver and the bundle it was made under
//	decision.json  the ResolutionDecision; approval.json: the resolver's Approval
//	evidence.bin   the bytes whose sha256 is the Decision's evidence_digest
//	ledger.*, history.json, bundles/<N>.json, keys.json, proof.json
//
// Format "cic-m5-resolution-evidence/1" also retains the original attempt and the authority of the observation (resolution_v1.go).
//
// What these packages prove and what they do not. A create package proves that the Approval was valid for the create, that the
// scope and the logical target are the ones the operator pinned and the desired state names, that the sent body is the one the
// pinned contract derives from the desired state, that the ledger reserved the create and recorded its answer once, and that the
// absence evidence retained is the one the Decision named and is about this target. It does NOT prove that the provider lacked the
// object: that is what the absence evidence says, and judging it needs the provider. A resolution package proves the resolver's
// authority, that its target is one the operator pinned, that the evidence is the one the Decision names, that the ledger holds the
// UNCERTAIN write and its one RESOLVED entry with exactly the Decision's outcome and evidence, and, when the operator supplies a
// judge, that the judge finds the outcome shown. Without a judge it is refused: it never claims what the evidence shows.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// CreateFormatID is the format identifier of a create package.
const CreateFormatID = "cic-m5-create-evidence/0-scaffold"

// CreateFormatIDv1 is the create package format whose record also names the host's interaction record of the send.
const CreateFormatIDv1 = "cic-m5-create-evidence/1"

// ResolutionFormatID is the format identifier of a resolution package.
const ResolutionFormatID = "cic-m5-resolution-evidence/0-scaffold"

// CreatePins is the create the operator pinned: the same facts the controller is configured with, none of them from a package.
type CreatePins struct {
	// Operation, Method, Path and BindingDigest are the create's operation token, HTTP method, collection path and binding digest.
	Operation, Method, Path, BindingDigest string
	// Scopes are the scopes the create may be made in, and no others.
	Scopes []string
	// ScopePath and NamePath are the logical paths of the desired state that carry the scope and the logical target.
	ScopePath, NamePath string
	// CorrelationPath is the logical path at which the host put the correlation marker (the Approval's digest) into the body; "" means none.
	CorrelationPath string
	// References pins the members of the desired state that name a parent object (SCS path -> the create operation of the parent's kind). A
	// create of a kind that has any is verified with every such member resolved from the ledger's own bindings, never from the desired state.
	References map[string]string
	// ParentFields pins, for an adoption into a kind with References, the member of the listed element that shows each parent (member of the
	// desired state -> member of the listed element).
	ParentFields map[string]string
	// ParentRelations pins, for a reference whose parent the listing of the object does not show, the relation the provider keeps in another
	// resource: the operator's effective-configuration profile and the read of that resource (member of the desired state -> pin).
	ParentRelations map[string]resolutionjudge.RelationPin
}

// EvidenceJudge decides whether the evidence of a resolution shows the outcome and the target its Decision states. It is the
// same contract as the controller's judge: nil only when the evidence shows exactly that.
type EvidenceJudge interface {
	Judge(d *approval.ResolutionDecision, evidence []byte) error
}

// parseCreatePins reads the create_target member of a policy file.
func parseCreatePins(v any) (*CreatePins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: create_target must be an object")
	}
	var c CreatePins
	for k, x := range m {
		switch k {
		case "operation":
			c.Operation, _ = x.(string)
		case "method":
			c.Method, _ = x.(string)
		case "path":
			c.Path, _ = x.(string)
		case "binding_digest":
			c.BindingDigest, _ = x.(string)
		case "scopes":
			c.Scopes = stringList(x)
		case "scope_path":
			c.ScopePath, _ = x.(string)
		case "name_path":
			c.NamePath, _ = x.(string)
		case "correlation_path":
			c.CorrelationPath, _ = x.(string)
		case "references":
			refs, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: create_target.references must be an object")
			}
			c.References = map[string]string{}
			for member, op := range refs {
				o, isStr := op.(string)
				if member == "" || !isStr || o == "" {
					return nil, fmt.Errorf("policy: create_target.references: %q needs the create operation of its parent's kind", member)
				}
				c.References[member] = o
			}
		case "parent_relations":
			raw, err := json.Marshal(x)
			if err != nil {
				return nil, fmt.Errorf("policy: create_target.parent_relations: %v", err)
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&c.ParentRelations); err != nil {
				return nil, fmt.Errorf("policy: create_target.parent_relations: %v", err)
			}
			for member, pin := range c.ParentRelations {
				if _, err := pin.Parse(); member == "" || err != nil {
					return nil, fmt.Errorf("policy: create_target.parent_relations: %q needs a relation pin that parses", member)
				}
			}
		case "parent_fields":
			pf, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: create_target.parent_fields must be an object")
			}
			c.ParentFields = map[string]string{}
			for member, f := range pf {
				o, isStr := f.(string)
				if member == "" || !isStr || o == "" {
					return nil, fmt.Errorf("policy: create_target.parent_fields: %q needs the member of the listed element that shows the parent", member)
				}
				c.ParentFields[member] = o
			}
		default:
			return nil, fmt.Errorf("policy: create_target: unknown member %q", k)
		}
	}
	return &c, nil
}

// complete reports whether every pin is set.
func (c *CreatePins) complete() bool {
	return c != nil && c.Operation != "" && c.Method != "" && c.Path != "" && approvalid.ValidDigest(c.BindingDigest) && len(c.Scopes) > 0 && c.ScopePath != "" && c.NamePath != ""
}

// createRequired is the files every create package must retain.
var createRequired = []string{
	"record.json", "decision.json", "approval.json", "absence.json", "scs.json", "contract.json", "sent_body.bin", "execute_result.json",
	"ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json",
}

// createProof is the steps of the proof chain of a create package, in order.
var createProof = []proofStep{
	{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"},
}

// createRecordKeys is the members a create record may carry.
var createRecordKeys = map[string]bool{
	"kind": true, "approval_digest": true, "decision_digest": true, "authorized_at": true, "bundle_version": true, "bundle_digest": true,
	"revokes_digest": true, "member_contract_digest": true, "serializer_id": true, "expected_prr_digest": true, "actual_prr_digest": true,
	"request_body_sha256": true, "signed_at": true, "method": true, "path": true, "scope_id": true, "logical_target": true, "absence_digest": true,
}

// VerifyCreateDir verifies the create package in the directory dir under pol.
func VerifyCreateDir(dir string, pol Policy) Result { return VerifyCreate(os.DirFS(dir), pol) }

// VerifyCreate verifies a create package in fsys under pol. It never panics on package content and never reads outside fsys.
func VerifyCreate(fsys fs.FS, pol Policy) Result {
	_, res := createRun(fsys, pol)
	return res
}

// createRun verifies a create package and keeps the run, whose verified facts Facts reads.
func createRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: CreateFormatID, formatV1: CreateFormatIDv1, required: createRequired, proof: createProof, creates: true}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepCreateRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"create-gates", r.stepCreateGates},
		{"record-claims", r.stepCreateClaims},
		{"derivation", r.stepCreateDerive},
		{"execution", r.stepExecution},
		{"ledger", r.stepLedger},
		{"evidence-set", r.stepSet},
		{"proof-chain", r.stepProof},
	})
}

// stepCreateRecord parses the create record strictly.
func (r *run) stepCreateRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	for k := range m {
		if !createRecordKeys[k] && !(k == "interaction_digest" && r.withInteraction) {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if rf := r.readInteraction(m); rf != nil {
		return rf
	}
	if k, _ := m["kind"].(string); k != "CICM5CreateRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5CreateRecordV0")
	}
	for _, k := range []string{"approval_digest", "decision_digest", "authorized_at", "bundle_digest", "revokes_digest", "member_contract_digest",
		"serializer_id", "expected_prr_digest", "actual_prr_digest", "request_body_sha256", "method", "path", "scope_id", "logical_target", "absence_digest"} {
		if _, ok := reqString(m, k); !ok {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is missing or empty", k)
		}
	}
	if _, ok := m["bundle_version"].(json.Number); !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: bundle_version is missing")
	}
	r.record = m
	return nil
}

// stepCreateGates checks the CreateDecision against what the operator pinned and the retained evidence.
func (r *run) stepCreateGates() *refusal {
	pins, d := r.pol.Create, r.cdec
	if !pins.complete() {
		return refuse(ReasonPolicyIncomplete, "the policy does not pin a complete create target")
	}
	if d.DerivationID != realizationrel.DeriveCreateID {
		return refuse(approvalid.CodeDerivationUnsupported, "derivation_id %q is not the create derivation this verifier reproduces (%s)", d.DerivationID, realizationrel.DeriveCreateID)
	}
	if d.Operation != pins.Operation || d.BindingDigest != pins.BindingDigest {
		return refuse(ReasonCreateTargetMismatch, "the Decision's operation or binding digest is not the pinned create target")
	}
	if !contains(pins.Scopes, d.ScopeID) {
		return refuse(ReasonScopeNotAllowed, "scope %q is not one of the scopes the operator pinned", d.ScopeID)
	}
	r.wantContract = d.MemberContractDigest
	if rf := r.stepContract(); rf != nil {
		return rf
	}
	scsDigest, err := canonicalDigest(r.files["scs.json"])
	if err != nil {
		return numberRefusal("scs.json", err, ReasonEvidenceMalformed)
	}
	if scsDigest != d.SCSDigest {
		return refuse(approvalid.CodeSCSDigestMismatch, "the Decision's scs_digest %s is not the digest %s of the retained desired state", d.SCSDigest, scsDigest)
	}
	scs, err := realizationrel.ParseSCS(r.files["scs.json"])
	if err != nil {
		return refuse(mapRealization(err), "scs.json: %v", err)
	}
	if shared, err := scs.Digest(); err != nil || shared != scsDigest {
		return refuse(ReasonSelfCheckFailed, "the desired-state digest differs between the independent and the shared computation")
	}
	r.scs = scs
	for _, c := range []struct{ path, want, code, what string }{
		{pins.ScopePath, d.ScopeID, ReasonScopeMismatch, "scope"},
		{pins.NamePath, d.LogicalTarget, ReasonLogicalTargetMismatch, "logical target"},
	} {
		ch, has := scs.Changes[c.path]
		if v, isStr := ch.To.(string); !has || !ch.HasTo || ch.HasFrom || !isStr || v != c.want {
			return refuse(c.code, "the desired state does not add %s with the %s %q the Decision names", c.path, c.what, c.want)
		}
	}
	return r.checkAbsence()
}

// checkAbsence requires the retained absence evidence to be the evidence the Decision names and to be about its target.
func (r *run) checkAbsence() *refusal {
	raw := r.files["absence.json"]
	got, err := canonicalDigest(raw)
	if err != nil {
		return numberRefusal("absence.json", err, ReasonEvidenceMalformed)
	}
	if got != r.cdec.AbsenceDigest {
		return refuse(ReasonAbsenceMismatch, "the Decision names absence evidence %s, the retained evidence is %s", r.cdec.AbsenceDigest, got)
	}
	m, err := decodeObject(raw)
	if err != nil {
		return numberRefusal("absence.json", err, ReasonEvidenceMalformed)
	}
	if k, _ := m["kind"].(string); k != "CICAbsenceEvidenceV0" || len(m) != 3 {
		return refuse(ReasonEvidenceMalformed, "absence.json: must be a CICAbsenceEvidenceV0 with kind, scope_id and logical_target")
	}
	if s, _ := m["scope_id"].(string); s != r.cdec.ScopeID {
		return refuse(ReasonAbsenceMismatch, "the absence evidence is about scope %q, the Decision's scope is %q", s, r.cdec.ScopeID)
	}
	if l, _ := m["logical_target"].(string); l != r.cdec.LogicalTarget {
		return refuse(ReasonAbsenceMismatch, "the absence evidence is about %q, the Decision's logical target is %q", l, r.cdec.LogicalTarget)
	}
	return nil
}

// stepCreateClaims compares the record's claims with the Decision, the pins and the retained current bundle.
func (r *run) stepCreateClaims() *refusal {
	pins, d, rec := r.pol.Create, r.cdec, r.record
	for _, c := range []struct{ key, want, code string }{
		{"member_contract_digest", d.MemberContractDigest, ReasonContractDigestMismatch},
		{"method", pins.Method, ReasonCreateTargetMismatch},
		{"path", pins.Path, ReasonCreateTargetMismatch},
		{"scope_id", d.ScopeID, ReasonScopeMismatch},
		{"logical_target", d.LogicalTarget, ReasonLogicalTargetMismatch},
		{"absence_digest", d.AbsenceDigest, ReasonAbsenceMismatch},
	} {
		if got, _ := rec[c.key].(string); got != c.want {
			return refuse(c.code, "the record claims %s %q, expected %q", c.key, got, c.want)
		}
	}
	if r.pol.RecordSignedAt {
		if _, ok := recordTime(rec, "signed_at"); !ok {
			return refuse(ReasonSignedAtMissing, "the policy requires signed_at and the record has none in the closed RFC 3339 UTC form")
		}
	}
	return r.checkRevokesDigest()
}

// stepCreateDerive re-runs the create derivation from the retained desired state and contract and compares the sent bytes with it.
func (r *run) stepCreateDerive() *refusal {
	scs, rf := r.resolveCreateReferences(r.scs)
	if rf != nil {
		return rf
	}
	scs, err := scs.WithCorrelation(r.pol.Create.CorrelationPath, r.apRef.ApprovalDigest)
	if err != nil {
		return refuse(mapRealization(err), "derivation: %v", err)
	}
	exp, err := realizationrel.DeriveCreate(r.adm, scs)
	if err != nil {
		return refuse(mapRealization(err), "derivation: %v", err)
	}
	return r.checkSent(exp)
}

// resolutionRequired is the files every resolution package must retain.
var resolutionRequired = []string{
	"record.json", "decision.json", "approval.json", "evidence.bin", "ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json",
}

// resolutionProof is the steps of the proof chain of a resolution package, in order.
var resolutionProof = []proofStep{
	{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"},
}

// resolutionRecordKeys is the members a resolution record may carry.
var resolutionRecordKeys = map[string]bool{
	"kind": true, "approval_digest": true, "decision_digest": true, "authorized_at": true, "bundle_version": true, "bundle_digest": true, "revokes_digest": true,
}

// VerifyResolutionDir verifies the resolution package in the directory dir under pol.
func VerifyResolutionDir(dir string, pol Policy) Result { return VerifyResolution(os.DirFS(dir), pol) }

// VerifyResolution verifies a resolution package in fsys under pol. It never panics on package content and never reads
// outside fsys.
func VerifyResolution(fsys fs.FS, pol Policy) Result {
	_, res := resolutionRun(fsys, pol)
	return res
}

// resolutionRun verifies a resolution package and keeps the run, whose verified facts Facts reads.
func resolutionRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: ResolutionFormatID, formatV1: ResolutionFormatIDv1, required: resolutionRequired, proof: resolutionProof, rdec: &approval.ResolutionDecision{}}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"format", r.stepResolutionFormat},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepResolutionRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"resolution-gates", r.stepResolutionGates},
		{"original-attempt", r.stepOriginalAttempt},
		{"read-origin", r.stepReadOrigin},
		{"record-claims", r.checkRevokesDigest},
		{"ledger", r.stepResolutionLedger},
		{"proof-chain", r.stepProof},
	})
}

// stepResolutionRecord parses the resolution record strictly.
func (r *run) stepResolutionRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	for k := range m {
		if !r.resolutionKeyAllowed(k) {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if r.withInteraction {
		if rf := r.checkResolutionRecordV1(m); rf != nil {
			return rf
		}
	}
	if k, _ := m["kind"].(string); k != "CICM5ResolutionRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5ResolutionRecordV0")
	}
	for _, k := range []string{"approval_digest", "decision_digest", "authorized_at", "bundle_digest", "revokes_digest"} {
		if _, ok := reqString(m, k); !ok {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is missing or empty", k)
		}
	}
	if _, ok := m["bundle_version"].(json.Number); !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: bundle_version is missing")
	}
	r.record = m
	return nil
}

// pinnedResolutionTarget reports whether target belongs to an operation the operator pinned: the update operation with any
// resource, or the create operation in one of its pinned scopes.
func (r *run) pinnedResolutionTarget(target string) bool {
	if op := r.pol.UpdateOperation; op != "" && strings.HasPrefix(target, op+"|") {
		return true
	}
	if c := r.pol.Create; c.complete() {
		for _, s := range c.Scopes {
			if strings.HasPrefix(target, fmt.Sprintf("%s|create@%s/", c.Operation, s)) {
				return true
			}
		}
	}
	return false
}

// stepResolutionGates checks the target, the evidence and the judgement.
func (r *run) stepResolutionGates() *refusal {
	d := r.rdec
	if !r.pinnedResolutionTarget(d.Target) {
		return refuse(ReasonResolutionTargetMismatch, "the target %q is not one the operator pinned", d.Target)
	}
	evidence := r.files["evidence.bin"]
	if got := sha256Hex(evidence); got != d.EvidenceDigest {
		return refuse(ReasonEvidenceMismatch, "the Decision names evidence %s, the retained evidence is %s", d.EvidenceDigest, got)
	}
	if r.pol.Judge == nil {
		return refuse(ReasonEvidenceNotJudged, "no judge was supplied: what the evidence shows is not established")
	}
	if err := r.pol.Judge.Judge(d, evidence); err != nil {
		return refuse(ReasonEvidenceRejected, "%v", err)
	}
	return nil
}

// stepResolutionLedger requires the ledger to hold the write that was UNCERTAIN and its one RESOLVED entry, with exactly the
// outcome, evidence and resolver the Decision and the resolver's Approval state.
func (r *run) stepResolutionLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	d := r.rdec
	var res, unc, fin *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != d.UncertainApprovalDigest {
			continue
		}
		switch e.state {
		case "RESERVED":
			res = e
		case "UNCERTAIN":
			unc = e
		case "RESOLVED":
			fin = e
		}
	}
	if res == nil || unc == nil || fin == nil {
		return refuse(ReasonChainGap, "the ledger does not hold the reserved, uncertain and resolved entries of the write the Decision names")
	}
	if res.decision != d.UncertainDecisionDigest || res.target != d.Target || fin.target != d.Target {
		return refuse(ReasonChainGap, "the ledger entries of the write name another Decision or target than the resolution")
	}
	if fin.outcome != d.Outcome || fin.evidence != d.EvidenceDigest {
		return refuse(ReasonChainGap, "the ledger resolved the write with another outcome or evidence than the Decision states")
	}
	if fin.resolution != r.apRef.DecisionDigest || fin.resolver != r.apRef.ApprovalDigest {
		return refuse(ReasonChainGap, "the ledger resolved the write under another resolver Approval than the one verified")
	}
	return nil
}

// resolveCreateReferences gives the desired state the provider identifiers of its parents, from the ledger alone: each pinned member must
// carry a reference (never an identifier), the reference's target must be held by a binding or adoption recorded before this create was
// reserved, and the create's own RESERVED entry must name exactly the parent objects so found. The ledger replay has already checked that
// each of them was bound, settled and of the create's realization when the entry was written. Nothing in the desired state, the record or
// the package says what a parent's identifier is.
func (r *run) resolveCreateReferences(scs *realizationrel.SCS) (*realizationrel.SCS, *refusal) {
	pins := r.pol.Create.References
	entries, rf := r.ledgerBase()
	if rf != nil {
		return nil, rf
	}
	var own *ledgerEntry
	for i := range entries {
		if entries[i].approval == r.apRef.ApprovalDigest && entries[i].state == "RESERVED" {
			own = &entries[i]
		}
	}
	if own == nil {
		return nil, refuse(ReasonChainGap, "the ledger has no reserved entry for this Approval")
	}
	members := make([]string, 0, len(scs.Changes))
	for p := range scs.Changes {
		members = append(members, p)
	}
	sort.Strings(members)
	var found []string
	cur := scs
	for _, p := range members {
		ch := scs.Changes[p]
		tok, isStr := ch.To.(string)
		parentOp, pinned := pins[p]
		isRef := isStr && strings.HasPrefix(tok, "cic-ref:")
		switch {
		case !pinned && !isRef:
			continue
		case !pinned:
			return nil, refuse(ReasonReferenceNotPinned, "the desired state refers to a parent at %q, which the policy does not pin as a reference", p)
		case !isRef || !ch.HasTo || ch.HasFrom:
			return nil, refuse(ReasonReferenceLiteral, "%q is a reference to a parent object but the desired state carries something else", p)
		}
		scope, logical, ok := strings.Cut(strings.TrimPrefix(tok, "cic-ref:"), ":")
		if !ok || scope == "" || logical == "" {
			return nil, refuse(ReasonReferenceNotPinned, "the reference at %q is malformed", p)
		}
		target := parentOp + "|create@" + scope + "/" + logical
		var bound *ledgerEntry
		for i := range entries {
			e := &entries[i]
			if e.seq >= own.seq {
				break
			}
			if e.state == "BOUND" && e.target == target || e.state == "ADOPTED" && e.logical == target {
				bound = e
			}
		}
		if bound == nil {
			return nil, refuse(ReasonReferenceUnbound, "the ledger holds no binding of the parent %s:%s before this create was reserved", scope, logical)
		}
		next, err := cur.WithResolved(p, strings.TrimPrefix(bound.object, "obj|"))
		if err != nil {
			return nil, refuse(mapRealization(err), "derivation: %v", err)
		}
		cur = next
		found = append(found, bound.object)
		r.roles = append(r.roles, Role{Member: p, Op: parentOp, Token: tok})
	}
	have := strings.Fields(own.refs)
	if len(found) != len(have) {
		return nil, refuse(ReasonReferenceUnbound, "the ledger reserved this create with %d parent object(s), the desired state refers to %d", len(have), len(found))
	}
	sort.Strings(found)
	sort.Strings(have)
	for i := range found {
		if found[i] != have[i] {
			return nil, refuse(ReasonReferenceUnbound, "the parent objects the ledger recorded for this create are not the ones its references name")
		}
	}
	return cur, nil
}
