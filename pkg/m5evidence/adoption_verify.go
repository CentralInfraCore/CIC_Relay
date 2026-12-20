package m5evidence

// adoption_verify.go verifies the evidence package of an ADOPTION (format "cic-m5-adoption-evidence/0"): the authorised binding of an
// object that exists at the provider to a logical target. It stands on its own, with no delete: nothing was written to the provider.
//
// Files, besides the ones every package holds (ledger.*, history, bundles, keys, proof):
//
//	decision.json, approval.json   the AdoptDecision and the Approval that authorised the binding
//	adopt_evidence.bin             the host's own list read of the logical name that shows the object (the evidence the Decision names)
//	read_authz.json                the authority the read was made under (an external-read grant keyed by the read's interaction digest)
//	record.json                    CICM5AdoptionRecordV0: the host's claims, recomputed here
//
// Five things are tied, and none stands for another: the Decision and the Approval (authorization, the normative order); the Decision's
// operation, binding and scope against the operator's pins (the create target the logical target belongs to); the evidence the Decision
// digests against the retained bytes, and the judge's finding that the read shows the object exactly once under the logical name (the proof
// of the binding); the read's authority (an external-read grant of the pinned read, for exactly this read); and the ledger's ADOPTED entry
// (object, logical target, Decision, evidence). The package says that the binding was made. It does not say that the object is in the state
// a desired state asks for: binding and conformance are two statements, and an object that has drifted is bound just as well. Nor does it say
// the binding still holds: a later delete that releases it is another package.
//
// Taken as the host's claim, not proven here: that the read record is the host's own (its log is protected by a key the verifier does not
// hold). An independent origin proof is the artifact binding of the o1verify side: the artifact's interaction list carries the read record,
// and the package's Facts name its digest.

import (
	"encoding/json"
	"io/fs"
	"os"
	"sort"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/resolutionjudge"
)

// AdoptionFormatID is the format identifier of an adoption package.
const AdoptionFormatID = "cic-m5-adoption-evidence/0"

// adoptionRequired are the files of an adoption package.
var adoptionRequired = []string{"record.json", "decision.json", "approval.json", "adopt_evidence.bin", "read_authz.json", "ledger.log", "ledger.highwater",
	"history.json", "keys.json", "proof.json"}

// adoptionProof is the proof chain of an adoption package: name and file, in order.
var adoptionProof = []proofStep{{"decision", "decision.json"}, {"approval", "approval.json"}, {"adopt_evidence", "adopt_evidence.bin"},
	{"read_authz", "read_authz.json"}, {"record", "record.json"}}

// AdoptionProof is the proof steps of an adoption package as the writer must build them: name and file, in order.
func AdoptionProof() [][2]string {
	out := make([][2]string, 0, len(adoptionProof))
	for _, s := range adoptionProof {
		out = append(out, [2]string{s.step, s.file})
	}
	return out
}

// adoptionRecordKeys are the members of the record of an adoption, and no others.
var adoptionRecordKeys = []string{"kind", "approval_digest", "decision_digest", "authorized_at", "bundle_version", "bundle_digest", "revokes_digest", "operation",
	"binding_digest", "scope_id", "logical_target", "resource_id", "evidence_digest", "read_interaction_digest", "read_authz_digest"}

// VerifyAdoptionDir verifies the adoption package in the directory dir under pol.
func VerifyAdoptionDir(dir string, pol Policy) Result { return VerifyAdoption(os.DirFS(dir), pol) }

// VerifyAdoption verifies an adoption package in fsys under pol. It never panics on package content and never reads outside fsys.
func VerifyAdoption(fsys fs.FS, pol Policy) Result {
	_, res := adoptionRun(fsys, pol)
	return res
}

// adoptionRun verifies an adoption package and keeps the run, whose verified facts Facts reads.
func adoptionRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: AdoptionFormatID, required: adoptionRequired, proof: adoptionProof,
		adopt: &approval.AdoptDecision{}}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepAdoptionRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"adoption", r.stepAdoption},
		{"ledger", r.stepAdoptionLedger},
		{"proof-chain", r.stepProof},
	})
}

// stepAdoptionRecord parses the record strictly: the members of an adoption record and no other.
func (r *run) stepAdoptionRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	allowed := map[string]bool{}
	for _, k := range adoptionRecordKeys {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if k, _ := m["kind"].(string); k != "CICM5AdoptionRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5AdoptionRecordV0")
	}
	for _, k := range adoptionRecordKeys {
		if k == "kind" || k == "bundle_version" {
			continue
		}
		if _, ok := reqString(m, k); !ok {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is missing or empty", k)
		}
	}
	if _, ok := m["bundle_version"].(json.Number); !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: bundle_version is missing")
	}
	for _, k := range []string{"approval_digest", "decision_digest", "evidence_digest", "read_interaction_digest", "read_authz_digest", "binding_digest"} {
		if s, _ := m[k].(string); !digestForm.MatchString(s) {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is not sha256:<64 lowercase hex>", k)
		}
	}
	r.record = m
	return nil
}

// stepAdoption holds the Decision to the operator's pins and the evidence to the Decision, and has the judge find the object under the name.
func (r *run) stepAdoption() *refusal {
	d := r.adopt
	c := r.pol.Create
	if c == nil {
		return refuse(ReasonPolicyIncomplete, "the policy pins no create target: the logical target an adoption binds is not anchored")
	}
	if d.Operation != c.Operation || d.BindingDigest != c.BindingDigest {
		return refuse(ReasonCreateTargetMismatch, "the Decision is not for the operation and binding the operator pinned")
	}
	if !contains(c.Scopes, d.ScopeID) {
		return refuse(ReasonCreateTargetMismatch, "the scope %q is not one the operator pinned", d.ScopeID)
	}
	for _, c := range []struct{ key, want string }{
		{"operation", d.Operation}, {"binding_digest", d.BindingDigest}, {"scope_id", d.ScopeID}, {"logical_target", d.LogicalTarget},
		{"resource_id", d.ResourceID}, {"evidence_digest", d.EvidenceDigest},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified Decision gives %q", c.key, got, c.want)
		}
	}
	ev := r.files["adopt_evidence.bin"]
	if d.EvidenceDigest != sha256Hex(ev) {
		return refuse(ReasonEvidenceMismatch, "the Decision names evidence %s, the retained evidence is %s", d.EvidenceDigest, sha256Hex(ev))
	}
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	if err != nil {
		return refuse(ReasonEvidenceMalformed, "adopt_evidence.bin: %v", err)
	}
	if got, _ := r.record["read_interaction_digest"].(string); got != rd {
		return refuse(ReasonEvidenceMismatch, "the record names the read %v, the evidence carries %s", got, rd)
	}
	if want, _ := r.record["read_authz_digest"].(string); want != sha256Hex(r.files["read_authz.json"]) {
		return refuse(ReasonChainGap, "the record names the read's authority %v, the retained read_authz.json is %s", want, sha256Hex(r.files["read_authz.json"]))
	}
	jd, isJudge := r.pol.Judge.(resolutionjudge.Judge)
	if !isJudge || r.pol.Absence == nil || r.pol.Absence.IDField == "" {
		return refuse(ReasonEvidenceNotJudged, "no list-read judge or id field is pinned: what the evidence shows is not established")
	}
	am, err := decodeObject(r.files["read_authz.json"])
	if err != nil {
		return numberRefusal("read_authz.json", err, ReasonEvidenceMalformed)
	}
	relations := map[string]resolutionjudge.Relation{}
	for member, pin := range c.ParentRelations {
		rel, err := pin.Parse()
		if err != nil {
			return refuse(ReasonPolicyIncomplete, "the relation pinned at %q: %v", member, err)
		}
		relations[member] = rel
	}
	_, related, err := resolutionjudge.SplitAdoption(ev)
	if err != nil {
		return refuse(ReasonEvidenceMalformed, "adopt_evidence.bin: %v", err)
	}
	digests, err := resolutionjudge.ReadInteractionDigests(ev)
	if err != nil {
		return refuse(ReasonEvidenceMalformed, "adopt_evidence.bin: %v", err)
	}
	// the order of the digests is the list read, then the relation reads by member: each is held by a grant of its own pinned read, and by nothing else
	ops := []string{jd.ReadOperation}
	members := make([]string, 0, len(related))
	for m := range related {
		members = append(members, m)
	}
	sort.Strings(members)
	for _, m := range members {
		rel, pinned := relations[m]
		if !pinned {
			return refuse(ReasonCreateTargetMismatch, "the evidence carries a relation read for %q, which the policy does not pin", m)
		}
		ops = append(ops, rel.GrantOperation)
	}
	if len(am) != len(digests) {
		return refuse(ReasonCreateTargetMismatch, "the authority is kept for %d read(s), the evidence rests on %d", len(am), len(digests))
	}
	for i, dg := range digests {
		g, rf := checkGrant(am[dg], "read_authz.json "+dg)
		if rf != nil {
			return rf
		}
		if g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" || g["Operation"] != ops[i] {
			return refuse(ReasonCreateTargetMismatch, "the authority of the read %s is not an external-read sign+send grant of the pinned read", dg)
		}
	}
	j := resolutionjudge.AdoptJudge{Judge: jd, IDField: r.pol.Absence.IDField, Scopes: c.Scopes, Known: func(x string) bool { _, ok := am[x]; return ok }}
	if err := j.JudgeAdopt(d, ev); err != nil {
		return refuse(ReasonAdoptionNotShown, "%v", err)
	}
	r.adoptParents = nil
	if len(c.References) == 0 {
		return nil
	}
	for member := range c.References {
		_, rel := relations[member]
		if c.ParentFields[member] == "" && !rel {
			return refuse(ReasonPolicyIncomplete, "the policy pins a reference at %q but neither the member of the listed element nor the relation read that shows its parent", member)
		}
	}
	j.ParentFields, j.Relations = c.ParentFields, relations
	ids, err := j.ParentsOf(d, ev)
	if err != nil {
		return refuse(ReasonAdoptionNotShown, "%v", err)
	}
	members = make([]string, 0, len(c.References))
	for m := range c.References {
		members = append(members, m)
	}
	sort.Strings(members)
	seen := map[string]bool{}
	for _, m := range members {
		o := controlledwrite.ObjectKey(ids[m])
		r.adoptParentOps = append(r.adoptParentOps, c.References[m])
		r.adoptParentObjs = append(r.adoptParentObjs, o)
		if !seen[o] {
			seen[o] = true
			r.adoptParents = append(r.adoptParents, o)
		}
	}
	return nil
}

// stepAdoptionLedger requires the ledger to hold, for this Approval, exactly one entry: the ADOPTED one, of this Decision and target, of
// the object and the logical target the Decision binds, on the evidence it names.
func (r *run) stepAdoptionLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	var ad *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != r.apRef.ApprovalDigest {
			continue
		}
		if e.state != "ADOPTED" || ad != nil {
			return refuse(ReasonChainGap, "the ledger records the approval of the adoption as %s", e.state)
		}
		ad = e
	}
	if ad == nil {
		return refuse(ReasonChainGap, "the ledger holds no ADOPTED entry of this approval")
	}
	d := r.adopt
	if ad.decision != r.apRef.DecisionDigest || ad.target != r.apRef.Target || ad.object != controlledwrite.ObjectKey(d.ResourceID) || ad.logical != d.LogicalKey() ||
		ad.evidence != d.EvidenceDigest {
		return refuse(ReasonChainGap, "the ledger bound another Decision, target, object, logical target or evidence than the adoption")
	}
	if rf := r.checkAdoptedParents(entries, ad); rf != nil {
		return rf
	}
	r.completed = ad.seq
	return nil
}

// checkAdoptedParents holds the parents the ledger recorded for the adoption to the parents the host's own read shows, and each of them to the
// binding of the parent's kind that the ledger held before the adoption. The ledger replay has already refused a parent that was not bound,
// not settled or of another realization.
func (r *run) checkAdoptedParents(entries []ledgerEntry, ad *ledgerEntry) *refusal {
	have := strings.Fields(ad.refs)
	want := append([]string(nil), r.adoptParents...)
	sort.Strings(have)
	sort.Strings(want)
	if len(have) != len(want) {
		return refuse(ReasonReferenceUnbound, "the ledger recorded %d parent object(s) for the adoption, the read shows %d", len(have), len(want))
	}
	for i := range have {
		if have[i] != want[i] {
			return refuse(ReasonReferenceUnbound, "the parent objects the ledger recorded for the adoption are not the ones the host's read shows")
		}
	}
	for i, o := range r.adoptParentObjs {
		held := false
		for k := range entries {
			e := &entries[k]
			if e.seq >= ad.seq {
				break
			}
			if e.state == "BOUND" && e.object == o && strings.HasPrefix(e.target, r.adoptParentOps[i]+"|") ||
				e.state == "ADOPTED" && e.object == o && strings.HasPrefix(e.logical, r.adoptParentOps[i]+"|") {
				held = true
			}
		}
		if !held {
			return refuse(ReasonReferenceUnbound, "the parent %s is not held by a create or an adoption of the parent's kind", o)
		}
	}
	return nil
}
