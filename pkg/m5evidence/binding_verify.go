package m5evidence

// binding_verify.go verifies the evidence package of the BINDING of a create's object (format "cic-m5-binding-evidence/0"): which provider
// object a create made. It stands on its own and writes nothing to the provider; the create itself is another package.
//
// Files, besides the ones every package holds (ledger.*, history, bundles, keys, proof):
//
//	decision.json, approval.json   the CreateDecision and the Approval that authorised the create (the object belongs to that create)
//	bind_evidence.bin              the host's own list read that shows the object (the one element carrying the create's marker)
//	read_authz.json                the authority the read was made under (an external-read grant keyed by the read's interaction digest)
//	record.json                    CICM5BindingRecordV0: the host's claims, recomputed here
//
// Four things are tied, and none stands for another: the Decision and the Approval of the create (authorization, the normative order); the
// Decision's operation, binding and scope against the operator's pins; the retained read, whose digest the record and the ledger carry, and the
// judge's finding that exactly one element carries this create's marker and names the object (the proof of the identity: nothing the host or a
// caller says is read); and the ledger's BOUND entry (this create, this object, this evidence), after the create took effect, whether it was
// COMPLETED or UNCERTAIN and resolved as effected. The package says which object the create made. It does not say the object is in the state
// the desired state asks for, nor that the binding still holds: a delete that names the create and is released ends it, and the delete
// package is checked against the bound object.
//
// Taken as the host's claim, not proven here: that the read record is the host's own (its log is protected by a key the verifier does not
// hold); the o1verify side ties it to the artifact's interaction list. The marker is a correlation the provider holds in the object, so a
// party able to write objects in the scope could place a marker on another object; that is not excluded here.

import (
	"encoding/json"
	"io/fs"
	"os"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/resolutionjudge"
)

// BindingFormatID is the format identifier of a binding package.
const BindingFormatID = "cic-m5-binding-evidence/0"

// bindingRequired are the files of a binding package.
var bindingRequired = []string{"record.json", "decision.json", "approval.json", "bind_evidence.bin", "read_authz.json", "ledger.log", "ledger.highwater",
	"history.json", "keys.json", "proof.json"}

// bindingProof is the proof chain of a binding package: name and file, in order.
var bindingProof = []proofStep{{"decision", "decision.json"}, {"approval", "approval.json"}, {"bind_evidence", "bind_evidence.bin"},
	{"read_authz", "read_authz.json"}, {"record", "record.json"}}

// BindingProof is the proof steps of a binding package as the writer must build them: name and file, in order.
func BindingProof() [][2]string {
	out := make([][2]string, 0, len(bindingProof))
	for _, s := range bindingProof {
		out = append(out, [2]string{s.step, s.file})
	}
	return out
}

// bindingRecordKeys are the members of the record of a binding, and no others.
var bindingRecordKeys = []string{"kind", "approval_digest", "decision_digest", "authorized_at", "bundle_version", "bundle_digest", "revokes_digest", "operation",
	"binding_digest", "scope_id", "logical_target", "resource_id", "evidence_digest", "read_interaction_digest", "read_authz_digest"}

// VerifyBindingDir verifies the binding package in the directory dir under pol.
func VerifyBindingDir(dir string, pol Policy) Result { return VerifyBinding(os.DirFS(dir), pol) }

// VerifyBinding verifies a binding package in fsys under pol. It never panics on package content and never reads outside fsys.
func VerifyBinding(fsys fs.FS, pol Policy) Result {
	_, res := bindingRun(fsys, pol)
	return res
}

// bindingRun verifies a binding package and keeps the run, whose verified facts Facts reads.
func bindingRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: BindingFormatID, required: bindingRequired, proof: bindingProof, creates: true}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepBindingRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"binding", r.stepBinding},
		{"ledger", r.stepBindingLedger},
		{"proof-chain", r.stepProof},
	})
}

// stepBindingRecord parses the record strictly: the members of a binding record and no other.
func (r *run) stepBindingRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	allowed := map[string]bool{}
	for _, k := range bindingRecordKeys {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if k, _ := m["kind"].(string); k != "CICM5BindingRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5BindingRecordV0")
	}
	for _, k := range bindingRecordKeys {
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

// stepBinding holds the create's Decision to the operator's pins and has the judge find the object that carries the create's marker in the read.
func (r *run) stepBinding() *refusal {
	d := r.cdec
	c := r.pol.Create
	if c == nil || d == nil {
		return refuse(ReasonPolicyIncomplete, "the policy pins no create target: the create the object belongs to is not anchored")
	}
	if d.Operation != c.Operation || d.BindingDigest != c.BindingDigest {
		return refuse(ReasonCreateTargetMismatch, "the Decision is not for the operation and binding the operator pinned")
	}
	if !contains(c.Scopes, d.ScopeID) {
		return refuse(ReasonCreateTargetMismatch, "the scope %q is not one the operator pinned", d.ScopeID)
	}
	for _, c := range []struct{ key, want string }{
		{"operation", d.Operation}, {"binding_digest", d.BindingDigest}, {"scope_id", d.ScopeID}, {"logical_target", d.LogicalTarget},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified Decision gives %q", c.key, got, c.want)
		}
	}
	ev := r.files["bind_evidence.bin"]
	if got, _ := r.record["evidence_digest"].(string); got != sha256Hex(ev) {
		return refuse(ReasonEvidenceMismatch, "the record names evidence %s, the retained evidence is %s", got, sha256Hex(ev))
	}
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	if err != nil {
		return refuse(ReasonEvidenceMalformed, "bind_evidence.bin: %v", err)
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
	g, rf := checkGrant(am[rd], "read_authz.json "+rd)
	if rf != nil {
		return rf
	}
	if len(am) != 1 || g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" || g["Operation"] != jd.ReadOperation {
		return refuse(ReasonCreateTargetMismatch, "the authority of the read is not an external-read sign+send grant of the pinned read, for this read alone")
	}
	j := resolutionjudge.BindJudge{Judge: jd, IDField: r.pol.Absence.IDField, Scopes: c.Scopes, Known: func(x string) bool { _, ok := am[x]; return ok }}
	id, err := j.JudgeBind(r.apRef.Target, r.apRef.ApprovalDigest, ev)
	if err != nil {
		return refuse(ReasonBindingNotShown, "%v", err)
	}
	if got, _ := r.record["resource_id"].(string); got != id {
		return refuse(ReasonChainGap, "the record claims the object %q, the evidence shows %q", got, id)
	}
	return nil
}

// stepBindingLedger requires the ledger to hold, for the create's Approval: the reservation, the outcome that took effect (COMPLETED with a 2xx
// status, or UNCERTAIN and RESOLVED as effected), and exactly one BOUND entry after it, of this Decision and target, naming the object the
// evidence shows and the digest of that evidence.
func (r *run) stepBindingLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	var res, fin, bound *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != r.apRef.ApprovalDigest {
			continue
		}
		switch e.state {
		case "RESERVED":
			res = e
		case "BOUND":
			if bound != nil {
				return refuse(ReasonChainGap, "the ledger binds the create twice")
			}
			bound = e
		case "COMPLETED", "RESOLVED":
			fin = e
		}
	}
	if res == nil || fin == nil || bound == nil || !res.creates {
		return refuse(ReasonChainGap, "the ledger does not hold the reservation, the effect and the binding of this create")
	}
	effected := fin.state == "RESOLVED" && fin.outcome == "EFFECTED" || fin.state == "COMPLETED" && fin.status >= 200 && fin.status < 300
	if !effected {
		return refuse(ReasonChainGap, "the create is not shown to have taken effect on the ledger")
	}
	if !(res.seq < fin.seq && fin.seq < bound.seq) {
		return refuse(ReasonChainGap, "the ledger entries of the create are not in the order reserve, effect, bind")
	}
	id, _ := r.record["resource_id"].(string)
	ev, _ := r.record["evidence_digest"].(string)
	if bound.decision != r.apRef.DecisionDigest || bound.target != r.apRef.Target || bound.object != controlledwrite.ObjectKey(id) || bound.evidence != ev {
		return refuse(ReasonChainGap, "the ledger bound another Decision, target, object or evidence than the binding")
	}
	r.completed = bound.seq
	return nil
}
