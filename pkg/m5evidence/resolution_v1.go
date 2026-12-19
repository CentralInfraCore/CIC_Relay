package m5evidence

// resolution_v1.go is the resolution package of format 1. Format 0 proves the resolver's authority, the evidence the Decision names,
// the judge's finding and the ledger's UNCERTAIN and RESOLVED entries, and names the uncertain write only by its digests. Format 1
// also retains the original attempt, so that the link between the resolution and the write it closes is verified from bytes and not
// taken from a digest, and can be verified on its own, in another run than the one that made the attempt:
//
//	original_decision.json, original_approval.json   the CreateDecision of the uncertain create and the Approval that authorised it
//	scs.json, contract.json, absence.json            the desired state, the pinned member contract and the absence evidence it names
//	sent_body.bin                                    the exact bytes the host handed to the sender
//	attempt.json                                     CICM5AttemptV1: the host's account of the attempt (claims, recomputed here)
//	read_authz.json                                  the authority the observation was made under (an external-read grant)
//
// and the record names attempt.json, the observation's interaction record and read_authz.json by digest.
//
// Verified from bytes: the original Decision is the one the resolution and the ledger name; the original Approval verifies for it
// under the retained bundle history and is the one the resolution names; the Decision stays within what the operator pinned (the
// target, scope and contract, the desired state, the absence evidence); the sent bytes are what the pinned contract derives from the
// desired state; the resolution's target is the one the original Decision names; the observation's record digest is the one the
// evidence carries; and the ledger holds RESERVED, UNCERTAIN and RESOLVED entries of that very Approval.
//
// Taken as the host's claim, not proven here: that the write was in fact sent (the ledger's UNCERTAIN entry says the outcome is
// unknown, the attempt says what was handed over), the module authority recorded in attempt.json and read_authz.json (the grants
// are the admission's answer at the time, not signed by it), and that the observation's interaction record is the host's own. The
// last needs a record the verifier can tie to an authenticated artifact; the host's HMAC log is a runtime protection and its key is
// not given to a verifier.

import (
	"bytes"
	"fmt"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// ResolutionFormatIDv1 is the resolution package format that retains the original attempt and the observation's authority.
const ResolutionFormatIDv1 = "cic-m5-resolution-evidence/1"

// resolutionRequiredV1 and resolutionProofV1 are the files and the proof chain of a format 1 resolution package.
var resolutionRequiredV1 = append(append([]string{}, resolutionRequired...), "original_decision.json", "original_approval.json", "scs.json", "contract.json",
	"absence.json", "sent_body.bin", "attempt.json", "read_authz.json")

// resolutionProofV1 is the proof chain of a format 1 package, in order.
var resolutionProofV1 = []proofStep{
	{"attempt", "attempt.json"}, {"original_decision", "original_decision.json"}, {"original_approval", "original_approval.json"},
	{"evidence", "evidence.bin"}, {"read_authz", "read_authz.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"},
}

// resolutionRecordKeysV1 are the members a format 1 resolution record carries besides those of format 0.
var resolutionRecordKeysV1 = []string{"attempt_digest", "read_interaction_digest", "read_authz_digest"}

// attemptKeys and grantKeys are the exact members of attempt.json and of a module grant.
var (
	// attemptKeys are the members of attempt.json.
	attemptKeys = map[string]bool{"kind": true, "approval_digest": true, "decision_digest": true, "authorized_at": true, "reason": true, "method": true, "path": true,
		"request_body_sha256": true, "scope_id": true, "logical_target": true, "module": true}
	// grantKeys are the members of a module grant.
	grantKeys = []string{"ModuleID", "EnvelopeDigest", "ProfileID", "ProfileDigest", "Operation", "HostBoundary", "Effect"}
)

// stepResolutionFormat switches a package of format 1 to its files and its proof chain; format 0 is untouched.
func (r *run) stepResolutionFormat() *refusal {
	if r.withInteraction {
		r.required, r.proof = resolutionRequiredV1, resolutionProofV1
	}
	return nil
}

// checkGrant reads a module grant: exactly its members, every one a non-empty string.
func checkGrant(v any, what string) (map[string]string, *refusal) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(grantKeys) {
		return nil, refuse(ReasonEvidenceMalformed, "%s: not a module grant", what)
	}
	out := map[string]string{}
	for _, k := range grantKeys {
		s, ok := m[k].(string)
		if !ok || s == "" {
			return nil, refuse(ReasonEvidenceMalformed, "%s: %s is missing or empty", what, k)
		}
		out[k] = s
	}
	return out, nil
}

// stepOriginalAttempt verifies, from the retained bytes, that the resolution closes this attempt.
func (r *run) stepOriginalAttempt() *refusal {
	if !r.withInteraction {
		return nil
	}
	a, err := decodeObject(r.files["attempt.json"])
	if err != nil {
		return numberRefusal("attempt.json", err, ReasonEvidenceMalformed)
	}
	for k := range a {
		if !attemptKeys[k] {
			return refuse(ReasonEvidenceMalformed, "attempt.json: unknown member %q", k)
		}
	}
	if k, _ := a["kind"].(string); k != "CICM5AttemptV1" || len(a) != len(attemptKeys) {
		return refuse(ReasonEvidenceMalformed, "attempt.json: must be a CICM5AttemptV1 with every member")
	}
	if got, _ := r.record["attempt_digest"].(string); got != sha256Hex(r.files["attempt.json"]) {
		return refuse(ReasonChainGap, "the record names attempt %v, the retained attempt.json is %s", r.record["attempt_digest"], sha256Hex(r.files["attempt.json"]))
	}
	raw := r.files["original_decision.json"]
	cd, err := approval.ParseCreateDecision(raw)
	if err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "original_decision.json: %v", err)
	}
	dd, err := cd.Digest()
	if err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "original_decision.json: %v", err)
	}
	if dd != r.rdec.UncertainDecisionDigest {
		return refuse(ReasonChainGap, "the original Decision is %s, the resolution names %s", dd, r.rdec.UncertainDecisionDigest)
	}
	if got, _ := a["decision_digest"].(string); got != dd {
		return refuse(ReasonChainGap, "attempt.json claims Decision %v, the retained one is %s", a["decision_digest"], dd)
	}
	at, ok := recordTime(a, "authorized_at")
	if !ok {
		return refuse(ReasonEvidenceMalformed, "attempt.json: authorized_at is not an RFC 3339 UTC time with whole seconds")
	}
	ref, err := approval.VerifyCreate(r.files["original_approval.json"], raw, r.view, at)
	if err != nil {
		code := approval.CodeOf(err)
		if code == "" {
			code = ReasonEvidenceMalformed
		}
		return refuse(code, "the original Approval: %v", err)
	}
	if ref.ApprovalDigest != r.rdec.UncertainApprovalDigest || ref.DecisionDigest != dd {
		return refuse(ReasonChainGap, "the original Approval is %s for %s, the resolution names %s for %s", ref.ApprovalDigest, ref.DecisionDigest, r.rdec.UncertainApprovalDigest, dd)
	}
	if got, _ := a["approval_digest"].(string); got != ref.ApprovalDigest {
		return refuse(ReasonChainGap, "attempt.json claims Approval %v, the verified one is %s", a["approval_digest"], ref.ApprovalDigest)
	}
	r.cdec = cd
	if rf := r.stepCreateGates(); rf != nil {
		return rf
	}
	if want := fmt.Sprintf("%s|create@%s/%s", cd.Operation, cd.ScopeID, cd.LogicalTarget); r.rdec.Target != want {
		return refuse(ReasonResolutionTargetMismatch, "the resolution's target is %q, the original Decision's is %q", r.rdec.Target, want)
	}
	scs, err := r.scs.WithCorrelation(r.pol.Create.CorrelationPath, r.rdec.UncertainApprovalDigest)
	if err != nil {
		return refuse(mapRealization(err), "derivation: %v", err)
	}
	exp, err := realizationrel.DeriveCreate(r.adm, scs)
	if err != nil {
		return refuse(mapRealization(err), "derivation: %v", err)
	}
	sent := r.files["sent_body.bin"]
	if !bytes.Equal(sent, exp.CanonicalBytes) {
		return refuse(ReasonBodyBytesMismatch, "the sent bytes are not what the pinned contract derives from the desired state")
	}
	pins := r.pol.Create
	for _, c := range []struct{ key, want string }{
		{"request_body_sha256", sha256Hex(sent)}, {"method", pins.Method}, {"path", pins.Path}, {"scope_id", cd.ScopeID}, {"logical_target", cd.LogicalTarget},
	} {
		if got, _ := a[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "attempt.json claims %s %q, expected %q", c.key, got, c.want)
		}
	}
	g, rf := checkGrant(a["module"], "attempt.json module")
	if rf != nil {
		return rf
	}
	if g["Effect"] != "external-write" || g["Operation"] != pins.Operation || g["HostBoundary"] != "sign+send" {
		return refuse(ReasonCreateTargetMismatch, "the attempt's module authority is not an external-write sign+send grant of the pinned create operation")
	}
	return nil
}

// stepReadOrigin ties the observation the resolution rests on to what the record names: the interaction record the evidence carries
// and the authority the observation was made under.
func (r *run) stepReadOrigin() *refusal {
	if !r.withInteraction {
		return nil
	}
	got, err := resolutionjudge.ReadInteractionDigest(r.files["evidence.bin"])
	if err != nil {
		return refuse(ReasonEvidenceRejected, "%v", err)
	}
	if want, _ := r.record["read_interaction_digest"].(string); want != got {
		return refuse(ReasonEvidenceMismatch, "the record names the observation's interaction record %v, the evidence carries %s", r.record["read_interaction_digest"], got)
	}
	if want, _ := r.record["read_authz_digest"].(string); want != sha256Hex(r.files["read_authz.json"]) {
		return refuse(ReasonChainGap, "the record names the observation's authority %v, the retained read_authz.json is %s", r.record["read_authz_digest"], sha256Hex(r.files["read_authz.json"]))
	}
	m, err := decodeObject(r.files["read_authz.json"])
	if err != nil {
		return numberRefusal("read_authz.json", err, ReasonEvidenceMalformed)
	}
	g, rf := checkGrant(m, "read_authz.json")
	if rf != nil {
		return rf
	}
	if g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" {
		return refuse(ReasonCreateTargetMismatch, "the observation's authority is not an external-read sign+send grant")
	}
	if j, ok := r.pol.Judge.(resolutionjudge.Judge); ok && g["Operation"] != j.ReadOperation {
		return refuse(ReasonCreateTargetMismatch, "the observation's authority is for %q, the pinned read is %q", g["Operation"], j.ReadOperation)
	}
	return nil
}

// checkResolutionRecordV1 requires the members of a format 1 record.
func (r *run) checkResolutionRecordV1(m map[string]any) *refusal {
	for _, k := range resolutionRecordKeysV1 {
		if s, _ := m[k].(string); !digestForm.MatchString(s) {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is missing or not sha256:<64 lowercase hex>", k)
		}
	}
	return nil
}

// resolutionKeyAllowed says whether a record member may be present: the format 0 members, and in format 1 the three more.
func (r *run) resolutionKeyAllowed(k string) bool {
	if resolutionRecordKeys[k] {
		return true
	}
	if r.withInteraction {
		for _, x := range resolutionRecordKeysV1 {
			if x == k {
				return true
			}
		}
	}
	return false
}
