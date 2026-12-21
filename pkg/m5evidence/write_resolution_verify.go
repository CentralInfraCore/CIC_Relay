package m5evidence

// write_resolution_verify.go verifies the evidence package of a CREATE or UPDATE whose outcome was UNCERTAIN and was resolved from the
// host's own, durably kept record of the request (format "cic-m5-write-resolution-evidence/0"), and, for an update the provider
// accepted, optionally the closing on the state after it.
//
// Files, besides the ones every package holds (contract, ledger.*, history, bundles, keys, proof):
//
//	decision.json, approval.json   the Decision and the Approval that authorised THIS write (a CreateDecision or an update Decision)
//	scs.json, contract.json        the desired state and the pinned member contract; observe1.json (update) or absence.json (create)
//	sent_body.bin                  the exact bytes the host handed to the sender: re-derived here from the retained state and contract
//	request_record.json            the host's interaction record of the request (the write link, the provider's status)
//	request_authz.json             the authority the request was made under (an external-write grant)
//	resolution_decision.json, resolution_approval.json, resolution_evidence.json
//	                               the Resolution mechanism's statement and the evidence it names: the request record, nothing else
//	close_decision.json, close_approval.json, state.bin, state_authz.json
//	                               (an accepted update only) the closing and the host's own read of the object after the request
//	record.json                    CICM5WriteResolutionRecordV0: the host's claims, recomputed here
//
// Three statements, three pieces of evidence. The resolution says the provider ACCEPTED the request, or REFUSED it, by the operation's
// pinned answers; it does not say the operation completed, nor that the state after it is the asked state. A package of an accepted update
// without a closing is HELD (Facts.Held): the ledger keeps the object held, and the package says so. The closing is a second Approval on a
// second piece of evidence: the host's own listing, read after the request, shows the object in the state the update's change set asks for,
// field by field as the operator pinned the projection. A create is resolved here only as refused; that it took effect is shown by the
// correlation marker (a resolution package), never by an answer.
//
// The request body is tied end to end: the retained sent bytes are re-derived from the retained state and contract, the record's digest
// of the request body is the digest of those bytes, and the request record digests the same.
//
// Taken as the host's claim, not proven here: that the interaction records are the host's own (its record log is protected by a key the
// verifier does not hold) and the module grants. An independent origin proof is the artifact binding of the o1verify side: the artifact's
// interaction list carries the request record, and the package's Facts name its digest, status and body digest to be compared with it.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/resolutionjudge"
)

// WriteResolutionFormatID is the format identifier of a write-resolution package.
const WriteResolutionFormatID = "cic-m5-write-resolution-evidence/0"

// The reasons of the write-resolution package.
const (
	// ReasonWriteHeldNotClosed is a closing that is present for an update that was not accepted, or a ledger release without one.
	ReasonWriteHeldNotClosed = "WRITE_CLOSING_MISMATCH"
	// ReasonStateNotShown is state evidence that does not show the state the update asked for.
	ReasonStateNotShown = "UPDATE_STATE_NOT_SHOWN"
)

// WriteRequestPins are the answers the operator pinned for the provider's create and update operations, and the update's request.
type WriteRequestPins struct {
	// CreateAccepted and CreateRefused are the create operation's pinned answers.
	CreateAccepted, CreateRefused []int
	// Update is the update's operation: its operation token, method, path template with {resource_id}, binding digest and pinned answers.
	UpdateOperation, UpdateMethod, UpdatePathTemplate, UpdateBindingDigest string
	UpdateAccepted, UpdateRefused                                          []int
}

// UpdateStatePins are the members of a listed element that show the state of an updated object: the id and, per logical path, the field.
type UpdateStatePins struct {
	// IDField is the member of a listed element that holds the resource id.
	IDField string
	// Projection maps a logical path of the desired state to the member of a listed element that holds it.
	Projection map[string]string
}

// parseWriteRequestPins reads the write_request member of a policy file.
func parseWriteRequestPins(v any) (*WriteRequestPins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: write_request must be an object")
	}
	var w WriteRequestPins
	for k, x := range m {
		sub, ok := x.(map[string]any)
		if !ok || (k != "create" && k != "update") {
			return nil, fmt.Errorf("policy: write_request: %q must be create or update, an object", k)
		}
		for sk, sv := range sub {
			if sk == "accepted_statuses" || sk == "refused_statuses" {
				l, err := intList(sv)
				if err != nil {
					return nil, fmt.Errorf("policy: write_request.%s.%s: %v", k, sk, err)
				}
				if k == "create" && sk == "accepted_statuses" {
					w.CreateAccepted = l
				} else if k == "create" {
					w.CreateRefused = l
				} else if sk == "accepted_statuses" {
					w.UpdateAccepted = l
				} else {
					w.UpdateRefused = l
				}
			} else if k == "update" && sk == "operation" {
				w.UpdateOperation, _ = sv.(string)
			} else if k == "update" && sk == "method" {
				w.UpdateMethod, _ = sv.(string)
			} else if k == "update" && sk == "path_template" {
				w.UpdatePathTemplate, _ = sv.(string)
			} else if k == "update" && sk == "binding_digest" {
				w.UpdateBindingDigest, _ = sv.(string)
			} else {
				return nil, fmt.Errorf("policy: write_request.%s: unknown member %q", k, sk)
			}
		}
	}
	return &w, nil
}

// parseUpdateStatePins reads the update_state member of a policy file.
func parseUpdateStatePins(v any) (*UpdateStatePins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: update_state must be an object")
	}
	u := UpdateStatePins{Projection: map[string]string{}}
	for k, x := range m {
		switch k {
		case "id_field":
			u.IDField, _ = x.(string)
		case "projection":
			pm, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: update_state.projection must be an object")
			}
			for pk, pv := range pm {
				f, _ := pv.(string)
				u.Projection[pk] = f
			}
		default:
			return nil, fmt.Errorf("policy: update_state: unknown member %q", k)
		}
	}
	if u.IDField == "" || len(u.Projection) == 0 {
		return nil, fmt.Errorf("policy: update_state needs id_field and a projection")
	}
	for p, f := range u.Projection {
		if p == "" || f == "" {
			return nil, fmt.Errorf("policy: update_state: an empty projection entry")
		}
	}
	return &u, nil
}

// writeResFacts is what a verified write-resolution package established.
type writeResFacts struct {
	creates, closed bool
	outcome         string
	stateDigest     string
}

// The members of the record, by group: those of every write-resolution record, those of a create, of an update, and of a closing.
var (
	// writeResCommonKeys are the members every write-resolution record carries.
	writeResCommonKeys = []string{"kind", "write", "approval_digest", "decision_digest", "authorized_at", "bundle_version", "bundle_digest", "revokes_digest",
		"member_contract_digest", "serializer_id", "expected_prr_digest", "actual_prr_digest", "request_body_sha256", "signed_at", "interaction_digest",
		"request_authz_digest", "resolution_approval_digest", "resolution_decision_digest", "resolution_evidence_digest", "resolved_at"}
	// writeResCreateKeys are the members of the record of a create.
	writeResCreateKeys = []string{"method", "path", "scope_id", "logical_target", "absence_digest"}
	// writeResUpdateKeys are the members of the record of an update.
	writeResUpdateKeys = []string{"if_match"}
	// writeResCloseKeys are the members the record of a closed update adds.
	writeResCloseKeys = []string{"close_approval_digest", "close_decision_digest", "close_evidence_digest", "closed_at", "state_interaction_digest", "state_authz_digest"}
)

// writeResFiles is the files of a write-resolution package of the kind, and its proof chain.
func writeResFiles(creates, closed bool) ([]string, []proofStep) {
	req := []string{"record.json", "decision.json", "approval.json", "scs.json", "contract.json", "sent_body.bin", "request_record.json", "request_authz.json",
		"resolution_decision.json", "resolution_approval.json", "resolution_evidence.json", "ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json"}
	proof := []proofStep{{"decision", "decision.json"}, {"approval", "approval.json"}}
	if creates {
		req = append(req, "absence.json")
		proof = append(proof, proofStep{"absence", "absence.json"})
	} else {
		req = append(req, "observe1.json")
		proof = append(proof, proofStep{"observe1", "observe1.json"})
	}
	proof = append(proof, proofStep{"scs", "scs.json"}, proofStep{"sent_body", "sent_body.bin"}, proofStep{"request_record", "request_record.json"},
		proofStep{"request_authz", "request_authz.json"}, proofStep{"record", "record.json"}, proofStep{"resolution_decision", "resolution_decision.json"},
		proofStep{"resolution_approval", "resolution_approval.json"}, proofStep{"resolution_evidence", "resolution_evidence.json"})
	if closed {
		req = append(req, "close_decision.json", "close_approval.json", "state.bin", "state_authz.json")
		proof = append(proof, proofStep{"close_decision", "close_decision.json"}, proofStep{"close_approval", "close_approval.json"},
			proofStep{"state", "state.bin"}, proofStep{"state_authz", "state_authz.json"})
	}
	return req, proof
}

// WriteResolutionProof is the proof steps of a package of the kind, as the writer must build them: name and file, in order.
func WriteResolutionProof(creates, closed bool) [][2]string {
	_, p := writeResFiles(creates, closed)
	out := make([][2]string, 0, len(p))
	for _, s := range p {
		out = append(out, [2]string{s.step, s.file})
	}
	return out
}

// VerifyWriteResolutionDir verifies the write-resolution package in the directory dir under pol.
func VerifyWriteResolutionDir(dir string, pol Policy) Result {
	return VerifyWriteResolution(os.DirFS(dir), pol)
}

// VerifyWriteResolution verifies a write-resolution package in fsys under pol. It never panics on package content and never reads outside fsys.
func VerifyWriteResolution(fsys fs.FS, pol Policy) Result {
	_, res := writeResolutionRun(fsys, pol)
	return res
}

// writeResolutionRun verifies a write-resolution package and keeps the run, whose verified facts Facts reads.
func writeResolutionRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: WriteResolutionFormatID, withInteraction: true}
	_, errAbs := fs.Stat(fsys, "absence.json")
	_, errClose := fs.Stat(fsys, "close_decision.json")
	r.wr.creates, r.wr.closed = errAbs == nil, errClose == nil
	r.creates = r.wr.creates
	r.required, r.proof = writeResFiles(r.wr.creates, r.wr.closed)
	gates, claims, derive := r.stepGates, r.stepRecordClaims, r.stepDerive
	if r.wr.creates {
		gates, claims, derive = r.stepCreateGates, r.stepCreateClaims, r.stepCreateDerive
	}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepWriteResRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"write-gates", gates},
		{"record-claims", claims},
		{"derivation", derive},
		{"request", r.stepWriteRequest},
		{"resolution", r.stepWriteResolution},
		{"closing", r.stepWriteClosing},
		{"ledger", r.stepWriteLedger},
		{"proof-chain", r.stepProof},
	})
}

// stepWriteResRecord parses the record strictly: the members of its group and no other.
func (r *run) stepWriteResRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	allowed := map[string]bool{}
	required := append([]string{}, writeResCommonKeys...)
	if r.wr.creates {
		required = append(required, writeResCreateKeys...)
	} else {
		required = append(required, writeResUpdateKeys...)
	}
	if r.wr.closed {
		required = append(required, writeResCloseKeys...)
	}
	for _, k := range required {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if k, _ := m["kind"].(string); k != "CICM5WriteResolutionRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5WriteResolutionRecordV0")
	}
	if w, _ := m["write"].(string); (w != "create") == r.wr.creates || (w != "create" && w != "update") {
		return refuse(ReasonEvidenceMalformed, "record.json: write is %q, the retained files are those of a %s", m["write"], map[bool]string{true: "create", false: "update"}[r.wr.creates])
	}
	for _, k := range required {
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
	for _, k := range []string{"interaction_digest", "request_authz_digest", "resolution_approval_digest", "resolution_decision_digest", "resolution_evidence_digest"} {
		if s, _ := m[k].(string); !digestForm.MatchString(s) {
			return refuse(ReasonEvidenceMalformed, "record.json: %s is not sha256:<64 lowercase hex>", k)
		}
	}
	r.record = m
	return nil
}

// stepWriteRequest shows that the retained host record is the request the host derives from the Decision: the pinned method and path,
// the pinned operation and binding, the write link of this Approval and Decision, the body the retained sent bytes are, and a status.
func (r *run) stepWriteRequest() *refusal {
	var rec hostsign.Record
	if err := json.Unmarshal(r.files["request_record.json"], &rec); err != nil {
		return refuse(ReasonEvidenceMalformed, "request_record.json: %v", err)
	}
	dg, err := hostsign.RecordDigest(rec)
	if err != nil {
		return refuse(ReasonEvidenceMalformed, "request_record.json: %v", err)
	}
	if want, _ := r.record["interaction_digest"].(string); dg != want {
		return refuse(ReasonRequestMismatch, "the record names the interaction %s, the retained request record is %s", want, dg)
	}
	if want, _ := r.record["request_authz_digest"].(string); want != sha256Hex(r.files["request_authz.json"]) {
		return refuse(ReasonChainGap, "the record names the request's authority %v, the retained request_authz.json is %s", want, sha256Hex(r.files["request_authz.json"]))
	}
	wp := r.pol.WriteRequest
	if wp == nil {
		return refuse(ReasonPolicyIncomplete, "the policy pins no write_request answers")
	}
	op, method, path, binding := r.pinnedRequest()
	if op == "" || method == "" || path == "" || binding == "" {
		return refuse(ReasonPolicyIncomplete, "the policy does not pin a complete request for this write")
	}
	m, err := decodeObject(r.files["request_authz.json"])
	if err != nil {
		return numberRefusal("request_authz.json", err, ReasonEvidenceMalformed)
	}
	g, rf := checkGrant(m, "request_authz.json")
	if rf != nil {
		return rf
	}
	if g["Effect"] != "external-write" || g["HostBoundary"] != "sign+send" || g["Operation"] != op {
		return refuse(ReasonCreateTargetMismatch, "the request's authority is not an external-write sign+send grant of the pinned operation")
	}
	if rec.Decision != "allowed" || rec.Method != method {
		return refuse(ReasonRequestMismatch, "the request record is not an allowed %s", method)
	}
	if rec.PathSHA256 != sha256Hex([]byte(path)) {
		return refuse(ReasonRequestMismatch, "the request record is not of the path the Decision derives (%s)", path)
	}
	if rec.RequestBodySHA256 == nil || *rec.RequestBodySHA256 != sha256Hex(r.files["sent_body.bin"]) {
		return refuse(ReasonBodyBytesMismatch, "the request record digests another request body than the retained, re-derived sent bytes")
	}
	if rec.Intent.Operation != op || rec.Intent.BindingDigest != binding {
		return refuse(ReasonRequestMismatch, "the request record is not of the pinned operation and binding")
	}
	if rec.Intent.ApprovalDigest == nil || *rec.Intent.ApprovalDigest != r.apRef.ApprovalDigest || rec.Intent.DecisionDigest == nil || *rec.Intent.DecisionDigest != r.apRef.DecisionDigest {
		return refuse(ReasonRequestMismatch, "the request record does not carry the write link of this Approval and Decision")
	}
	if rec.Status == nil {
		return refuse(ReasonRequestMismatch, "the request record carries no status: no answer of the provider is shown")
	}
	if !r.wr.creates && rec.Intent.ResourceID != r.decision.Target.ResourceID {
		return refuse(ReasonRequestMismatch, "the request record is not of the object the Decision names")
	}
	r.reqRec, r.reqDigest = rec, dg
	r.execStatus = *rec.Status
	return nil
}

// pinnedRequest returns the operator's pins of the request this write made: operation, method, path and binding digest.
func (r *run) pinnedRequest() (op, method, path, binding string) {
	if r.wr.creates {
		if c := r.pol.Create; c != nil {
			return c.Operation, c.Method, c.Path, c.BindingDigest
		}
		return "", "", "", ""
	}
	w := r.pol.WriteRequest
	if w == nil || r.decision == nil {
		return "", "", "", ""
	}
	return w.UpdateOperation, w.UpdateMethod, strings.Replace(w.UpdatePathTemplate, controlledwrite.ResourcePlaceholder, r.decision.Target.ResourceID, 1), w.UpdateBindingDigest
}

// requestJudge is the judge of the request record under the operator's pins.
func (r *run) requestJudge() resolutionjudge.WriteRequestJudge {
	op, method, path, binding := r.pinnedRequest()
	w := r.pol.WriteRequest
	j := resolutionjudge.WriteRequestJudge{Creates: r.wr.creates, Operation: op, BindingDigest: binding, Method: method,
		Known:  func(d string) bool { return d == r.reqDigest },
		BodyOf: func(string) (string, bool) { return sha256Hex(r.files["sent_body.bin"]), true }}
	if r.wr.creates {
		j.Path, j.AcceptedStatuses, j.RefusedStatuses = path, w.CreateAccepted, w.CreateRefused
	} else {
		j.PathTemplate, j.Placeholder, j.AcceptedStatuses, j.RefusedStatuses = w.UpdatePathTemplate, controlledwrite.ResourcePlaceholder, w.UpdateAccepted, w.UpdateRefused
	}
	return j
}

// originalTarget is the ledger target of the write the package is of.
func (r *run) originalTarget() string {
	if r.wr.creates {
		return r.cdec.TargetString()
	}
	return r.decision.TargetString()
}

// stepWriteResolution verifies the resolution: an Approval of its own, for a Decision that names this write and its target and the
// retained evidence, which is the host's own record of THIS request; and the judge's finding on that record, under the operator's pins.
func (r *run) stepWriteResolution() *refusal {
	at, ok := recordTime(r.record, "resolved_at")
	if !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: resolved_at is not an RFC 3339 UTC time with whole seconds")
	}
	ref, err := approval.VerifyResolution(r.files["resolution_approval.json"], r.files["resolution_decision.json"], r.view, at)
	if err != nil {
		code := approval.CodeOf(err)
		if code == "" {
			code = ReasonEvidenceMalformed
		}
		return refuse(code, "the resolution: %v", err)
	}
	rd, err := approval.ParseResolutionDecision(r.files["resolution_decision.json"])
	if err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "resolution_decision.json: %v", err)
	}
	if ref.ApprovalDigest == r.apRef.ApprovalDigest || ref.DecisionDigest == r.apRef.DecisionDigest {
		return refuse(ReasonClosingMismatch, "the resolution is the write's own Approval or Decision")
	}
	if rd.UncertainApprovalDigest != r.apRef.ApprovalDigest || rd.UncertainDecisionDigest != r.apRef.DecisionDigest || rd.Target != r.originalTarget() {
		return refuse(ReasonClosingMismatch, "the resolution does not name this write, its Decision and its target")
	}
	ev := r.files["resolution_evidence.json"]
	if rd.EvidenceDigest != sha256Hex(ev) {
		return refuse(ReasonClosingMismatch, "the resolution names evidence %s, the retained evidence is %s", rd.EvidenceDigest, sha256Hex(ev))
	}
	if dg, err := resolutionjudge.WriteRequestDigest(ev); err != nil || dg != r.reqDigest {
		return refuse(ReasonRequestMismatch, "the resolution's evidence is not the retained host record of the request")
	}
	if err := r.requestJudge().Judge(rd, ev); err != nil {
		return refuse(ReasonRequestMismatch, "%v", err)
	}
	for _, c := range []struct{ key, want string }{
		{"resolution_approval_digest", ref.ApprovalDigest}, {"resolution_decision_digest", ref.DecisionDigest}, {"resolution_evidence_digest", rd.EvidenceDigest},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified resolution gives %q", c.key, got, c.want)
		}
	}
	r.delResDec, r.delResRef, r.wr.outcome = rd, ref, rd.Outcome
	return nil
}

// stepWriteClosing verifies, when the package has one, the closing of an accepted update on the host's own read of the state after it. A
// closing of an update that was not accepted, or of a create, is no closing.
func (r *run) stepWriteClosing() *refusal {
	if !r.wr.closed {
		return nil
	}
	if r.wr.creates || r.wr.outcome != "EFFECTED" {
		return refuse(ReasonWriteHeldNotClosed, "only an update the provider accepted has a state to close")
	}
	at, ok := recordTime(r.record, "closed_at")
	if !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: closed_at is not an RFC 3339 UTC time with whole seconds")
	}
	if rat, _ := recordTime(r.record, "resolved_at"); at.Before(rat) {
		return refuse(ReasonChainGap, "the closing is dated before the resolution it rests on")
	}
	ref, err := approval.VerifyUpdateClose(r.files["close_approval.json"], r.files["close_decision.json"], r.view, at)
	if err != nil {
		code := approval.CodeOf(err)
		if code == "" {
			code = ReasonEvidenceMalformed
		}
		return refuse(code, "the closing: %v", err)
	}
	cd, err := approval.ParseUpdateClose(r.files["close_decision.json"])
	if err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "close_decision.json: %v", err)
	}
	if ref.ApprovalDigest == r.apRef.ApprovalDigest || ref.DecisionDigest == r.apRef.DecisionDigest ||
		ref.ApprovalDigest == r.delResRef.ApprovalDigest || ref.DecisionDigest == r.delResRef.DecisionDigest {
		return refuse(ReasonClosingMismatch, "the closing is the update's or the resolution's own Approval or Decision: each statement has an Approval of its own")
	}
	if cd.UpdateApprovalDigest != r.apRef.ApprovalDigest || cd.UpdateDecisionDigest != r.apRef.DecisionDigest || cd.Target != r.decision.TargetString() {
		return refuse(ReasonClosingMismatch, "the closing does not name this update, its Decision and its target")
	}
	state := r.files["state.bin"]
	if cd.EvidenceDigest != sha256Hex(state) {
		return refuse(ReasonClosingMismatch, "the closing names evidence %s, the retained state evidence is %s", cd.EvidenceDigest, sha256Hex(state))
	}
	if want, _ := r.record["state_authz_digest"].(string); want != sha256Hex(r.files["state_authz.json"]) {
		return refuse(ReasonChainGap, "the record names the state read's authority %v, the retained state_authz.json is %s", want, sha256Hex(r.files["state_authz.json"]))
	}
	sd, err := resolutionjudge.ReadInteractionDigest(state)
	if err != nil {
		return refuse(ReasonStateNotShown, "%v", err)
	}
	if got, _ := r.record["state_interaction_digest"].(string); got != sd {
		return refuse(ReasonEvidenceMismatch, "the record names the state read %v, the evidence carries %s", got, sd)
	}
	srec, err := resolutionjudge.ReadRecord(state)
	if err != nil {
		return refuse(ReasonStateNotShown, "%v", err)
	}
	pins, up, j := r.pol.WriteRequest, r.pol.UpdateState, r.pol.Judge
	jd, isJudge := j.(resolutionjudge.Judge)
	if pins == nil || up == nil || !isJudge || r.pol.Create == nil {
		return refuse(ReasonEvidenceNotJudged, "no state judge is pinned: what the evidence shows is not established")
	}
	am, err := decodeObject(r.files["state_authz.json"])
	if err != nil {
		return numberRefusal("state_authz.json", err, ReasonEvidenceMalformed)
	}
	g, rf := checkGrant(am[sd], "state_authz.json "+sd)
	if rf != nil {
		return rf
	}
	if len(am) != 1 || g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" || g["Operation"] != jd.ReadOperation {
		return refuse(ReasonCreateTargetMismatch, "the authority of the state read is not an external-read sign+send grant of the pinned read")
	}
	seq := map[string]int{r.reqDigest: r.reqRec.Seq, sd: srec.Seq}
	sj := resolutionjudge.UpdateStateJudge{Judge: jd, IDField: up.IDField, Projection: up.Projection, Scopes: r.pol.Create.Scopes,
		Known:     func(d string) bool { _, ok := am[d]; return ok },
		RequestOf: func(a string) (string, bool) { return r.reqDigest, a == r.apRef.ApprovalDigest },
		SeqOf:     func(d string) (int, bool) { s, ok := seq[d]; return s, ok }}
	if err := sj.JudgeUpdateState(r.decision, r.apRef.ApprovalDigest, r.scs, state); err != nil {
		return refuse(ReasonStateNotShown, "%v", err)
	}
	for _, c := range []struct{ key, want string }{
		{"close_approval_digest", ref.ApprovalDigest}, {"close_decision_digest", ref.DecisionDigest}, {"close_evidence_digest", cd.EvidenceDigest},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified closing gives %q", c.key, got, c.want)
		}
	}
	r.ucdec, r.clRef, r.wr.stateDigest = cd, ref, sd
	return nil
}

// stepWriteLedger requires the ledger to hold, for this Approval, the reservation of this write under its target, the UNCERTAIN entry,
// the resolution with exactly the verified outcome, evidence and resolver, and, only when the package has a closing, the release on that
// closing; in that order, and nothing else.
func (r *run) stepWriteLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	var res, unc, rsv, rel *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != r.apRef.ApprovalDigest {
			continue
		}
		switch e.state {
		case "RESERVED":
			res = e
		case "UNCERTAIN":
			unc = e
		case "RESOLVED":
			rsv = e
		case "RELEASED":
			rel = e
		default:
			return refuse(ReasonChainGap, "the ledger records the write as %s", e.state)
		}
	}
	if res == nil || unc == nil || rsv == nil {
		return refuse(ReasonChainGap, "the ledger does not hold the reserved, uncertain and resolved entries of this write")
	}
	if res.decision != r.apRef.DecisionDigest || res.target != r.apRef.Target || res.deletes || res.creates != r.wr.creates {
		return refuse(ReasonChainGap, "the ledger reserved another Decision, target or kind of write than this one")
	}
	if !r.wr.creates && res.object != controlledwrite.ObjectKey(r.decision.Target.ResourceID) {
		return refuse(ReasonChainGap, "the ledger reserved another object than the update's")
	}
	if rsv.outcome != r.wr.outcome || rsv.evidence != r.delResDec.EvidenceDigest || rsv.resolution != r.delResRef.DecisionDigest || rsv.resolver != r.delResRef.ApprovalDigest {
		return refuse(ReasonChainGap, "the ledger resolved the write on another outcome, evidence or resolution than the ones verified")
	}
	if !(res.seq < unc.seq && unc.seq < rsv.seq) {
		return refuse(ReasonChainGap, "the ledger entries of the write are not in the order reserve, uncertain, resolved")
	}
	if r.wr.closed && rel == nil {
		return refuse(ReasonWriteHeldNotClosed, "the package has a closing the ledger does not hold: the object is still held")
	} else if !r.wr.closed && rel != nil {
		return refuse(ReasonWriteHeldNotClosed, "the ledger released the object, the package holds no closing that shows why")
	} else if r.wr.closed {
		if rel.evidence != r.ucdec.EvidenceDigest || rel.resolution != r.clRef.DecisionDigest || rel.resolver != r.clRef.ApprovalDigest {
			return refuse(ReasonChainGap, "the ledger released the object on another evidence or closing than the ones verified")
		}
		if rel.seq <= rsv.seq {
			return refuse(ReasonChainGap, "the ledger entries of the write are not in the order resolved, released")
		}
		r.completed = rel.seq
	} else {
		r.completed = rsv.seq
	}
	return nil
}

// WriteResolutionHeld says whether a verified write-resolution package is of an accepted update that is still held: the provider accepted
// the request, and nothing yet shows the update completed or the state after it. Facts carries the same.
func (f *Facts) WriteResolutionHeld() bool { return f.Kind == KindWriteResolution && f.Held }
