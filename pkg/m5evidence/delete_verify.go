package m5evidence

// delete_verify.go verifies the evidence package of a delete that was closed on a verified absence.
//
// Delete package (format "cic-m5-delete-evidence/1"), besides the files every package holds (contract, ledger.*, history, bundles,
// keys, proof):
//
//	decision.json, approval.json   the DeleteDecision and the Approval that authorised THIS delete of THIS object
//	observe1.json                  the observed state the Decision binds (observe_digest, etag): the logical target, the scope and the
//	                               marker or adoption evidence that shows the object is the realization of the logical target
//	request_record.json            the host's interaction record of the DELETE (the engine's record, with the write link)
//	execute_result.json            the provider's answer to the delete (2xx: the provider ACCEPTED it)
//	record.json                    CICM5DeleteRecordV0: the host's claims, recomputed here
//	absence.bin                    the evidence of the absence: the host's own list reads made after the request
//	read_authz.json                the authority of each of those reads: interaction digest to module grant
//	close_decision.json, close_approval.json   the signed closing that allowed the logical target to be released
//
// What it separates. The delete Approval authorises a request; the provider's 2xx says the request was ACCEPTED (ledger REQUESTED), not
// that the object is gone; the logical target is released (ledger RELEASED) only on evidence that the host's own reads, made after
// the request, show the object absent under the provider's own life-cycle states, and on a second signed Approval, the closing. A
// package is written for a released delete only: a delete that is merely REQUESTED has no package and is not DELETED.
//
// Taken as the host's claim, not proven here (as for the resolution package): that the interaction records of the request and of the
// reads are the host's own (its record log is protected by a key the verifier does not hold), and that the module grants are the
// admission's answer at the time. An object taken into management by adoption has no ledger occupation: its binding rests on the
// operator's adoption table, and its whole life cycle is not shown safely closed (an open acceptance point, E5).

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
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// DeleteFormatID is the format identifier of a delete package.
const DeleteFormatID = "cic-m5-delete-evidence/1"

// The reasons of the delete package.
const (
	// ReasonDeleteTargetMismatch is a DeleteDecision or a record that is not the delete the operator pinned.
	ReasonDeleteTargetMismatch = "DELETE_TARGET_MISMATCH"
	// ReasonBindingNotProven is a delete whose object is not shown to be the realization of the logical target.
	ReasonBindingNotProven = "BINDING_NOT_PROVEN"
	// ReasonEffectsMismatch is a Decision whose declared effects are not the ones the operator pinned.
	ReasonEffectsMismatch = "DECLARED_EFFECTS_MISMATCH"
	// ReasonDependentsPresent is a delete of an object with dependents that are managed on their own.
	ReasonDependentsPresent = "DEPENDENTS_PRESENT"
	// ReasonRequestMismatch is a request record that is not the delete the host derives from the Decision.
	ReasonRequestMismatch = "REQUEST_RECORD_MISMATCH"
	// ReasonAbsenceNotShown is absence evidence that does not show the object gone.
	ReasonAbsenceNotShown = "ABSENCE_NOT_SHOWN"
	// ReasonDeleteNotReleased is a package of a delete the ledger has not released: accepted by the provider, absence not closed.
	ReasonDeleteNotReleased = "DELETE_NOT_RELEASED"
	// ReasonDependentsNotProven is a delete package whose dependents evidence is missing, not the host's own read, not bound by the observed
	// state, not whole, or that shows a dependent: dependency-freedom is not established.
	ReasonDependentsNotProven = "DEPENDENTS_NOT_PROVEN"
	// ReasonClosingMismatch is a closing that does not name this delete, its Decision, or this evidence.
	ReasonClosingMismatch = "CLOSING_MISMATCH"
)

// DeletePins is the delete the operator pinned: the same facts the controller is configured with, none of them from a package.
type DeletePins struct {
	// Operation, PathTemplate and BindingDigest are the delete's operation token, the path with {resource_id} and the binding digest.
	Operation, PathTemplate, BindingDigest string
	// Effects are the declared life-cycle effects of the provider's delete of this kind (sorted).
	Effects []string
	// AbsenceOperation is the pinned read that shows the absence; MinObservations the least number of observations a Decision may ask for.
	AbsenceOperation string
	MinObservations  uint64
	// DependentsPath is the logical path of the observed state that lists dependents; "" pins none.
	DependentsPath string
	// AcceptedStatuses and RefusedStatuses are the answers the provider operation is pinned to take and to refuse the delete with.
	AcceptedStatuses, RefusedStatuses []int
	// Dependents pins the host's own read of the object's dependents. When set, a delete package must retain that read and the authority it
	// was made under, the observed state must bind its digest at DependentsPins.DigestPath, and it must show no dependent; a list of
	// dependents the caller supplied (DependentsPath) is refused. nil pins none (the older, caller-supplied form).
	Dependents *DependentsPins
}

// DependentsPins is the host's dependents read the operator pinned: the same facts the host is configured with, none of them from a package.
type DependentsPins struct {
	// Operation and Path are the pinned list read: the operation of the send policy and the path it is made at.
	Operation, Path string
	// ScopeQueryKey and ParentQueryKey are the query keys that carry the scope and the parent object (ScopeQueryKey "" for a read the provider
	// filters by the parent alone); PagingHeader is the response header
	// whose presence says another page exists.
	ScopeQueryKey, ParentQueryKey, PagingHeader string
	// IDField is the member of a listed element that holds its identifier and ParentField the member that names the parent.
	IDField, ParentField string
	// DigestPath is the logical path of the observed state that carries the digest of the evidence.
	DigestPath string
}

// complete reports whether every pin of the dependents read is set.
func (d *DependentsPins) complete() bool {
	return d != nil && d.Operation != "" && strings.HasPrefix(d.Path, "/") && d.ParentQueryKey != "" && d.ScopeQueryKey != d.ParentQueryKey &&
		d.PagingHeader != "" && d.IDField != "" && d.ParentField != "" && d.DigestPath != ""
}

// parseDependentsPins reads the dependents member of the delete_target of a policy file.
func parseDependentsPins(v any) (*DependentsPins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: delete_target: dependents must be an object")
	}
	var d DependentsPins
	for k, x := range m {
		s, _ := x.(string)
		switch k {
		case "operation":
			d.Operation = s
		case "path":
			d.Path = s
		case "scope_query_key":
			d.ScopeQueryKey = s
		case "parent_query_key":
			d.ParentQueryKey = s
		case "paging_header":
			d.PagingHeader = s
		case "id_field":
			d.IDField = s
		case "parent_field":
			d.ParentField = s
		case "digest_path":
			d.DigestPath = s
		default:
			return nil, fmt.Errorf("policy: delete_target: dependents: unknown member %q", k)
		}
	}
	if !d.complete() {
		return nil, fmt.Errorf("policy: delete_target: dependents must pin operation, path, scope_query_key, parent_query_key, paging_header, id_field, parent_field and digest_path")
	}
	return &d, nil
}

// AbsencePins are the provider's life-cycle semantics the operator pinned for reading an absence.
type AbsencePins struct {
	// IDField and StateField are the members of a listed element that hold the resource id and its life-cycle state.
	IDField, StateField string
	// TerminalStates are the states the provider calls gone, ProgressStates the states it calls going.
	TerminalStates, ProgressStates []string
}

// complete reports whether every pin is set.
func (d *DeletePins) complete() bool {
	return d != nil && d.Operation != "" && approvalid.ValidDigest(d.BindingDigest) && strings.Count(d.PathTemplate, controlledwrite.ResourcePlaceholder) == 1 &&
		strings.HasPrefix(d.PathTemplate, "/") && d.AbsenceOperation != "" && d.MinObservations >= 1 && len(d.AcceptedStatuses) > 0 && len(d.RefusedStatuses) > 0
}

// parseDeletePins reads the delete_target member of a policy file.
func parseDeletePins(v any) (*DeletePins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: delete_target must be an object")
	}
	var d DeletePins
	for k, x := range m {
		switch k {
		case "operation":
			d.Operation, _ = x.(string)
		case "path_template":
			d.PathTemplate, _ = x.(string)
		case "binding_digest":
			d.BindingDigest, _ = x.(string)
		case "effects":
			d.Effects = stringList(x)
		case "absence_operation":
			d.AbsenceOperation, _ = x.(string)
		case "min_observations":
			n, _ := x.(json.Number)
			if _, err := fmt.Sscanf(string(n), "%d", &d.MinObservations); err != nil {
				return nil, fmt.Errorf("policy: delete_target: min_observations is not an integer")
			}
		case "dependents_path":
			d.DependentsPath, _ = x.(string)
		case "accepted_statuses", "refused_statuses":
			l, err := intList(x)
			if err != nil {
				return nil, fmt.Errorf("policy: delete_target: %s: %v", k, err)
			}
			if k == "accepted_statuses" {
				d.AcceptedStatuses = l
			} else {
				d.RefusedStatuses = l
			}
		case "dependents":
			dp, err := parseDependentsPins(x)
			if err != nil {
				return nil, err
			}
			d.Dependents = dp
		case "adopted":
			am, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: delete_target: adopted must be an object")
			}
			if len(am) != 0 {
				return nil, fmt.Errorf("policy: delete_target: adopted must be empty: an adopted binding is an ADOPTED entry of the ledger, not an operator table")
			}
		default:
			return nil, fmt.Errorf("policy: delete_target: unknown member %q", k)
		}
	}
	return &d, nil
}

// intList reads a list of integers of a policy file.
func intList(v any) ([]int, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("not a list")
	}
	out := make([]int, 0, len(l))
	for _, e := range l {
		n, ok := e.(json.Number)
		var i int
		if !ok {
			return nil, fmt.Errorf("not a list of integers")
		}
		if _, err := fmt.Sscanf(string(n), "%d", &i); err != nil {
			return nil, fmt.Errorf("not a list of integers")
		}
		out = append(out, i)
	}
	return out, nil
}

// hasStatus reports whether list holds n.
func hasStatus(list []int, n int) bool {
	for _, e := range list {
		if e == n {
			return true
		}
	}
	return false
}

// parseAbsencePins reads the absence_judge member of a policy file.
func parseAbsencePins(v any) (*AbsencePins, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: absence_judge must be an object")
	}
	var a AbsencePins
	for k, x := range m {
		switch k {
		case "id_field":
			a.IDField, _ = x.(string)
		case "state_field":
			a.StateField, _ = x.(string)
		case "terminal_states":
			a.TerminalStates = stringList(x)
		case "progress_states":
			a.ProgressStates = stringList(x)
		default:
			return nil, fmt.Errorf("policy: absence_judge: unknown member %q", k)
		}
	}
	if a.IDField == "" || a.StateField == "" || len(a.TerminalStates) == 0 {
		return nil, fmt.Errorf("policy: absence_judge needs id_field, state_field and terminal_states")
	}
	return &a, nil
}

// deleteRequired is the files every delete package must retain.
var deleteRequired = []string{
	"record.json", "decision.json", "approval.json", "observe1.json", "contract.json", "request_record.json", "execute_result.json",
	"absence.bin", "read_authz.json", "close_decision.json", "close_approval.json", "ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json",
}

// deleteProof is the steps of the proof chain of a delete package, in order.
var deleteProof = []proofStep{
	{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"request_record", "request_record.json"},
	{"record", "record.json"}, {"execute", "execute_result.json"}, {"absence", "absence.bin"}, {"read_authz", "read_authz.json"},
	{"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"},
}

// resolvedRequired is the files of a delete package whose acceptance was an UNCERTAIN delete resolved by evidence of its request: there
// is no answer the controller kept (execute_result.json), and the resolution takes its place.
var resolvedRequired = []string{
	"record.json", "decision.json", "approval.json", "observe1.json", "contract.json", "request_record.json", "resolution_decision.json", "resolution_approval.json",
	"resolution_evidence.json", "absence.bin", "read_authz.json", "close_decision.json", "close_approval.json", "ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json",
}

// resolvedProof is the proof chain of such a package.
var resolvedProof = []proofStep{
	{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"request_record", "request_record.json"},
	{"record", "record.json"}, {"resolution_decision", "resolution_decision.json"}, {"resolution_approval", "resolution_approval.json"},
	{"resolution_evidence", "resolution_evidence.json"}, {"absence", "absence.bin"}, {"read_authz", "read_authz.json"},
	{"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"},
}

// resolvedRecordKeys are the members only the record of such a package carries.
var resolvedRecordKeys = map[string]bool{"resolution_approval_digest": true, "resolution_decision_digest": true, "resolution_evidence_digest": true, "resolved_at": true}

// deleteRecordKeys is the members a delete record may carry.
var deleteRecordKeys = map[string]bool{
	"kind": true, "approval_digest": true, "decision_digest": true, "authorized_at": true, "bundle_version": true, "bundle_digest": true, "revokes_digest": true,
	"member_contract_digest": true, "method": true, "path": true, "if_match": true, "scope_id": true, "logical_target": true, "resource_id": true,
	"signed_at": true, "interaction_digest": true, "close_approval_digest": true, "close_decision_digest": true, "closed_at": true, "evidence_digest": true,
}

// VerifyDeleteDir verifies the delete package in the directory dir under pol.
func VerifyDeleteDir(dir string, pol Policy) Result { return VerifyDelete(os.DirFS(dir), pol) }

// VerifyDelete verifies a delete package in fsys under pol. It never panics on package content and never reads outside fsys.
func VerifyDelete(fsys fs.FS, pol Policy) Result {
	_, res := deleteRun(fsys, pol)
	return res
}

// deleteRun verifies a delete package and keeps the run, whose verified facts Facts reads.
func deleteRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: DeleteFormatID, required: deleteRequired, proof: deleteProof,
		ddec: &approval.DeleteDecision{}}
	if _, err := fs.Stat(fsys, "resolution_decision.json"); err == nil {
		r.resolved, r.required, r.proof = true, resolvedRequired, resolvedProof
	}
	if pol.Delete != nil && pol.Delete.Dependents != nil {
		r.required, r.proof = withDependentsFiles(r.required, r.proof)
	}
	return r, r.execute(stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepDeleteRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"delete-gates", r.stepDeleteGates},
		{"record-claims", r.stepDeleteClaims},
		{"request", r.stepDeleteRequest},
		{"dependents", r.stepDeleteDependents},
		{"execution", r.stepDeleteExecution},
		{"resolution", r.stepDeleteResolution},
		{"closing", r.stepDeleteClosing},
		{"absence", r.stepDeleteAbsence},
		{"ledger", r.stepDeleteLedger},
		{"proof-chain", r.stepProof},
	})
}

const (
	// DependentsEvidenceFile is the file of a delete package that retains the host's own dependents read.
	DependentsEvidenceFile = "dependents.bin"
	// DependentsAuthzFile is the file that retains the authority that read was made under; both follow the observation in the proof chain.
	DependentsAuthzFile = "dependents_authz.json"
)

// withDependentsFiles adds the dependents files to the required files and, right after the observation, to the proof chain. The input
// slices are not changed.
func withDependentsFiles(required []string, proof []proofStep) ([]string, []proofStep) {
	req := append(append([]string{}, required...), DependentsEvidenceFile, DependentsAuthzFile)
	out := make([]proofStep, 0, len(proof)+2)
	for _, p := range proof {
		out = append(out, p)
		if p.step == "observe1" {
			out = append(out, proofStep{"dependents", DependentsEvidenceFile}, proofStep{"dependents_authz", DependentsAuthzFile})
		}
	}
	return req, out
}

// stepDeleteDependents shows, from the retained bytes, what the host's own read of the object's dependents showed when the delete was
// authorized: the evidence is the one the observed state binds, it is a read the host made (its record is the one the authority names),
// it is whole and shows no dependent, it precedes the delete in the host's order, and the observed state carries no list of the
// caller's. A package whose policy pins no dependents read is not asked for it. Nothing here removes the risk that a dependent appeared
// after the read: that is a statement about the moment of the observation only.
func (r *run) stepDeleteDependents() *refusal {
	dp := r.pol.Delete.Dependents
	if dp == nil {
		return nil
	}
	if !dp.complete() {
		return refuse(ReasonPolicyIncomplete, "the policy pins an incomplete dependents read")
	}
	d, pins := r.ddec, r.pol.Delete
	if _, has := r.observed1[pins.DependentsPath]; pins.DependentsPath != "" && has {
		return refuse(ReasonDependentsNotProven, "the observed state carries a list of dependents %q: with a pinned read the host's evidence is the only source", pins.DependentsPath)
	}
	ev := r.files[DependentsEvidenceFile]
	bound, _ := r.observed1[dp.DigestPath].(string)
	if bound == "" || bound != sha256Hex(ev) {
		return refuse(ReasonDependentsNotProven, "the observed state does not bind the digest of the retained dependents evidence at %q", dp.DigestPath)
	}
	rec, err := resolutionjudge.DependentsRecord(ev)
	if err != nil {
		return refuse(ReasonDependentsNotProven, "%v", err)
	}
	dg, err := resolutionjudge.DependentsInteractionDigest(ev)
	if err != nil {
		return refuse(ReasonDependentsNotProven, "%v", err)
	}
	am, err := decodeObject(r.files[DependentsAuthzFile])
	if err != nil {
		return numberRefusal(DependentsAuthzFile, err, ReasonEvidenceMalformed)
	}
	if len(am) != 1 {
		return refuse(ReasonEvidenceMalformed, "%s holds %d grants for the one read", DependentsAuthzFile, len(am))
	}
	g, rf := checkGrant(am[dg], DependentsAuthzFile+" "+dg)
	if rf != nil {
		return rf
	}
	if g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" || g["Operation"] != dp.Operation {
		return refuse(ReasonDependentsNotProven, "the authority of the dependents read is not an external-read sign+send grant of the pinned read")
	}
	if rec.Seq >= r.reqRec.Seq {
		return refuse(ReasonDependentsNotProven, "the dependents read (seq %d) does not precede the delete request (seq %d) in the host's order", rec.Seq, r.reqRec.Seq)
	}
	judge := resolutionjudge.DependentsOrigin{Known: func(x string) bool { _, ok := am[x]; return ok },
		Inner: resolutionjudge.DependentsJudge{ReadOperation: dp.Operation, ReadPath: dp.Path, ScopeQueryKey: dp.ScopeQueryKey, ParentQueryKey: dp.ParentQueryKey,
			PagingHeader: dp.PagingHeader, IDField: dp.IDField, ParentField: dp.ParentField}}
	ids, err := judge.Judge(d.ScopeID, d.Target.ResourceID, ev)
	if err != nil {
		return refuse(ReasonDependentsNotProven, "%v", err)
	}
	if len(ids) > 0 {
		return refuse(ReasonDependentsPresent, "the host's read shows %d dependents: a delete does not cascade", len(ids))
	}
	r.dependentsRead = dg
	return nil
}

// stepDeleteRecord parses the delete record strictly.
func (r *run) stepDeleteRecord() *refusal {
	m, err := decodeObject(r.files["record.json"])
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	for k := range m {
		if !deleteRecordKeys[k] && !(r.resolved && resolvedRecordKeys[k]) {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if k, _ := m["kind"].(string); k != "CICM5DeleteRecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5DeleteRecordV0")
	}
	keys := map[string]bool{}
	for k := range deleteRecordKeys {
		keys[k] = true
	}
	if r.resolved {
		for k := range resolvedRecordKeys {
			keys[k] = true
		}
	}
	for k := range keys {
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
	if !digestForm.MatchString(m["interaction_digest"].(string)) {
		return refuse(ReasonEvidenceMalformed, "record.json: interaction_digest is not sha256:<64 lowercase hex>")
	}
	r.record = m
	return nil
}

// stepDeleteGates checks the DeleteDecision against what the operator pinned and the retained observation.
func (r *run) stepDeleteGates() *refusal {
	pins, cp, d := r.pol.Delete, r.pol.Create, r.ddec
	if !pins.complete() || !cp.complete() {
		return refuse(ReasonPolicyIncomplete, "the policy does not pin a complete delete target and the create target whose scope and name it releases")
	}
	if d.DerivationID != realizationrel.DeriveDeleteID {
		return refuse(approvalid.CodeDerivationUnsupported, "derivation_id %q is not the delete derivation this verifier reproduces (%s)", d.DerivationID, realizationrel.DeriveDeleteID)
	}
	if d.Target.Operation != pins.Operation || d.Target.BindingDigest != pins.BindingDigest {
		return refuse(ReasonDeleteTargetMismatch, "the Decision's operation or binding digest is not the pinned delete target")
	}
	if !contains(cp.Scopes, d.ScopeID) {
		return refuse(ReasonScopeNotAllowed, "scope %q is not one of the scopes the operator pinned", d.ScopeID)
	}
	if strings.Join(d.DeclaredEffects, ",") != strings.Join(pins.Effects, ",") {
		return refuse(ReasonEffectsMismatch, "the Decision declares the effects %v, the operator pinned %v", d.DeclaredEffects, pins.Effects)
	}
	if d.AbsenceOperation != pins.AbsenceOperation || d.MinObservations < pins.MinObservations {
		return refuse(ReasonDeleteTargetMismatch, "the Decision's absence read or its number of observations is not what the operator pinned")
	}
	r.wantContract = d.MemberContractDigest
	if rf := r.stepContract(); rf != nil {
		return rf
	}
	etag, obs, rf := parseObservation("observe1.json", r.files["observe1.json"])
	if rf != nil {
		return rf
	}
	od, err := realizationrel.ObservedDigest(obs)
	if err != nil {
		return refuse(mapRealization(err), "observe1.json: %v", err)
	}
	if od != d.ObserveDigest || etag != d.ETag {
		return refuse(approvalid.CodeObserveDigestUnbound, "the Decision's observe_digest or etag is not that of the retained observation evidence")
	}
	r.observed1 = obs
	for _, c := range []struct{ path, want, code string }{{cp.ScopePath, d.ScopeID, ReasonScopeMismatch}, {cp.NamePath, d.LogicalTarget, ReasonLogicalTargetMismatch}} {
		if v, has := obs[c.path]; !has || v != c.want {
			return refuse(c.code, "the observed state does not show %s = %q", c.path, c.want)
		}
	}
	switch d.BindingOrigin {
	case approval.OriginCreate:
		if v, has := obs[cp.CorrelationPath]; cp.CorrelationPath == "" || !has || v != d.BindingEvidence {
			return refuse(ReasonBindingNotProven, "the observed object does not carry the marker of the create %s the Decision names", d.BindingEvidence)
		}
	case approval.OriginAdopted:
		// the binding itself is proven against the ledger (an ADOPTED entry the Decision names), checked with the ledger entries
	}
	if pins.DependentsPath != "" {
		if v, has := obs[pins.DependentsPath]; has && v != nil {
			if l, isList := v.([]any); !isList || len(l) > 0 {
				return refuse(ReasonDependentsPresent, "the object has dependents that are managed on their own: a delete does not cascade")
			}
		}
	}
	return nil
}

// stepDeleteClaims compares the record's claims with the Decision and the pins.
func (r *run) stepDeleteClaims() *refusal {
	d, rec, pins := r.ddec, r.record, r.pol.Delete
	for _, c := range []struct{ key, want, code string }{
		{"member_contract_digest", d.MemberContractDigest, ReasonContractDigestMismatch},
		{"method", "DELETE", ReasonDeleteTargetMismatch},
		{"path", strings.Replace(pins.PathTemplate, controlledwrite.ResourcePlaceholder, d.Target.ResourceID, 1), ReasonDeleteTargetMismatch},
		{"if_match", d.ETag, ReasonIfMatchMismatch},
		{"scope_id", d.ScopeID, ReasonScopeMismatch},
		{"logical_target", d.LogicalTarget, ReasonLogicalTargetMismatch},
		{"resource_id", d.Target.ResourceID, ReasonDeleteTargetMismatch},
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

// stepDeleteRequest shows that the retained host record is the delete the host derives from the Decision: a DELETE of the pinned
// path with the object's id, with no body, under the pinned operation, carrying the write link of this Approval and Decision.
func (r *run) stepDeleteRequest() *refusal {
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
	d, pins := r.ddec, r.pol.Delete
	path := strings.Replace(pins.PathTemplate, controlledwrite.ResourcePlaceholder, d.Target.ResourceID, 1)
	if rec.Decision != "allowed" || rec.Method != "DELETE" {
		return refuse(ReasonRequestMismatch, "the request record is not an allowed DELETE")
	}
	if rec.PathSHA256 != sha256Hex([]byte(path)) {
		return refuse(ReasonRequestMismatch, "the request record is not of the path the Decision derives (%s)", path)
	}
	if rec.RequestBodySHA256 != nil {
		return refuse(ReasonRequestMismatch, "the request record carries a body: a delete has none")
	}
	if rec.Intent.Operation != pins.Operation || rec.Intent.ResourceID != d.Target.ResourceID || rec.Intent.BindingDigest != pins.BindingDigest {
		return refuse(ReasonRequestMismatch, "the request record is not of the pinned operation, the object and the binding of the Decision")
	}
	if rec.Intent.ApprovalDigest == nil || *rec.Intent.ApprovalDigest != r.apRef.ApprovalDigest || rec.Intent.DecisionDigest == nil || *rec.Intent.DecisionDigest != r.apRef.DecisionDigest {
		return refuse(ReasonRequestMismatch, "the request record does not carry the write link of this Approval and Decision")
	}
	r.reqRec, r.reqDigest = rec, dg
	return nil
}

// stepDeleteExecution reads the provider's answer to the delete: accepted (2xx). A delete's answer need not carry an etag.
func (r *run) stepDeleteExecution() *refusal {
	if r.resolved {
		// no answer was kept by the controller: the host's own record of the request carries the provider's status, and the resolution
		// that rests on it is verified in its own step
		if r.reqRec.Status == nil || !hasStatus(r.pol.Delete.AcceptedStatuses, *r.reqRec.Status) {
			return refuse(ReasonExecutionNotSuccessful, "the host's record of the request shows no accepted answer")
		}
		r.execStatus, r.execETag, r.execOPC = *r.reqRec.Status, "", ""
		return nil
	}
	m, err := decodeObject(r.files["execute_result.json"])
	if err != nil {
		return numberRefusal("execute_result.json", err, ReasonEvidenceMalformed)
	}
	if k, _ := m["kind"].(string); k != "CICM5ExecuteResultV0" || len(m) != 5 {
		return refuse(ReasonEvidenceMalformed, "execute_result.json: must be a CICM5ExecuteResultV0 with kind, status, etag, opc_request_id and date")
	}
	n, ok := m["status"].(json.Number)
	var st int
	if ok {
		_, err = fmt.Sscanf(string(n), "%d", &st)
	}
	if !ok || err != nil {
		return refuse(ReasonEvidenceMalformed, "execute_result.json: status is not an integer")
	}
	opc, e2 := reqString(m, "opc_request_id")
	_, e3 := reqString(m, "date")
	if !e2 || !e3 {
		return refuse(ReasonEvidenceNotRetained, "the response opc-request-id or date is missing from the evidence")
	}
	if !hasStatus(r.pol.Delete.AcceptedStatuses, st) {
		return refuse(ReasonExecutionNotSuccessful, "the provider status %d is not one the operation is pinned to accept the delete with", st)
	}
	if r.reqRec.Status == nil || *r.reqRec.Status != st {
		return refuse(ReasonRequestMismatch, "the request record's status is not the retained answer's %d", st)
	}
	etag, _ := m["etag"].(string)
	r.execStatus, r.execETag, r.execOPC = st, etag, opc
	return nil
}

// stepDeleteResolution verifies, for a delete that was UNCERTAIN, the resolution that says the provider accepted the request: an
// Approval of its own, for a Decision that names this delete, its target and the retained evidence; and evidence that is the host's own
// record of THIS request, which the judge reads without any listing. Absence is not the evidence of it. Nothing in a package without
// a resolution is read here.
func (r *run) stepDeleteResolution() *refusal {
	if !r.resolved {
		for _, k := range []string{"resolution_decision.json", "resolution_approval.json", "resolution_evidence.json"} {
			if _, ok := r.read(k); ok {
				return refuse(ReasonEvidenceMalformed, "%s is retained but the package is not of a resolved delete", k)
			}
		}
		return nil
	}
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
		return refuse(ReasonClosingMismatch, "the resolution is the delete's own Approval or Decision")
	}
	if rd.UncertainApprovalDigest != r.apRef.ApprovalDigest || rd.UncertainDecisionDigest != r.apRef.DecisionDigest || rd.Target != r.ddec.TargetString() {
		return refuse(ReasonClosingMismatch, "the resolution does not name this delete, its Decision and its target")
	}
	if rd.Outcome != "EFFECTED" {
		return refuse(ReasonClosingMismatch, "the resolution's outcome is %s: only an accepted delete has an absence to close", rd.Outcome)
	}
	ev := r.files["resolution_evidence.json"]
	if rd.EvidenceDigest != sha256Hex(ev) {
		return refuse(ReasonClosingMismatch, "the resolution names evidence %s, the retained evidence is %s", rd.EvidenceDigest, sha256Hex(ev))
	}
	pins := r.pol.Delete
	if dg, err := resolutionjudge.DeleteRequestDigest(ev); err != nil || dg != r.reqDigest {
		return refuse(ReasonRequestMismatch, "the resolution's evidence is not the retained host record of the request")
	}
	judge := resolutionjudge.DeleteRequestJudge{Operation: pins.Operation, PathTemplate: pins.PathTemplate, Placeholder: controlledwrite.ResourcePlaceholder,
		BindingDigest: pins.BindingDigest, AcceptedStatuses: pins.AcceptedStatuses, RefusedStatuses: pins.RefusedStatuses, Known: func(d string) bool { return d == r.reqDigest }}
	if err := judge.Judge(rd, ev); err != nil {
		return refuse(ReasonRequestMismatch, "%v", err)
	}
	if cat, ok := recordTime(r.record, "closed_at"); ok && cat.Before(at) {
		return refuse(ReasonChainGap, "the closing is dated before the resolution it rests on")
	}
	for _, c := range []struct{ key, want string }{
		{"resolution_approval_digest", ref.ApprovalDigest}, {"resolution_decision_digest", ref.DecisionDigest}, {"resolution_evidence_digest", rd.EvidenceDigest},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified resolution gives %q", c.key, got, c.want)
		}
	}
	r.delResDec, r.delResRef = rd, ref
	return nil
}

// stepDeleteClosing verifies the closing Approval as a closing of this delete, on this evidence.
func (r *run) stepDeleteClosing() *refusal {
	at, ok := recordTime(r.record, "closed_at")
	if !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: closed_at is not an RFC 3339 UTC time with whole seconds")
	}
	ref, err := approval.VerifyAbsenceClose(r.files["close_approval.json"], r.files["close_decision.json"], r.view, at)
	if err != nil {
		code := approval.CodeOf(err)
		if code == "" {
			code = ReasonEvidenceMalformed
		}
		return refuse(code, "the closing: %v", err)
	}
	cd, err := approval.ParseAbsenceClose(r.files["close_decision.json"])
	if err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "close_decision.json: %v", err)
	}
	if ref.ApprovalDigest == r.apRef.ApprovalDigest || ref.DecisionDigest == r.apRef.DecisionDigest {
		return refuse(ReasonClosingMismatch, "the closing is the delete's own Approval or Decision: a release needs an Approval of its own")
	}
	if r.resolved && (ref.ApprovalDigest == r.delResRef.ApprovalDigest || ref.DecisionDigest == r.delResRef.DecisionDigest) {
		return refuse(ReasonClosingMismatch, "the closing is the resolution's own Approval or Decision: each statement has an Approval of its own")
	}
	if cd.DeleteApprovalDigest != r.apRef.ApprovalDigest || cd.DeleteDecisionDigest != r.apRef.DecisionDigest || cd.Target != r.ddec.TargetString() {
		return refuse(ReasonClosingMismatch, "the closing does not name this delete, its Decision and its target")
	}
	if cd.EvidenceDigest != sha256Hex(r.files["absence.bin"]) {
		return refuse(ReasonClosingMismatch, "the closing names evidence %s, the retained evidence is %s", cd.EvidenceDigest, sha256Hex(r.files["absence.bin"]))
	}
	for _, c := range []struct{ key, want string }{
		{"close_approval_digest", ref.ApprovalDigest}, {"close_decision_digest", ref.DecisionDigest}, {"evidence_digest", cd.EvidenceDigest},
	} {
		if got, _ := r.record[c.key].(string); got != c.want {
			return refuse(ReasonChainGap, "the record claims %s %q, the verified closing gives %q", c.key, got, c.want)
		}
	}
	r.clRef, r.cldec = ref, cd
	return nil
}

// stepDeleteAbsence re-classifies the retained reads: from the raw responses, every one must show the object absent, each by a record
// of the pinned read that carries a grant of its own and comes after the request, and nothing else is accepted.
func (r *run) stepDeleteAbsence() *refusal {
	pins, ap := r.pol.Delete, r.pol.Absence
	j, ok := r.pol.Judge.(resolutionjudge.Judge)
	if ap == nil || !ok {
		return refuse(ReasonEvidenceNotJudged, "no absence judge is pinned: what the evidence shows is not established")
	}
	obs, err := resolutionjudge.ObservationRecords(r.files["absence.bin"])
	if err != nil {
		return refuse(ReasonAbsenceNotShown, "%v", err)
	}
	am, err := decodeObject(r.files["read_authz.json"])
	if err != nil {
		return numberRefusal("read_authz.json", err, ReasonEvidenceMalformed)
	}
	seq := map[string]int{r.reqDigest: r.reqRec.Seq}
	for _, o := range obs {
		dg, err := hostsign.RecordDigest(o)
		if err != nil {
			return refuse(ReasonAbsenceNotShown, "an observation record has no digest: %v", err)
		}
		g, rf := checkGrant(am[dg], "read_authz.json "+dg)
		if rf != nil {
			return rf
		}
		if g["Effect"] != "external-read" || g["HostBoundary"] != "sign+send" || g["Operation"] != pins.AbsenceOperation {
			return refuse(ReasonCreateTargetMismatch, "the authority of an observation is not an external-read sign+send grant of the pinned read")
		}
		seq[dg] = o.Seq
	}
	if len(am) != len(seq)-1 {
		return refuse(ReasonEvidenceMalformed, "read_authz.json holds %d grants for %d distinct observations", len(am), len(seq)-1)
	}
	judge := resolutionjudge.AbsenceJudge{Judge: j, IDField: ap.IDField, StateField: ap.StateField, TerminalStates: ap.TerminalStates, ProgressStates: ap.ProgressStates,
		Known: func(d string) bool { _, ok := am[d]; return ok },
		RequestOf: func(a string) (string, bool) {
			if a == r.apRef.ApprovalDigest {
				return r.reqDigest, true
			}
			return "", false
		},
		SeqOf: func(d string) (int, bool) { s, ok := seq[d]; return s, ok }}
	if err := judge.JudgeAbsence(r.ddec, r.apRef.ApprovalDigest, r.cldec, r.files["absence.bin"]); err != nil {
		return refuse(ReasonAbsenceNotShown, "%v", err)
	}
	return nil
}

// stepDeleteLedger requires the ledger to hold, for this Approval, the reservation of this delete of this object and logical target,
// the provider's acceptance as REQUESTED with the answer that was retained, and the release on this evidence and this closing; and,
// for a binding of origin create, the create that occupied the logical target.
func (r *run) stepDeleteLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	d := r.ddec
	var res, req, rel, unc, rsv *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != r.apRef.ApprovalDigest {
			continue
		}
		if e.state == "RESERVED" {
			res = e
		} else if e.state == "REQUESTED" && !r.resolved {
			req = e
		} else if e.state == "UNCERTAIN" && r.resolved {
			unc = e
		} else if e.state == "RESOLVED" && r.resolved {
			rsv = e
		} else if e.state == "RELEASED" {
			rel = e
		} else {
			return refuse(ReasonChainGap, "the ledger records the delete as %s", e.state)
		}
	}
	if r.resolved {
		// the provider's acceptance was not answered to the controller: it is the resolution's statement, on the host's record of the request
		if res == nil || unc == nil || rsv == nil {
			return refuse(ReasonChainGap, "the ledger does not hold the reserved, uncertain and resolved entries of this delete")
		}
		if rsv.outcome != "EFFECTED" || rsv.evidence != r.delResDec.EvidenceDigest || rsv.resolution != r.delResRef.DecisionDigest || rsv.resolver != r.delResRef.ApprovalDigest {
			return refuse(ReasonChainGap, "the ledger resolved the delete on another outcome, evidence or resolution than the ones verified")
		}
		if !(res.seq < unc.seq && unc.seq < rsv.seq) {
			return refuse(ReasonChainGap, "the ledger entries of the delete are not in the order reserve, uncertain, resolved")
		}
		req = &ledgerEntry{seq: rsv.seq, status: r.execStatus, etag: r.execETag, opc: r.execOPC}
	}
	if res == nil || req == nil {
		return refuse(ReasonChainGap, "the ledger does not hold the reserved and the accepted entries of this delete")
	}
	if rel == nil {
		return refuse(ReasonDeleteNotReleased, "the ledger holds the delete as accepted by the provider, not as released: the object is not shown gone")
	}
	logical := fmt.Sprintf("%s|create@%s/%s", r.pol.Create.Operation, d.ScopeID, d.LogicalTarget)
	if !res.deletes || res.decision != r.apRef.DecisionDigest || res.target != r.apRef.Target || res.object != "obj|"+d.Target.ResourceID || res.logical != logical {
		return refuse(ReasonChainGap, "the ledger reserved another object, logical target, Decision or target than the delete")
	}
	if d.BindingOrigin == approval.OriginCreate && res.creator != d.BindingEvidence {
		return refuse(ReasonBindingNotProven, "the ledger reserved the delete under another creator than the create the Decision names")
	}
	if d.BindingOrigin == approval.OriginAdopted && res.creator != d.BindingEvidence {
		return refuse(ReasonBindingNotProven, "the ledger reserved the delete under another adoption than the one the Decision names")
	}
	if req.status != r.execStatus || req.etag != r.execETag || req.opc != r.execOPC {
		return refuse(ReasonChainGap, "the ledger's REQUESTED answer differs from the retained execution result")
	}
	if rel.evidence != r.cldec.EvidenceDigest || rel.resolution != r.clRef.DecisionDigest || rel.resolver != r.clRef.ApprovalDigest {
		return refuse(ReasonChainGap, "the ledger released the logical target on another evidence or closing than the ones verified")
	}
	if !(res.seq < req.seq && req.seq < rel.seq) {
		return refuse(ReasonChainGap, "the ledger entries of the delete are not in the order reserve, accept, release")
	}
	if d.BindingOrigin == approval.OriginCreate {
		var created bool
		for i := range entries {
			e := &entries[i]
			if e.approval == d.BindingEvidence && e.state == "RESERVED" && e.creates && e.target == logical {
				created = true
			}
		}
		if !created {
			return refuse(ReasonBindingNotProven, "the ledger holds no create of the logical target under the Approval the Decision names")
		}
		for i := range entries {
			e := &entries[i]
			if e.approval == d.BindingEvidence && e.state == "BOUND" && e.object != "obj|"+d.Target.ResourceID {
				return refuse(ReasonBindingNotProven, "the create the Decision names is bound to another object than the one deleted")
			}
		}
	}
	if d.BindingOrigin == approval.OriginAdopted {
		var adopted bool
		for i := range entries {
			e := &entries[i]
			if e.approval == d.BindingEvidence && e.state == "ADOPTED" && e.object == "obj|"+d.Target.ResourceID && e.logical == logical && e.seq < res.seq {
				adopted = true
			}
		}
		if !adopted {
			return refuse(ReasonBindingNotProven, "the ledger holds no adoption of this object under this logical target, before the delete, under the Approval the Decision names")
		}
	}
	r.completed = rel.seq
	return nil
}
