// Package m5evidence is the offline verifier of an M5 controlled-write evidence package (WP6).
//
// It reads a package as bytes, with no network, no Vault and no code path of the runtime, recomputes every digest it can from
// the retained bytes, and answers ACCEPTED or one refusal that names the violated requirement. It takes no "result" field of
// the package on trust: a record's expected_prr_digest, actual_prr_digest, request_body_sha256, approval_digest and ledger
// state are claims that are compared with recomputed values, and a claim without retained evidence is refused.
//
// SCAFFOLD FORMAT, pending owner confirmation. The package layout below (format "cic-m5-write-evidence/0-scaffold") is the
// minimal layout this verifier needs to be testable; it is NOT the final evidence format, and the real runtime does not
// produce it yet. Everything a producer will have to emit is named here so that the owner can confirm or replace it.
//
//	manifest.json          {"format":"cic-m5-write-evidence/0-scaffold","references":{"<file>":"<opaque ref>"}}
//	                       a referenced file is not evidence: it is refused as not retained
//	decision.json          the Decision wire bytes (CICDecisionV1)
//	approval.json          the Approval wire bytes (CICApprovalV1)
//	record.json            the host record (CICM5RecordV0): claims to be recomputed, never results
//	scs.json               the semantic change set (CICSCSV1); scs_digest = sha256 of its canonical bytes
//	contract.json          the member contract bytes (CICMemberContractV2)
//	measurement.json       the measurement evidence of a provider-measured contract (CICMeasurementEvidenceV0)
//	observe1.json          observation evidence #1 (CICObservationEvidenceV0: etag and the observed logical map);
//	                       observe_digest = sha256 of its canonical bytes (see the open question below)
//	observe2.json          observation evidence #2, same kind
//	sent_body.bin          the exact bytes that were sent
//	execute_result.json    the provider response facts (CICM5ExecuteResultV0): status, etag, opc_request_id, date
//	ledger.log             the consumption ledger bytes (approvals.ledger of pkg/approvalledger)
//	ledger.highwater       the ledger high-water file
//	history.json           {"admission_history":[{"version":N,"digest":"sha256:..."}]}, the relay's admission history
//	bundles/<N>.json       the retained trust bundle bytes of every version the verification needs
//	keys.json              {"<key_id>":"<base64 DER SubjectPublicKeyInfo>"}; a key_id is the sha256 of its SPKI
//	proof.json             the hash-linked step list (CICM5ProofV0) tying the files above in order
//	evidence_set.json      optional: the executions of the evidence set, for the reuse and ledger-head checks
//	logs/*                 optional: retained logs, scanned for secrets
//
// Open questions for the owner (not decided here): the definition of observe_digest (here: the digest of the canonical
// observation evidence document, whose observed map is already the logical projection; deriving that map from raw provider
// JSON is module-specific and not verified here); where the verifier policy is anchored (here: an operator file, separate
// from the package); the reasons with no approvalid code (see reasons.go); whether the time used for the validity window is
// the record's authorized_at (here: yes, the verifier's own clock is never used).
package m5evidence

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/trustbundle"
)

// FormatID is the format identifier of the scaffold package layout.
const FormatID = "cic-m5-write-evidence/0-scaffold"

// FormatIDv1 is the format identifier of an update package whose record also names the host's interaction record of the send
// (interaction_digest). The members of format 0 are unchanged; a package of either format verifies under its own.
const FormatIDv1 = "cic-m5-write-evidence/1"

// Policy is what the operator pins; none of it is read from the package.
type Policy struct {
	// PinnedCurrentBundleDigest is the digest of the trust bundle the relay used at execution; required.
	PinnedCurrentBundleDigest string
	// WriterKeyID is the key id of the writer principal; an approver may never be it.
	WriterKeyID string
	// PinnedContractDigests are the member_contract digests the operator accepts.
	PinnedContractDigests []string
	// RecordSignedAt requires a well-formed signed_at in the record.
	RecordSignedAt bool
	// SupportedDerivations are the derivation ids the verifier can reproduce; empty means the one this build knows.
	SupportedDerivations []string
	// Create is the create the operator pinned; a create package is refused without it. Nothing in it is read from a package.
	Create *CreatePins
	// UpdateOperation is the update operation the operator pinned; a resolution of a write on a target of it is accepted.
	UpdateOperation string
	// Delete is the delete the operator pinned and Absence the provider's life-cycle states for reading an absence; a delete package is
	// refused without them, and without a Judge (the pinned list read) too.
	Delete  *DeletePins
	Absence *AbsencePins
	// WriteRequest and UpdateState are what the operator pinned for resolving an UNCERTAIN create (as refused) or update from the host's own
	// record of the request, and for showing the state after an accepted update; a write-resolution package is refused without them.
	WriteRequest *WriteRequestPins
	UpdateState  *UpdateStatePins
	// Judge decides whether the evidence of a resolution shows the outcome its Decision states. It is code, not a file: a
	// resolution package is refused without one (RESOLUTION_EVIDENCE_NOT_JUDGED), because the verifier cannot read a provider.
	Judge EvidenceJudge
}

// ParsePolicy reads a policy file (a strict JSON object) into a Policy.
func ParsePolicy(raw []byte) (Policy, error) {
	m, err := decodeObject(raw)
	if err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	var p Policy
	for k, v := range m {
		switch k {
		case "pinned_current_bundle_digest":
			p.PinnedCurrentBundleDigest, _ = v.(string)
		case "writer_key_id":
			p.WriterKeyID, _ = v.(string)
		case "pinned_contract_digests":
			p.PinnedContractDigests = stringList(v)
		case "record_signed_at":
			p.RecordSignedAt, _ = v.(bool)
		case "supported_derivations":
			p.SupportedDerivations = stringList(v)
		case "update_operation":
			p.UpdateOperation, _ = v.(string)
		case "create_target":
			ct, err := parseCreatePins(v)
			if err != nil {
				return Policy{}, err
			}
			p.Create = ct
		case "delete_target":
			dp, err := parseDeletePins(v)
			if err != nil {
				return Policy{}, err
			}
			p.Delete = dp
		case "write_request":
			wp, err := parseWriteRequestPins(v)
			if err != nil {
				return Policy{}, err
			}
			p.WriteRequest = wp
		case "update_state":
			up, err := parseUpdateStatePins(v)
			if err != nil {
				return Policy{}, err
			}
			p.UpdateState = up
		case "absence_judge":
			ap, err := parseAbsencePins(v)
			if err != nil {
				return Policy{}, err
			}
			p.Absence = ap
		case "resolution_judge":
			jm, ok := v.(map[string]any)
			str := func(k string) string { x, _ := jm[k].(string); return x }
			jd := resolutionjudge.Judge{Operation: str("operation"), NameField: str("name_field"), CorrelationField: str("correlation_field"),
				ReadOperation: str("read_operation"), ReadPath: str("read_path"), ScopeQueryKey: str("scope_query_key"), NameQueryKey: str("name_query_key"),
				PagingHeader: str("paging_header")}
			if !ok || len(jm) != 8 || jd.Operation == "" || jd.NameField == "" || jd.CorrelationField == "" || jd.ReadOperation == "" || jd.ReadPath == "" ||
				jd.ScopeQueryKey == "" || jd.NameQueryKey == "" || jd.PagingHeader == "" {
				return Policy{}, fmt.Errorf("policy: resolution_judge must be {operation, name_field, correlation_field, read_operation, read_path, scope_query_key, name_query_key, paging_header}, all non-empty")
			}
			p.Judge = jd
		default:
			return Policy{}, fmt.Errorf("policy: unknown member %q", k)
		}
	}
	return p, nil
}

// stringList returns the string elements of a decoded JSON array (anything else gives nil).
func stringList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Result is the verdict: Accepted, or one refusal. Checks lists, in order, the checks that passed before the verdict.
type Result struct {
	// Accepted is true only when every check passed.
	Accepted bool `json:"accepted"`
	// Code is the refusal reason ("" when accepted): an approvalid code or a reason of reasons.go.
	Code string `json:"code,omitempty"`
	// Detail says what was found; it never repeats a secret.
	Detail string `json:"detail,omitempty"`
	// Checks names the checks that passed, in order.
	Checks []string `json:"checks"`
}

// refusal is a failed step: a reason and what was found.
type refusal struct{ code, detail string }

// refuse builds a refusal.
func refuse(code, format string, a ...any) *refusal {
	return &refusal{code: code, detail: fmt.Sprintf(format, a...)}
}

// numberRefusal maps a document decoding error to the numeric profile reason or to the given one.
func numberRefusal(name string, err error, code string) *refusal {
	var ne *numberError
	if errors.As(err, &ne) {
		return refuse(ReasonNumberNotSupported, "%s: %v", name, err)
	}
	return refuse(code, "%s: %v", name, err)
}

// run is the state of one verification.
type run struct {
	fsys   fs.FS
	pol    Policy
	files  map[string][]byte
	refs   map[string]bool
	checks []string

	record    map[string]any
	history   []trustbundle.HistoryEntry
	apRef     approvalid.Ref
	decision  *approval.Decision
	observed1 map[string]any
	// dependentsRead is the digest of the host's interaction record of the dependents read a verified delete rests on ("" when none).
	dependentsRead string
	scs            *realizationrel.SCS
	// adoptParents are the parent objects the host's read shows for an adoption (distinct), and adoptParentObjs/adoptParentOps the object and the
	// parent kind's create operation of each pinned reference, in member order.
	adoptParents, adoptParentObjs, adoptParentOps []string
	adm                                           *realizationrel.Admitted
	execStatus                                    int
	execETag                                      string
	execOPC                                       string
	ledgerSeq                                     uint64
	ledgerDigs                                    []string
	completed                                     uint64

	// format, required and proof are what the package kind fixes: its manifest format, its retained files and its proof steps.
	format   string
	required []string
	// formatV1 is the identifier of the kind's format that also carries the interaction digest; withInteraction is set when the
	// manifest says so, and interaction is that digest, read from the record.
	formatV1        string
	withInteraction bool
	interaction     string
	proof           []proofStep
	// wantContract is the member contract digest the Decision names; creates marks a create package.
	wantContract string
	creates      bool
	// view is the verification view built from the retained bundles; a resolution of format 1 verifies the original Approval under it.
	view approval.View
	// cdec is the CreateDecision of a create package, rdec the ResolutionDecision of a resolution package.
	cdec *approval.CreateDecision
	rdec *approval.ResolutionDecision
	// ddec and cldec are the DeleteDecision and the closing of a delete package, clRef the closing's verified reference; reqRec is the
	// host's record of the delete request and reqDigest its digest.
	ddec *approval.DeleteDecision
	// adopt is the AdoptDecision of an adoption package.
	adopt *approval.AdoptDecision
	// roles are the semantic roles the signed desired state of a create refers to, in member order.
	roles []Role
	// resolved says that the delete package is of an UNCERTAIN delete the provider's acceptance of which was resolved by evidence of its
	// request; delResDec and delResRef are that resolution's Decision and verified reference.
	resolved  bool
	delResDec *approval.ResolutionDecision
	delResRef approvalid.Ref
	cldec     *approval.AbsenceCloseDecision
	clRef     approvalid.Ref
	// ucdec is the closing of an accepted update of a write-resolution package; wr holds what that kind established.
	ucdec     *approval.UpdateCloseDecision
	wr        writeResFacts
	reqRec    hostsign.Record
	reqDigest string
}

// proofStep is one step of a proof chain: its name and the file it covers.
type proofStep struct{ step, file string }

// VerifyDir verifies the package in the directory dir under pol, reading nothing but that directory.
func VerifyDir(dir string, pol Policy) Result { return Verify(os.DirFS(dir), pol) }

// Verify verifies the package in fsys under pol. It never panics on package content and never reads outside fsys.
func Verify(fsys fs.FS, pol Policy) Result {
	_, res := updateRun(fsys, pol)
	return res
}

// updateRun verifies an update package and keeps the run, whose verified facts Facts reads.
func updateRun(fsys fs.FS, pol Policy) (*run, Result) {
	r := &run{fsys: fsys, pol: pol, files: map[string][]byte{}, refs: map[string]bool{}, format: FormatID, formatV1: FormatIDv1, required: required, proof: proofSteps}
	return r, r.execute(updateSteps(r))
}

// stepList is the ordered checks of one package kind.
type stepList []checkStep

// checkStep is one named check.
type checkStep struct {
	name string
	fn   func() *refusal
}

// updateSteps is the check order of an update package.
func updateSteps(r *run) stepList {
	return stepList{
		{"manifest", r.stepManifest},
		{"retention", r.stepRetention},
		{"secrets", r.stepSecrets},
		{"record", r.stepRecord},
		{"approval-chain", r.stepApproval},
		{"revocation-monotone", r.stepMonotone},
		{"digests", r.stepDigests},
		{"integration-gates", r.stepGates},
		{"record-claims", r.stepRecordClaims},
		{"derivation", r.stepDerive},
		{"execution", r.stepExecution},
		{"ledger", r.stepLedger},
		{"evidence-set", r.stepSet},
		{"post-state", r.stepPostState},
		{"proof-chain", r.stepProof},
	}
}

// run executes the checks in order and answers the first refusal, or ACCEPTED.
func (r *run) execute(steps stepList) Result {
	for _, s := range steps {
		if rf := s.fn(); rf != nil {
			return Result{Code: rf.code, Detail: rf.detail, Checks: append([]string{}, r.checks...)}
		}
		r.checks = append(r.checks, s.name)
	}
	return Result{Accepted: true, Checks: r.checks}
}

// required lists the files every package must retain, in the order they are checked.
var required = []string{
	"record.json", "decision.json", "approval.json", "observe1.json", "scs.json", "contract.json", "observe2.json",
	"sent_body.bin", "execute_result.json", "ledger.log", "ledger.highwater", "history.json", "keys.json", "proof.json",
}

// producerClaimFiles are the files a record's derivation claims rest on: their total absence is a claim without evidence.
var producerClaimFiles = map[string]bool{"observe1.json": true, "scs.json": true, "contract.json": true}

// read returns the bytes of a package file.
func (r *run) read(name string) ([]byte, bool) {
	if b, ok := r.files[name]; ok {
		return b, true
	}
	b, err := fs.ReadFile(r.fsys, name)
	if err != nil {
		return nil, false
	}
	r.files[name] = b
	return b, true
}

// stepManifest checks the manifest and records which files it only references.
func (r *run) stepManifest() *refusal {
	raw, ok := r.read("manifest.json")
	if !ok {
		return refuse(ReasonEvidenceNotRetained, "manifest.json is missing")
	}
	m, err := decodeObject(raw)
	if err != nil {
		return numberRefusal("manifest.json", err, ReasonEvidenceMalformed)
	}
	f, _ := m["format"].(string)
	if f != r.format {
		if r.formatV1 == "" || f != r.formatV1 {
			return refuse(ReasonFormatUnsupported, "manifest format %v is not %s", m["format"], r.format)
		}
		r.withInteraction = true
	}
	for k := range m {
		if k != "format" && k != "references" {
			return refuse(ReasonEvidenceMalformed, "manifest.json: unknown member %q", k)
		}
	}
	if refs, ok := m["references"].(map[string]any); ok {
		for name := range refs {
			r.refs[name] = true
		}
	} else if _, present := m["references"]; present {
		return refuse(ReasonEvidenceMalformed, "manifest.json: references must be an object")
	}
	return nil
}

// stepRetention requires every needed file to be retained; a reference or an absence is not evidence.
func (r *run) stepRetention() *refusal {
	for _, name := range r.required {
		if _, ok := r.read(name); ok {
			if r.refs[name] {
				return refuse(ReasonEvidenceNotRetained, "%s is listed as a reference although bytes are present; the manifest is ambiguous", name)
			}
			continue
		}
		if r.refs[name] {
			return refuse(ReasonEvidenceNotRetained, "%s is only referenced, not retained", name)
		}
		if producerClaimFiles[name] {
			return refuse(ReasonProducerClaimOnly, "the record claims a derivation but %s is not in the package", name)
		}
		return refuse(ReasonEvidenceNotRetained, "%s is not retained", name)
	}
	return nil
}

// reqString returns a required string member of a decoded object.
func reqString(m map[string]any, key string) (string, bool) {
	s, ok := m[key].(string)
	return s, ok && s != ""
}

// recordKeys are the members a record may carry.
var recordKeys = map[string]bool{
	"kind": true, "approval_digest": true, "decision_digest": true, "authorized_at": true, "bundle_version": true,
	"bundle_digest": true, "revokes_digest": true, "member_contract_digest": true, "if_match": true, "serializer_id": true,
	"expected_prr_digest": true, "actual_prr_digest": true, "request_body_sha256": true, "signed_at": true,
}

// stepRecord parses the record strictly; its members are claims, kept for comparison with recomputed values.
func (r *run) stepRecord() *refusal {
	raw := r.files["record.json"]
	m, err := decodeObject(raw)
	if err != nil {
		return numberRefusal("record.json", err, ReasonEvidenceMalformed)
	}
	for k := range m {
		if !recordKeys[k] && !(k == "interaction_digest" && r.withInteraction) {
			return refuse(ReasonEvidenceMalformed, "record.json: unknown member %q", k)
		}
	}
	if rf := r.readInteraction(m); rf != nil {
		return rf
	}
	if k, _ := m["kind"].(string); k != "CICM5RecordV0" {
		return refuse(ReasonEvidenceMalformed, "record.json: kind must be CICM5RecordV0")
	}
	for _, k := range []string{"approval_digest", "decision_digest", "authorized_at", "bundle_digest", "revokes_digest",
		"member_contract_digest", "if_match", "serializer_id", "expected_prr_digest", "actual_prr_digest", "request_body_sha256"} {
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

// recordTime parses the closed time form of a record member.
func recordTime(m map[string]any, key string) (time.Time, bool) {
	s, ok := m[key].(string)
	if !ok || !timeRE.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// recordVersion returns bundle_version of the record as an unsigned number.
func (r *run) recordVersion() (uint64, bool) {
	n, ok := r.record["bundle_version"].(json.Number)
	if !ok {
		return 0, false
	}
	var v uint64
	if _, err := fmt.Sscanf(string(n), "%d", &v); err != nil || v == 0 {
		return 0, false
	}
	return v, true
}

// stepApproval builds the verification view from the retained bundles and history and runs the normative Approval order.
func (r *run) stepApproval() *refusal {
	if r.pol.PinnedCurrentBundleDigest == "" || !approvalid.ValidDigest(r.pol.PinnedCurrentBundleDigest) {
		return refuse(ReasonPolicyIncomplete, "the policy does not pin the current trust bundle digest")
	}
	curVer, ok := r.recordVersion()
	if !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: bundle_version is not a positive integer")
	}
	hist, rf := r.parseHistory()
	if rf != nil {
		return rf
	}
	r.history = hist
	curDigest, _ := r.record["bundle_digest"].(string)
	if curDigest != r.pol.PinnedCurrentBundleDigest {
		return refuse(approvalid.CodeBundleMismatch, "the record names bundle %s, the policy pins %s", curDigest, r.pol.PinnedCurrentBundleDigest)
	}
	var recorded string
	for _, h := range hist {
		if h.Version == curVer {
			recorded = h.Digest
		}
	}
	if recorded != curDigest {
		return refuse(approvalid.CodeBundleMismatch, "the admission history does not record the current bundle %d as %s", curVer, curDigest)
	}
	curRaw, ok := r.read(bundleName(curVer))
	if !ok {
		return refuse(ReasonEvidenceNotRetained, "the current trust bundle %d is not retained", curVer)
	}
	adm, err := trustbundle.AdmitHistorical(curRaw, curVer, curDigest)
	if err != nil {
		return refuse(approvalid.CodeBundleMismatch, "the retained current bundle does not match its recorded digest: %v", err)
	}
	keys, rf := r.parseKeys()
	if rf != nil {
		return rf
	}
	retained := func(v uint64) ([]byte, bool) { return r.read(bundleName(v)) }
	view := trustbundle.ViewFrom(adm, trustbundle.State{History: hist}, retained, approval.ECDSAP256Verifier{SPKI: keys}, r.pol.WriterKeyID)
	at, ok := recordTime(r.record, "authorized_at")
	if !ok {
		return refuse(ReasonEvidenceMalformed, "record.json: authorized_at is not an RFC 3339 UTC time with whole seconds")
	}
	r.view = view
	return r.verifyApproval(view, at)
}

// verifyApproval runs the normative Approval order of the package's kind over the retained Decision and Approval.
func (r *run) verifyApproval(view approval.View, at time.Time) *refusal {
	verify, parse := approval.Verify, func(raw []byte) error { d, err := approval.ParseDecision(raw); r.decision = d; return err }
	if r.adopt != nil {
		verify, parse = approval.VerifyAdopt, func(raw []byte) error { d, err := approval.ParseAdopt(raw); r.adopt = d; return err }
	} else if r.ddec != nil {
		verify, parse = approval.VerifyDelete, func(raw []byte) error { d, err := approval.ParseDeleteDecision(raw); r.ddec = d; return err }
	} else if r.cdec != nil || r.creates {
		verify, parse = approval.VerifyCreate, func(raw []byte) error { d, err := approval.ParseCreateDecision(raw); r.cdec = d; return err }
	} else if r.rdec != nil {
		verify, parse = approval.VerifyResolution, func(raw []byte) error { d, err := approval.ParseResolutionDecision(raw); r.rdec = d; return err }
	}
	ref, err := verify(r.files["approval.json"], r.files["decision.json"], view, at)
	if err != nil {
		code := approval.CodeOf(err)
		if code == "" {
			code = ReasonEvidenceMalformed
		}
		return refuse(code, "%v", err)
	}
	r.apRef = ref
	if err := parse(r.files["decision.json"]); err != nil {
		return refuse(approvalid.CodeDecisionMalformed, "%v", err)
	}
	return nil
}

// bundleName is the package path of the retained bundle of a version.
func bundleName(v uint64) string { return fmt.Sprintf("bundles/%d.json", v) }

// parseHistory reads history.json into admission history entries.
func (r *run) parseHistory() ([]trustbundle.HistoryEntry, *refusal) {
	m, err := decodeObject(r.files["history.json"])
	if err != nil {
		return nil, numberRefusal("history.json", err, ReasonEvidenceMalformed)
	}
	arr, ok := m["admission_history"].([]any)
	if !ok || len(m) != 1 {
		return nil, refuse(ReasonEvidenceMalformed, "history.json must hold exactly admission_history, an array")
	}
	var out []trustbundle.HistoryEntry
	for i, e := range arr {
		o, ok := e.(map[string]any)
		n, nok := o["version"].(json.Number)
		d, dok := o["digest"].(string)
		var v uint64
		if ok && nok {
			if _, err := fmt.Sscanf(string(n), "%d", &v); err != nil {
				ok = false
			}
		}
		if !ok || !nok || !dok || v == 0 || len(o) != 2 || (len(out) > 0 && out[len(out)-1].Version >= v) {
			return nil, refuse(ReasonEvidenceMalformed, "history.json entry %d is not {version,digest} in strictly ascending order", i)
		}
		out = append(out, trustbundle.HistoryEntry{Version: v, Digest: d})
	}
	return out, nil
}

// parseKeys reads keys.json: key id to DER SubjectPublicKeyInfo.
func (r *run) parseKeys() (map[string][]byte, *refusal) {
	m, err := decodeObject(r.files["keys.json"])
	if err != nil {
		return nil, numberRefusal("keys.json", err, ReasonEvidenceMalformed)
	}
	out := map[string][]byte{}
	for id, v := range m {
		s, _ := v.(string)
		der, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil || len(der) == 0 {
			return nil, refuse(ReasonEvidenceMalformed, "keys.json: the key %s is not standard base64", id)
		}
		out[id] = der
	}
	return out, nil
}

// stepMonotone refuses a retained bundle chain whose revocation list shrinks or whose minimum Approval generation drops.
func (r *run) stepMonotone() *refusal {
	var prev *trustbundle.Admitted
	for _, h := range r.history {
		raw, ok := r.read(bundleName(h.Version))
		if !ok {
			continue
		}
		adm, err := trustbundle.AdmitHistorical(raw, h.Version, h.Digest)
		if err != nil {
			continue
		}
		if prev != nil {
			if err := approval.CheckRevocationsMonotone(prev.Revoked, adm.Revoked); err != nil {
				return refuse(approval.CodeOf(err), "bundle %d after %d: %v", h.Version, prev.Version, err)
			}
			if adm.MinApproval < prev.MinApproval {
				return refuse(approvalid.CodeMinApprovalVersionLowered, "bundle %d lowers min_approval_bundle_version from %d to %d", h.Version, prev.MinApproval, adm.MinApproval)
			}
		}
		prev = adm
	}
	return nil
}

// stepDigests recomputes the Decision and Approval digests independently and compares them with the verified ones and with the record.
func (r *run) stepDigests() *refusal {
	decDigest, err := canonicalDigest(r.files["decision.json"])
	if err != nil {
		return numberRefusal("decision.json", err, approvalid.CodeDecisionMalformed)
	}
	am, err := decodeObject(r.files["approval.json"])
	if err != nil {
		return numberRefusal("approval.json", err, approvalid.CodeApprovalMalformed)
	}
	apDigest, err := canonicalDigest(mustMarshal(am["payload"]))
	if err != nil {
		return numberRefusal("approval payload", err, approvalid.CodeApprovalMalformed)
	}
	if rf := crossCheck(r.apRef, decDigest, apDigest); rf != nil {
		return rf
	}
	if d, _ := r.record["decision_digest"].(string); d != decDigest {
		return refuse(approvalid.CodeDecisionMismatch, "the record claims decision %s, the retained Decision is %s", d, decDigest)
	}
	if a, _ := r.record["approval_digest"].(string); a != apDigest {
		return refuse(ReasonChainGap, "the record claims approval %s, the retained Approval is %s", a, apDigest)
	}
	return nil
}

// mustMarshal encodes a decoded value; a decoded value always encodes.
func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// crossCheck refuses when the digests the shared verification returned differ from the independently recomputed ones.
func crossCheck(ref approvalid.Ref, ownDecision, ownApproval string) *refusal {
	if ref.DecisionDigest != ownDecision || ref.ApprovalDigest != ownApproval {
		return refuse(ReasonSelfCheckFailed, "the shared verification and the independent recomputation disagree on a digest")
	}
	return nil
}

// stepGates checks the five integration gates against the retained evidence (12 section 5).
func (r *run) stepGates() *refusal {
	d := r.decision
	supported := r.pol.SupportedDerivations
	if len(supported) == 0 {
		supported = []string{realizationrel.DerivationID}
	}
	if !contains(supported, d.DerivationID) {
		return refuse(approvalid.CodeDerivationUnsupported, "derivation_id %q is not one this verifier reproduces", d.DerivationID)
	}
	r.wantContract = d.MemberContractDigest
	if rf := r.stepContract(); rf != nil {
		return rf
	}
	etag, obs, rf := parseObservation("observe1.json", r.files["observe1.json"])
	if rf != nil {
		return rf
	}
	obsDigest, err := canonicalDigest(r.files["observe1.json"])
	if err != nil {
		return numberRefusal("observe1.json", err, ReasonEvidenceMalformed)
	}
	if r.withInteraction {
		// format 1: the Decision binds the observed projection, as the controller makes it (realizationrel.ObservedDigest), not the
		// evidence document that wraps it; format 0 packages keep the wrapper digest they were verified under
		if obsDigest, err = realizationrel.ObservedDigest(obs); err != nil {
			return refuse(mapRealization(err), "observe1.json: %v", err)
		}
	}
	if obsDigest != d.ObserveDigest {
		return refuse(approvalid.CodeObserveDigestUnbound, "the Decision's observe_digest %s is not the digest %s of the retained observation evidence", d.ObserveDigest, obsDigest)
	}
	if etag != d.ETag {
		return refuse(approvalid.CodeObserveDigestUnbound, "the Decision's etag %q is not the etag %q of the retained observation evidence", d.ETag, etag)
	}
	r.observed1 = obs
	scsDigest, err := canonicalDigest(r.files["scs.json"])
	if err != nil {
		return numberRefusal("scs.json", err, ReasonEvidenceMalformed)
	}
	if scsDigest != d.SCSDigest {
		return refuse(approvalid.CodeSCSDigestMismatch, "the Decision's scs_digest %s is not the digest %s of the retained SCS", d.SCSDigest, scsDigest)
	}
	scs, err := realizationrel.ParseSCS(r.files["scs.json"])
	if err != nil {
		return refuse(mapRealization(err), "scs.json: %v", err)
	}
	if shared, err := scs.Digest(); err != nil || shared != scsDigest {
		return refuse(ReasonSelfCheckFailed, "the SCS digest differs between the independent and the shared computation")
	}
	r.scs = scs
	return nil
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// parseObservation reads an observation evidence document and returns its etag and its observed logical map.
func parseObservation(name string, raw []byte) (string, map[string]any, *refusal) {
	m, err := decodeObject(raw)
	if err != nil {
		return "", nil, numberRefusal(name, err, ReasonEvidenceMalformed)
	}
	if k, _ := m["kind"].(string); k != "CICObservationEvidenceV0" || len(m) != 3 {
		return "", nil, refuse(ReasonEvidenceMalformed, "%s: must be a CICObservationEvidenceV0 with kind, etag and observed", name)
	}
	etag, ok := reqString(m, "etag")
	if !ok {
		return "", nil, refuse(ReasonEvidenceMalformed, "%s: etag is missing", name)
	}
	obs, err := realizationrel.ParseObserved(mustMarshal(m["observed"]))
	if err != nil {
		return "", nil, refuse(mapRealization(err), "%s: %v", name, err)
	}
	return etag, obs, nil
}

// stepContract admits the retained contract under the operator's pins, binds it to the Decision and checks its measurement evidence.
func (r *run) stepContract() *refusal {
	cm, err := decodeObject(r.files["contract.json"])
	if err != nil {
		return numberRefusal("contract.json", err, ReasonEvidenceMalformed)
	}
	adm, err := realizationrel.Admit(r.files["contract.json"], r.pol.PinnedContractDigests)
	if err != nil {
		switch realizationrel.CodeOf(err) {
		case realizationrel.CodeContractNotPinned:
			return refuse(ReasonContractNotPinned, "%v", err)
		case realizationrel.CodeContractUnmeasured, realizationrel.CodeContractNoEvidence:
			return refuse(approvalid.CodeMeasurementEvidenceInvalid, "%v", err)
		}
		return refuse(mapRealization(err), "contract.json: %v", err)
	}
	if err := adm.MatchesDecision(r.wantContract); err != nil {
		return refuse(ReasonContractDigestMismatch, "%v", err)
	}
	r.adm = adm
	if adm.Measured() == realizationrel.MeasuredProviderMeasured {
		return r.checkMeasurement(cm)
	}
	return nil
}

// checkMeasurement verifies the measurement evidence of a provider-measured contract: a label is never evidence, the
// retained document must be the one the contract's digest names and must describe this contract's members.
func (r *run) checkMeasurement(contract map[string]any) *refusal {
	want, _ := contract["measurement_evidence_digest"].(string)
	raw, ok := r.read("measurement.json")
	if !ok {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "a provider-measured contract has no retained measurement evidence")
	}
	got, err := canonicalDigest(raw)
	if err != nil {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "measurement.json: %v", err)
	}
	if got != want {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "the retained measurement evidence is %s, the contract names %s", got, want)
	}
	em, err := decodeObject(raw)
	if err != nil {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "measurement.json: %v", err)
	}
	if k, _ := em["kind"].(string); k != "CICMeasurementEvidenceV0" || em["contract_id"] != contract["contract_id"] || em["contract_version"] != contract["version"] {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "the measurement evidence does not describe this contract")
	}
	members, _ := contract["members"].([]any)
	have, _ := em["members"].(map[string]any)
	if len(have) != len(members) {
		return refuse(approvalid.CodeMeasurementEvidenceInvalid, "the measurement evidence does not cover exactly the contract's members")
	}
	for _, m := range members {
		mm, _ := m.(map[string]any)
		if have[fmt.Sprint(mm["body_member"])] != mm["semantics"] {
			return refuse(approvalid.CodeMeasurementEvidenceInvalid, "member %v: the measured semantics is not the declared one", mm["body_member"])
		}
	}
	return nil
}

// mapRealization maps a pkg/realizationrel refusal to a reason of this verifier.
func mapRealization(err error) string {
	switch realizationrel.CodeOf(err) {
	case realizationrel.CodeNumberProfile:
		return ReasonNumberNotSupported
	case realizationrel.CodeDeriveCarriedNotPres:
		return approvalid.CodeCarriedNotPreserved
	case realizationrel.CodeContractSerializer, realizationrel.CodeSerializerMismatch:
		return ReasonSerializerMismatch
	case realizationrel.CodeSentNotSerialization:
		return ReasonBodyBytesMismatch
	case realizationrel.CodePostStateMismatch:
		return ReasonPostStateMismatch
	case "", realizationrel.CodeObservedMalformed, realizationrel.CodeSCSMalformed, realizationrel.CodeContractMalformed,
		realizationrel.CodeContractSuperseded, realizationrel.CodeCompareMalformed:
		return ReasonEvidenceMalformed
	}
	return ReasonPRRDerivationMismatch
}

// timeRE is the closed time form: RFC 3339 UTC with a Z suffix and whole seconds.
var timeRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// stepRecordClaims compares the record's contract, If-Match, signed_at and revocation-state claims with the evidence.
func (r *run) stepRecordClaims() *refusal {
	if c, _ := r.record["member_contract_digest"].(string); c != r.decision.MemberContractDigest {
		return refuse(ReasonContractDigestMismatch, "the record claims contract %s, the Decision names %s", c, r.decision.MemberContractDigest)
	}
	if im, _ := r.record["if_match"].(string); im != r.decision.ETag {
		return refuse(ReasonIfMatchMismatch, "the record's If-Match %q is not the observe#1 etag %q", im, r.decision.ETag)
	}
	if r.pol.RecordSignedAt {
		if _, ok := recordTime(r.record, "signed_at"); !ok {
			return refuse(ReasonSignedAtMissing, "the policy requires signed_at and the record has none in the closed RFC 3339 UTC form")
		}
	}
	return r.checkRevokesDigest()
}

// checkRevokesDigest compares the record's revokes_digest with the revocation list of the retained current bundle.
func (r *run) checkRevokesDigest() *refusal {
	cur, _ := r.recordVersion()
	raw, _ := r.read(bundleName(cur))
	adm, err := trustbundle.AdmitHistorical(raw, cur, r.pol.PinnedCurrentBundleDigest)
	if err != nil {
		return refuse(approvalid.CodeBundleMismatch, "%v", err)
	}
	list := adm.Revoked
	if list == nil {
		list = []string{}
	}
	if rd, _ := r.record["revokes_digest"].(string); rd != sha256Hex(mustMarshal(list)) {
		return refuse(approvalid.CodeBundleMismatch, "the record's revokes_digest is not the digest of the current bundle's revocation list")
	}
	return nil
}

// stepDerive re-runs the host derivation from the retained observe#1, SCS and contract and compares the sent bytes with it.
func (r *run) stepDerive() *refusal {
	exp, err := realizationrel.Derive(r.adm, r.observed1, r.scs)
	if err != nil {
		return refuse(mapRealization(err), "derivation: %v", err)
	}
	return r.checkSent(exp)
}

// checkSent compares the retained sent body and the record's body claims with the derived request.
func (r *run) checkSent(exp *realizationrel.ExpectedRequest) *refusal {
	ownCanon, err := canonicalBytes(exp.Value)
	if err != nil {
		return refuse(ReasonSelfCheckFailed, "the derived body does not encode: %v", err)
	}
	expectedPRR := canonicalPRRDigest(ownCanon)
	if expectedPRR != exp.CanonicalPRRDigest {
		return refuse(ReasonSelfCheckFailed, "the derived canonical_prr_digest differs between the independent and the shared computation")
	}
	if sid, _ := r.record["serializer_id"].(string); sid != r.adm.SerializerID() {
		return refuse(ReasonSerializerMismatch, "the record says serializer %q, the contract pins %q", sid, r.adm.SerializerID())
	}
	sent := r.files["sent_body.bin"]
	body, err := decodeObject(sent)
	if err != nil {
		return numberRefusal("sent_body.bin", err, ReasonBodyBytesMismatch)
	}
	sentCanon, err := canonicalBytes(body)
	if err != nil || string(sentCanon) != string(sent) {
		return refuse(ReasonBodyBytesMismatch, "the sent bytes are not the %s serialization of their own canonical value", r.adm.SerializerID())
	}
	sentPRR := canonicalPRRDigest(sentCanon)
	if sentPRR != expectedPRR {
		code := ReasonPRRDerivationMismatch
		if _, cerr := realizationrel.Compare(r.adm, exp, sent); realizationrel.CodeOf(cerr) == realizationrel.CodeCompareReservedPath {
			code = ReasonReservedPathPresent
		}
		return refuse(code, "the sent body is not the body derived from the retained observation, SCS and contract")
	}
	if c, _ := r.record["expected_prr_digest"].(string); c != expectedPRR {
		return refuse(ReasonPRRDerivationMismatch, "the record claims expected_prr_digest %s, the derivation gives %s", c, expectedPRR)
	}
	if c, _ := r.record["actual_prr_digest"].(string); c != sentPRR {
		return refuse(ReasonPRRDerivationMismatch, "the record claims actual_prr_digest %s, the sent body gives %s", c, sentPRR)
	}
	if c, _ := r.record["request_body_sha256"].(string); c != sha256Hex(sent) {
		return refuse(ReasonBodyBytesMismatch, "the record claims request_body_sha256 %s, the sent bytes give %s", c, sha256Hex(sent))
	}
	return nil
}

// stepExecution reads the provider response facts; the result is the retained bytes, not a claim of success.
func (r *run) stepExecution() *refusal {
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
	etag, e1 := reqString(m, "etag")
	opc, e2 := reqString(m, "opc_request_id")
	_, e3 := reqString(m, "date")
	if !e1 || !e2 || !e3 {
		return refuse(ReasonEvidenceNotRetained, "the response etag, opc-request-id or date is missing from the evidence")
	}
	if st < 200 || st > 299 {
		return refuse(ReasonExecutionNotSuccessful, "the provider status is %d", st)
	}
	r.execStatus, r.execETag, r.execOPC = st, etag, opc
	return nil
}

// stepPostState compares observe#2 with observe#1 plus the approved changes, volatile members excluded.
func (r *run) stepPostState() *refusal {
	_, obs2, rf := parseObservation("observe2.json", r.files["observe2.json"])
	if rf != nil {
		return rf
	}
	if err := realizationrel.PostStateMatches(r.adm, r.observed1, obs2, r.scs); err != nil {
		return refuse(mapRealization(err), "%v", err)
	}
	return nil
}

// proofSteps is the fixed order and the file of each step of the proof chain.
var proofSteps = []proofStep{
	{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
	{"record", "record.json"}, {"execute", "execute_result.json"}, {"observe2", "observe2.json"},
}

// proofLink computes the next link of the chain from the previous link, the step name and the step's file digest.
func proofLink(prev, step, digest string) string {
	return sha256Hex([]byte(prev + "\n" + step + "\n" + digest))
}

// stepProof recomputes the hash-linked step list over the retained files; a missing, reordered or altered step is a gap.
func (r *run) stepProof() *refusal {
	m, err := decodeObject(r.files["proof.json"])
	if err != nil {
		return numberRefusal("proof.json", err, ReasonEvidenceMalformed)
	}
	steps, _ := m["steps"].([]any)
	if k, _ := m["kind"].(string); k != "CICM5ProofV0" || len(m) != 3 {
		return refuse(ReasonEvidenceMalformed, "proof.json: must be a CICM5ProofV0 with kind, steps and head")
	}
	if len(steps) != len(r.proof) {
		return refuse(ReasonChainGap, "the proof lists %d steps, the chain has %d", len(steps), len(r.proof))
	}
	link := "CICM5PROOFv0"
	for i, ps := range r.proof {
		sm, _ := steps[i].(map[string]any)
		if name, _ := sm["step"].(string); name != ps.step || len(sm) != 2 {
			return refuse(ReasonChainGap, "proof step %d is %v, expected %q", i, sm["step"], ps.step)
		}
		want := sha256Hex(r.files[ps.file])
		if d, _ := sm["digest"].(string); d != want {
			return refuse(ReasonChainGap, "proof step %q records %v, the retained %s is %s", ps.step, sm["digest"], ps.file, want)
		}
		link = proofLink(link, ps.step, want)
	}
	if h, _ := m["head"].(string); h != link {
		return refuse(ReasonChainGap, "the proof head is not the head of the recomputed chain")
	}
	return nil
}
