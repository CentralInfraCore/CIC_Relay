package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/strictjson"
)

// The delete of an object the controller bound, and the closing of that delete on a verified absence. The provider's acceptance of a
// delete is REQUESTED: the object may still exist, and the logical target stays occupied. Only evidence the host itself made, after the
// request, that shows the object gone under the provider's own life-cycle states, together with a signed closing Approval, releases it.

// controlledWriteDeleteTargetEnv is the path of the pinned delete target document. Without it the delete routes answer 422.
const controlledWriteDeleteTargetEnv = "CIC_CONTROLLED_WRITE_DELETE_TARGET"

// deleteTargetDoc is the wire form of the pinned delete target document.
type deleteTargetDoc struct {
	Operation        string   `json:"operation"`
	PathTemplate     string   `json:"path_template"`
	BindingDigest    string   `json:"binding_digest"`
	Effects          []string `json:"effects"`
	AbsenceOperation string   `json:"absence_operation"`
	MinObservations  uint64   `json:"min_observations"`
	DependentsPath   string   `json:"dependents_path"`
	// Dependents pins the host's own read of the objects that depend on the object to delete; without it the delete keeps the older,
	// weaker check of dependents_path (a list the caller's observed state carries).
	Dependents *dependentsDoc `json:"dependents,omitempty"`
	// AcceptedStatuses and RefusedStatuses are the answers the provider operation takes and refuses the delete with (its contract's semantics).
	AcceptedStatuses []int             `json:"accepted_statuses"`
	RefusedStatuses  []int             `json:"refused_statuses"`
	Adopted          map[string]string `json:"adopted"`
	IDField          string            `json:"id_field"`
	StateField       string            `json:"state_field"`
	TerminalStates   []string          `json:"terminal_states"`
	ProgressStates   []string          `json:"progress_states"`
}

// deleteConfig is what the start-up reads of the delete target document.
type deleteConfig struct {
	target *controlledwrite.DeleteTarget
	judge  controlledwrite.AbsenceJudge
	// requestJudge decides an UNCERTAIN delete from the host's record of the request, never from an absence.
	requestJudge controlledwrite.EvidenceJudge
	// adoptJudge decides an adoption from the host's own list read of the object under its logical name.
	adoptJudge controlledwrite.AdoptJudge
	// bindJudge decides which object a create made, from the host's own list read and the create's marker.
	bindJudge controlledwrite.BindJudge
	// dependentsJudge decides what the host's read of the dependents of an object shows, and dependents is the pinned read; both nil
	// when the delete target pins no dependents read.
	dependentsJudge controlledwrite.DependentsJudge
	dependents      *dependentsPins
	op              string
}

// loadDeleteConfig reads the optional delete target document. The absence judge shares the list read with the resolution judge, so it
// needs that judge's document too.
func loadDeleteConfig(src kindSource, jd *judgeDoc, scopes []string) (*deleteConfig, error) {
	p := strings.TrimSpace(src.get(controlledWriteDeleteTargetEnv))
	if p == "" {
		return nil, nil
	}
	if jd == nil {
		return nil, fmt.Errorf("%s needs %s: the absence of an object is read with the pinned list read", controlledWriteDeleteTargetEnv, controlledWriteJudgeEnv)
	}
	raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteDeleteTargetEnv, err)
	}
	var d deleteTargetDoc
	if err := decodeAllMembers(raw, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteDeleteTargetEnv, err)
	}
	if d.AbsenceOperation != jd.ReadOperation {
		return nil, fmt.Errorf("%s: absence_operation %q is not the pinned list read %q", controlledWriteDeleteTargetEnv, d.AbsenceOperation, jd.ReadOperation)
	}
	if len(d.Adopted) != 0 {
		return nil, fmt.Errorf("%s: adopted must be empty: an adopted binding is an ADOPTED entry of the ledger, not an operator table", controlledWriteDeleteTargetEnv)
	}
	cfg := &deleteConfig{op: d.Operation}
	cfg.target = &controlledwrite.DeleteTarget{Operation: d.Operation, Method: "DELETE", PathTemplate: d.PathTemplate, BindingDigest: d.BindingDigest, Effects: d.Effects,
		AbsenceOperation: d.AbsenceOperation, MinObservations: d.MinObservations, DependentsPath: d.DependentsPath,
		AcceptedStatuses: d.AcceptedStatuses, RefusedStatuses: d.RefusedStatuses}
	if d.Dependents != nil {
		if err := cfg.pinDependents(d.Dependents, scopes); err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteDeleteTargetEnv, err)
		}
		cfg.target.DependentsDigestPath = d.Dependents.DigestPath
	}
	cfg.judge = resolutionjudge.AbsenceJudge{
		Judge: resolutionjudge.Judge{Operation: jd.Operation, NameField: jd.NameField, CorrelationField: jd.CorrelationField, ReadOperation: jd.ReadOperation,
			ReadPath: jd.ReadPath, ScopeQueryKey: jd.ScopeQueryKey, NameQueryKey: jd.NameQueryKey, PagingHeader: jd.PagingHeader},
		IDField: d.IDField, StateField: d.StateField, TerminalStates: d.TerminalStates, ProgressStates: d.ProgressStates,
		Known: knownHostRead, RequestOf: hostRequestOf, SeqOf: hostSeqOf,
	}
	cfg.adoptJudge = resolutionjudge.AdoptJudge{
		Judge: resolutionjudge.Judge{Operation: jd.Operation, NameField: jd.NameField, CorrelationField: jd.CorrelationField, ReadOperation: jd.ReadOperation,
			ReadPath: jd.ReadPath, ScopeQueryKey: jd.ScopeQueryKey, NameQueryKey: jd.NameQueryKey, PagingHeader: jd.PagingHeader},
		IDField: d.IDField, Known: knownHostRead, Scopes: scopes,
	}
	cfg.bindJudge = resolutionjudge.BindJudge{
		Judge: resolutionjudge.Judge{Operation: jd.Operation, NameField: jd.NameField, CorrelationField: jd.CorrelationField, ReadOperation: jd.ReadOperation,
			ReadPath: jd.ReadPath, ScopeQueryKey: jd.ScopeQueryKey, NameQueryKey: jd.NameQueryKey, PagingHeader: jd.PagingHeader},
		IDField: d.IDField, Known: knownHostRead, Scopes: scopes,
	}
	cfg.requestJudge = resolutionjudge.DeleteRequestJudge{Operation: d.Operation, PathTemplate: d.PathTemplate, Placeholder: controlledwrite.ResourcePlaceholder,
		BindingDigest: d.BindingDigest, AcceptedStatuses: d.AcceptedStatuses, RefusedStatuses: d.RefusedStatuses, Known: knownHostWrite}
	return cfg, nil
}

// hostWriteRecord returns the host's own record of a write by its digest. With a retention directory it is the record the host KEPT, a
// member of its authenticated log with the authorization it was made under: it survives a restart, and what the host did not keep is not
// known. Without one it is the record in the engine's log in memory. It is a variable so that a test can stand in for the log; nothing
// else assigns it.
var hostWriteRecord = func(digest string) (hostsign.Record, bool) {
	if wf := controlledWriteFiles; wf != nil && wf.hostlog != nil {
		return wf.heldHostWrite(digest)
	}
	obs := controlledWriteObserver
	if obs == nil || obs.Engine == nil {
		return hostsign.Record{}, false
	}
	for _, r := range obs.Engine.Log().Records() {
		if d, err := hostsign.RecordDigest(r); err == nil && d == digest {
			return r, true
		}
	}
	return hostsign.Record{}, false
}

// knownHostWrite says whether the host itself made the request with this record digest.
func knownHostWrite(digest string) bool {
	_, ok := hostWriteRecord(digest)
	return ok
}

// hostRequestOf returns the digest of the host's own record of the write the Approval authorised: the record the host kept of it (or,
// without retention, the record in the engine's log) that carries the Approval's digest as its write link.
func hostRequestOf(approvalDigest string) (string, bool) {
	if wf := controlledWriteFiles; wf != nil && wf.hostlog != nil {
		return wf.writeRecordOf(approvalDigest)
	}
	obs := controlledWriteObserver
	if obs == nil || obs.Engine == nil {
		return "", false
	}
	found := ""
	for _, r := range obs.Engine.Log().Records() {
		if r.Intent.ApprovalDigest == nil || *r.Intent.ApprovalDigest != approvalDigest || r.Decision != "allowed" {
			continue
		}
		if found != "" {
			return "", false
		}
		d, err := hostsign.RecordDigest(r)
		if err != nil {
			return "", false
		}
		found = d
	}
	return found, found != ""
}

// hostSeqOf returns the position of a record the host kept (a write or a read) in the host's numbering, which continues across restarts.
func hostSeqOf(digest string) (int, bool) {
	if wf := controlledWriteFiles; wf != nil && wf.hostlog != nil {
		if r, ok := wf.heldHostWrite(digest); ok {
			return r.Seq, true
		}
		if r, ok := wf.heldRecord(digest, cabinet.EffectExternalRead); ok {
			return r.Seq, true
		}
		return 0, false
	}
	obs := controlledWriteObserver
	if obs == nil || obs.Engine == nil {
		return 0, false
	}
	for _, r := range obs.Engine.Log().Records() {
		if d, err := hostsign.RecordDigest(r); err == nil && d == digest {
			return r.Seq, true
		}
	}
	return 0, false
}

const (
	// deleteAttemptKind is the kind of the attempt record of a delete.
	deleteAttemptKind = "CICM5DeleteAttemptV0"
	// deleteAttemptPrefix names the attempt record directory of a delete.
	deleteAttemptPrefix = "delete-attempt-"
)

// deleteAttemptDoc is the attempt record of a delete.
type deleteAttemptDoc struct {
	Kind           string                  `json:"kind"`
	State          string                  `json:"state"`
	Reason         string                  `json:"reason"`
	ApprovalDigest string                  `json:"approval_digest"`
	DecisionDigest string                  `json:"decision_digest"`
	AuthorizedAt   string                  `json:"authorized_at"`
	Record         controlledwrite.Record  `json:"record"`
	Files          map[string]string       `json:"files"`
	Module         *cabinet.OperationGrant `json:"module,omitempty"`
}

// writeDeleteAttempt keeps the attempt record of a delete beside the packages. nil when no package directory is configured.
func (wf *writeFiles) writeDeleteAttempt(out *controlledwrite.Outcome, in controlledwrite.DeleteInput, grant *cabinet.OperationGrant) *attemptReport {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	if out == nil {
		return &attemptReport{Error: "the attempt is not complete"}
	}
	files := map[string][]byte{"decision.json": in.DecisionRaw, "approval.json": in.ApprovalRaw, "observed.json": in.ObservedRaw, "contract.json": wf.contract}
	if len(in.DependentsEvidence) > 0 {
		files[m5evidence.DependentsEvidenceFile] = in.DependentsEvidence
	}
	doc := deleteAttemptDoc{Kind: deleteAttemptKind, State: string(out.State), Reason: out.Reason, ApprovalDigest: out.Record.ApprovalDigest, DecisionDigest: out.Record.DecisionDigest,
		AuthorizedAt: wf.now().UTC().Format(time.RFC3339), Record: out.Record, Files: map[string]string{}, Module: grant}
	for n, b := range files {
		doc.Files[n] = fileDigest(b)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return &attemptReport{Error: err.Error()}
	}
	files["attempt.json"] = raw
	return wf.commitAttemptDir(filepath.Join(wf.packageDir, deleteAttemptPrefix+strings.TrimPrefix(out.Record.ApprovalDigest, "sha256:")), files, raw)
}

// loadDeleteAttempt reads the attempt record of the delete of an Approval and checks every file against the record's digests.
func (wf *writeFiles) loadDeleteAttempt(approvalDigest string) (*deleteAttemptDoc, map[string][]byte, error) {
	if wf == nil || wf.packageDir == "" {
		return nil, nil, fmt.Errorf("no package directory is configured")
	}
	if !digestFormRE.MatchString(approvalDigest) {
		return nil, nil, fmt.Errorf("approval_digest is not a digest")
	}
	dir := filepath.Join(wf.packageDir, deleteAttemptPrefix+strings.TrimPrefix(approvalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "attempt.json")) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return nil, nil, fmt.Errorf("no attempt record of a delete under this Approval: %w", err)
	}
	var doc deleteAttemptDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Kind != deleteAttemptKind {
		return nil, nil, fmt.Errorf("attempt.json is not a %s", deleteAttemptKind)
	}
	if doc.ApprovalDigest != approvalDigest || doc.Record.ApprovalDigest != approvalDigest {
		return nil, nil, fmt.Errorf("the attempt record is of another Approval")
	}
	files := map[string][]byte{}
	for n, d := range doc.Files {
		b, err := os.ReadFile(filepath.Join(dir, n)) // #nosec G304 -- a name the record lists, in the attempt directory
		if err != nil {
			return nil, nil, fmt.Errorf("the attempt's %s: %w", n, err)
		}
		if fileDigest(b) != d {
			return nil, nil, fmt.Errorf("the attempt's %s is not what the record digests", n)
		}
		files[n] = b
	}
	return &doc, files, nil
}

const (
	// deleteResolutionKind is the kind of the record of the resolution of an UNCERTAIN delete.
	deleteResolutionKind = "CICM5DeleteResolutionV0"
	// deleteResolutionPrefix names the directory of that record.
	deleteResolutionPrefix = "delete-resolution-"
)

// deleteResolutionDoc is the record of the resolution of an UNCERTAIN delete: what the Resolution mechanism decided and the files it rests on.
type deleteResolutionDoc struct {
	Kind           string            `json:"kind"`
	ApprovalDigest string            `json:"approval_digest"`
	Outcome        string            `json:"outcome"`
	RequestDigest  string            `json:"request_digest"`
	ResolvedAt     string            `json:"resolved_at"`
	Files          map[string]string `json:"files"`
}

// writeDeleteResolution keeps the resolution of an UNCERTAIN delete beside its attempt. Never over an existing record.
func (wf *writeFiles) writeDeleteResolution(rd *approval.ResolutionDecision, in controlledwrite.ResolveInput) error {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	reqDigest, err := resolutionjudge.DeleteRequestDigest(in.Evidence)
	if err != nil {
		return err
	}
	files := map[string][]byte{"resolution_decision.json": in.DecisionRaw, "resolution_approval.json": in.ApprovalRaw, "resolution_evidence.json": in.Evidence}
	doc := deleteResolutionDoc{Kind: deleteResolutionKind, ApprovalDigest: rd.UncertainApprovalDigest, Outcome: rd.Outcome, RequestDigest: reqDigest,
		ResolvedAt: wf.now().UTC().Format(time.RFC3339), Files: map[string]string{}}
	for n, b := range files {
		doc.Files[n] = fileDigest(b)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	files["resolution.json"] = raw
	if rep := wf.commitAttemptDir(filepath.Join(wf.packageDir, deleteResolutionPrefix+strings.TrimPrefix(rd.UncertainApprovalDigest, "sha256:")), files, raw); !rep.Written {
		return fmt.Errorf("%s", rep.Error)
	}
	return nil
}

// loadDeleteResolution reads the resolution record of a delete and checks every file against it; nil, nil, nil when there is none.
func (wf *writeFiles) loadDeleteResolution(approvalDigest string) (*deleteResolutionDoc, map[string][]byte, error) {
	if wf == nil || wf.packageDir == "" || !digestFormRE.MatchString(approvalDigest) {
		return nil, nil, nil
	}
	dir := filepath.Join(wf.packageDir, deleteResolutionPrefix+strings.TrimPrefix(approvalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "resolution.json")) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var doc deleteResolutionDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Kind != deleteResolutionKind || doc.ApprovalDigest != approvalDigest {
		return nil, nil, fmt.Errorf("resolution.json is not the record of a resolution of this delete")
	}
	files := map[string][]byte{}
	for n, d := range doc.Files {
		b, err := os.ReadFile(filepath.Join(dir, n)) // #nosec G304 -- a name the record lists, in the resolution directory
		if err != nil {
			return nil, nil, fmt.Errorf("the resolution's %s: %w", n, err)
		}
		if fileDigest(b) != d {
			return nil, nil, fmt.Errorf("the resolution's %s is not what the record digests", n)
		}
		files[n] = b
	}
	return &doc, files, nil
}

// acceptedDelete says whether the provider accepted the delete of an attempt, and by which statement: its own 2xx answer (REQUESTED), or
// an UNCERTAIN delete a resolution established as accepted on the host's record of the request. Absence is neither.
func (wf *writeFiles) acceptedDelete(att *deleteAttemptDoc) (*deleteResolutionDoc, map[string][]byte, bool) {
	if att.State == string(controlledwrite.StateRequested) {
		return nil, nil, true
	}
	if att.State != string(controlledwrite.StateUncertain) {
		return nil, nil, false
	}
	doc, files, err := wf.loadDeleteResolution(att.ApprovalDigest)
	if err != nil || doc == nil || doc.Outcome != "EFFECTED" {
		return nil, nil, false
	}
	return doc, files, true
}

// controlledWriteDeleteRequest is the wire form of POST /v1/controlled-write/delete.
type controlledWriteDeleteRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	ModuleID string          `json:"module_id"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	Observed json.RawMessage `json:"observed"`
	// DependentsEvidenceBase64 is the evidence of the host's own dependents read, as /dependents answered it; required when the delete
	// target pins the dependents read.
	DependentsEvidenceBase64 string `json:"dependents_evidence_base64"`
	// ModuleInput is the request of the module's delete operation; the module builds the proposal from it.
	ModuleInput json.RawMessage `json:"module_input"`
	// Request is not accepted: a request of the caller's own is refused rather than ignored.
	Request json.RawMessage `json:"request"`
}

// controlledWriteDeleteHandler handles POST /v1/controlled-write/delete: the delete of an object, through the same controller, ledger,
// sender and Approval verification as the other writes. The provider's acceptance answers state REQUESTED, never a completed write.
func (s *relayServer) controlledWriteDeleteHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteDeleteRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	dc := k.del
	if dc == nil {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: controlledwrite.CodeDeleteNotConfigured, Detail: "no delete target is pinned"}})
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, dc.op, cabinet.EffectExternalWrite)
	if !ok {
		return
	}
	if len(req.Request) != 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "REQUEST_NOT_ACCEPTED",
			Detail: "the request of a delete is built by the module: send module_input, not request"}})
		return
	}
	proposal, ok := proposeWrite(w, r.Context(), req.ModuleID, dc.op, req.ModuleInput)
	if !ok {
		return
	}
	var depEvidence []byte
	if req.DependentsEvidenceBase64 != "" {
		b, derr := base64.StdEncoding.Strict().DecodeString(req.DependentsEvidenceBase64)
		if derr != nil {
			writeError(w, http.StatusBadRequest, "invalid_field", "dependents_evidence_base64 is standard base64")
			return
		}
		depEvidence = b
	}
	in := controlledwrite.DeleteInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), ObservedRaw: bytes.Clone(req.Observed), DependentsEvidence: depEvidence, Module: *proposal}
	out, info, err := k.writer.ExecuteDelete(withWriteGrant(context.WithoutCancel(r.Context()), grant), in)
	if d, ok := err.(*controlledwrite.Denial); ok && out == nil {
		body := map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Realization: string(d.Realization), Detail: d.Detail}}
		if info != nil && info.Dependents != nil {
			body["dependents"] = info.Dependents // the refusal carries the evidence it follows from
		}
		writeJSONStatus(w, denialStatus(d), body)
		return
	}
	if out == nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the controlled write failed")
		return
	}
	status := http.StatusOK
	if out.State == controlledwrite.StateUncertain {
		status = http.StatusAccepted
	}
	resp := map[string]any{"state": out.State, "succeeded": out.Succeeded(), "conflict": out.Conflict, "reason": out.Reason, "record": out.Record, "module": grant, "delete": info}
	if d, ok := err.(*controlledwrite.Denial); ok {
		resp["error"] = controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}
		status = http.StatusInternalServerError
	}
	if rep := k.files.writeDeleteAttempt(out, in, grant); rep != nil {
		resp["attempt"] = rep
	}
	writeJSONStatus(w, status, resp)
}

// controlledWriteRequestEvidenceRequest is the wire form of POST /v1/controlled-write/request-evidence.
type controlledWriteRequestEvidenceRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ApprovalDigest names the write whose kept record is asked for.
	ApprovalDigest string `json:"approval_digest"`
}

// controlledWriteRequestEvidenceHandler handles POST /v1/controlled-write/request-evidence: the record the host kept of the write an
// Approval authorised (create, update or delete alike), read back from the host's durable, authenticated retention, with a restart in
// between if there was one. It makes nothing and sends nothing; it answers only what the host held, or that it holds nothing, and for the
// pinned delete it also hands the evidence document a resolution of an UNCERTAIN delete takes. The record is the host's claim of its
// own interaction, checked here against the authenticated log; the caller does not have to trust the answer, since the judge asks the
// log again.
func (s *relayServer) controlledWriteRequestEvidenceHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteRequestEvidenceRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf := k.files
	if wf == nil || wf.hostlog == nil {
		writeError(w, http.StatusServiceUnavailable, "retention_not_configured", "no host record log is configured: nothing is kept")
		return
	}
	if !digestFormRE.MatchString(req.ApprovalDigest) {
		writeError(w, http.StatusBadRequest, "invalid_field", "approval_digest is not a digest")
		return
	}
	digest, ok := wf.writeRecordOf(req.ApprovalDigest)
	if !ok {
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "NO_KEPT_RECORD",
			Detail: "the host holds no record of a write under this Approval: no evidence of what became of it"}})
		return
	}
	rec, _ := wf.heldHostWrite(digest)
	resp := map[string]any{"record_digest": digest, "record": rec}
	if ev, err := resolutionjudge.AssembleWriteRequest(rec); err == nil {
		resp["write_request_evidence_base64"] = base64.StdEncoding.EncodeToString(ev)
	}
	if dc := k.del; dc != nil && rec.Intent.Operation == dc.op {
		ev, err := resolutionjudge.AssembleDeleteRequest(rec)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
			return
		}
		resp["delete_request_evidence_base64"] = base64.StdEncoding.EncodeToString(ev)
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// controlledWriteAbsenceRequest is the wire form of POST /v1/controlled-write/absence.
type controlledWriteAbsenceRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose list operation the observation is.
	ModuleID string `json:"module_id"`
	// ApprovalDigest names the delete the observation is of.
	ApprovalDigest string `json:"approval_digest"`
	// Previous are the observations of the same delete made earlier, as this route answered them (base64).
	Previous []string `json:"previous"`
}

// controlledWriteAbsenceHandler handles POST /v1/controlled-write/absence: one more observation of an accepted delete, made by the host
// through the engine, bundled with the earlier ones into the evidence a closing takes. It answers the class of the new observation.
func (s *relayServer) controlledWriteAbsenceHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteAbsenceRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf, pins, obs, dc := k.files, k.pins, controlledWriteObserver, k.del
	if wf == nil || wf.packageDir == "" || pins == nil || obs == nil || dc == nil {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no engine, read pins, delete target or retention directory: nothing is read")
		return
	}
	att, files, err := wf.loadDeleteAttempt(req.ApprovalDigest)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: err.Error()}})
		return
	}
	if _, _, accepted := wf.acceptedDelete(att); !accepted {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "DELETE_NOT_REQUESTED",
			Detail: fmt.Sprintf("the delete is %s: only a delete the provider accepted has an absence to observe", att.State)}})
		return
	}
	dec, err := approval.ParseDeleteDecision(files["decision.json"])
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the attempt's Decision cannot be read")
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, pins.operation, cabinet.EffectExternalRead)
	if !ok {
		return
	}
	o, err := obs.Observe(r.Context(), hostsender.ObserveRequest{Operation: pins.operation, Path: pins.path,
		Query:      map[string]string{pins.scopeKey: dec.ScopeID, pins.nameKey: dec.LogicalTarget},
		ResourceID: dec.LogicalTarget, BindingDigest: pins.bindingDigest})
	if err != nil {
		code := "observation_failed"
		if he, ok := err.(*hostsender.Error); ok && he.Code != "" {
			code = he.Code
		}
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": controlledWriteError{Stage: "observation", Code: code, Detail: err.Error()}})
		return
	}
	if err := wf.keepObservation(o, grant); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "EVIDENCE_NOT_KEPT", Detail: err.Error()}})
		return
	}
	if o.HeadersDoc == nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "HEADERS_NOT_OBSERVED", Detail: "the read has no headers document: the listing is not shown to be whole"}})
		return
	}
	ev, err := resolutionjudge.Assemble(dec.ScopeID, dec.LogicalTarget, o.Record, o.HeadersDoc, o.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
		return
	}
	all := make([][]byte, 0, len(req.Previous)+1)
	for _, p := range req.Previous {
		b, err := base64.StdEncoding.Strict().DecodeString(p)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_field", "previous is a list of standard base64 observations")
			return
		}
		all = append(all, b)
	}
	all = append(all, ev)
	requestDigest, _ := hostRequestOf(req.ApprovalDigest)
	class, cerr := dc.judge.(resolutionjudge.AbsenceJudge).Classify(ev, dec.ScopeID, dec.LogicalTarget, dec.Target.ResourceID, requestDigest)
	bundle, err := resolutionjudge.AssembleAbsence(all...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
		return
	}
	resp := map[string]any{"class": class, "observation_base64": base64.StdEncoding.EncodeToString(ev), "evidence_base64": base64.StdEncoding.EncodeToString(bundle),
		"interaction_digest": o.Digest, "module": grant}
	if cerr != nil {
		resp["class_detail"] = cerr.Error()
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// controlledWriteCloseRequest is the wire form of POST /v1/controlled-write/close.
type controlledWriteCloseRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	// DeleteApprovalDigest names the delete that is closed; the host takes its Decision from the attempt it kept.
	DeleteApprovalDigest string `json:"delete_approval_digest"`
	// EvidenceBase64 is the absence evidence as /absence answered it.
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteCloseHandler handles POST /v1/controlled-write/close: the closing of an accepted delete. Nothing is sent. The ledger
// releases the logical target only when the closing Approval verifies and the judge finds the absence in the host's own evidence.
func (s *relayServer) controlledWriteCloseHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteCloseRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	wf := k.files
	att, files, err := wf.loadDeleteAttempt(req.DeleteApprovalDigest)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "close", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: err.Error()}})
		return
	}
	resolution, resFiles, accepted := wf.acceptedDelete(att)
	if !accepted {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "close", Code: "DELETE_NOT_REQUESTED", Detail: fmt.Sprintf("the delete is %s", att.State)}})
		return
	}
	ev, err := base64.StdEncoding.Strict().DecodeString(req.EvidenceBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_field", "evidence_base64 is standard base64")
		return
	}
	err = k.writer.Close(controlledwrite.CloseInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval),
		DeleteDecisionRaw: files["decision.json"], Evidence: ev})
	if d, ok := err.(*controlledwrite.Denial); ok {
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the closing failed")
		return
	}
	resp := map[string]any{"state": "RELEASED", "delete_approval_digest": req.DeleteApprovalDigest}
	if rep := wf.writeDeletePackage(att, files, resolution, resFiles, controlledwrite.CloseInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval)}, ev); rep != nil {
		resp["package"] = rep
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// writeDeletePackage writes the evidence package of a released delete from what the host kept: the attempt, the engine's record of the
// request and the authority of each observation. The release is final in the ledger whether or not this succeeds, and nothing here
// touches the ledger or the sender. nil without a package directory.
func (wf *writeFiles) writeDeletePackage(att *deleteAttemptDoc, files map[string][]byte, res *deleteResolutionDoc, resFiles map[string][]byte, cl controlledwrite.CloseInput, evidence []byte) *packageReport {
	if wf == nil || wf.packageDir == "" || wf.policy == nil {
		return nil
	}
	at, err := time.Parse(time.RFC3339, att.AuthorizedAt)
	if err != nil {
		return &packageReport{Error: "the attempt record has no authorization time"}
	}
	var reqRaw []byte
	var resolution *pkgwriter.DeleteResolution
	if res != nil {
		// the controller never saw the answer: the record of the request is the one the resolution's evidence carries, and it is held to
		// the host's own log
		ev := resFiles["resolution_evidence.json"]
		if dg, derr := resolutionjudge.DeleteRequestDigest(ev); derr != nil || dg != res.RequestDigest || !knownHostWrite(dg) {
			return &packageReport{Error: "the resolution's record of the request is not in the host's log"}
		}
		raw, derr := engineRecordJSON(res.RequestDigest)
		if derr != nil {
			return &packageReport{Error: derr.Error()}
		}
		reqRaw = raw
		rat, perr := time.Parse(time.RFC3339, res.ResolvedAt)
		if perr != nil {
			return &packageReport{Error: "the resolution record has no time"}
		}
		resolution = &pkgwriter.DeleteResolution{Decision: resFiles["resolution_decision.json"], Approval: resFiles["resolution_approval.json"], Evidence: ev, ResolvedAt: rat}
	} else {
		var rerr error
		if reqRaw, rerr = engineRecordJSON(att.Record.InteractionDigest); rerr != nil {
			return &packageReport{Error: rerr.Error()}
		}
	}
	obs, err := resolutionjudge.ObservationRecords(evidence)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	grants := map[string]json.RawMessage{}
	for _, o := range obs {
		dg, err := hostsign.RecordDigest(o)
		if err != nil {
			return &packageReport{Error: err.Error()}
		}
		az, err := os.ReadFile(authzFile(wf.packageDir, dg)) // #nosec G304 -- the operator's directory and a digest the host computed
		if err != nil {
			return &packageReport{Error: "no authorization is kept for an observation: " + err.Error()}
		}
		grants[dg] = az
	}
	authz, err := json.Marshal(grants)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	var dependents, dependentsAuthz []byte
	if dependents = files[m5evidence.DependentsEvidenceFile]; len(dependents) > 0 {
		rd, derr := resolutionjudge.DependentsInteractionDigest(dependents)
		if derr != nil {
			return &packageReport{Error: derr.Error()}
		}
		az, derr := os.ReadFile(authzFile(wf.packageDir, rd)) // #nosec G304 -- the operator's directory and a digest the host computed
		if derr != nil {
			return &packageReport{Error: "no authorization is kept for the dependents read: " + derr.Error()}
		}
		if dependentsAuthz, derr = json.Marshal(map[string]json.RawMessage{rd: az}); derr != nil {
			return &packageReport{Error: derr.Error()}
		}
	}
	state := controlledwrite.StateRequested
	if res != nil {
		state = controlledwrite.StateUncertain
	}
	out := &controlledwrite.Outcome{State: state, Record: att.Record}
	closedAt := wf.now()
	return wf.publishPackage(m5evidence.KindDelete, att.ApprovalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
		m.AuthorizedAt, m.SignedAt = at, at
		return pkgwriter.WriteDelete(dir, out, pkgwriter.Delete{
			Input:    controlledwrite.DeleteInput{DecisionRaw: files["decision.json"], ApprovalRaw: files["approval.json"], ObservedRaw: files["observed.json"]},
			Contract: files["contract.json"], RequestRecord: reqRaw, Absence: evidence, ReadAuthz: authz, Dependents: dependents, DependentsAuthz: dependentsAuthz, Close: cl, ClosedAt: closedAt.UTC(), Resolution: resolution,
		}, m, v)
	})
}

// engineRecordJSON returns the host's record with the digest, as JSON.
func engineRecordJSON(digest string) ([]byte, error) {
	r, ok := hostWriteRecord(digest)
	if !ok {
		return nil, fmt.Errorf("the host holds no record %s", digest)
	}
	return json.Marshal(r)
}

// deleteTargetOf hands the controller the delete target the document configured; nil without one.
func deleteTargetOf(c *deleteConfig) *controlledwrite.DeleteTarget {
	if c == nil {
		return nil
	}
	return c.target
}

// deleteJudgeOf hands the controller the judge of an uncertain delete the document configured; nil without one.
func deleteJudgeOf(c *deleteConfig) controlledwrite.EvidenceJudge {
	if c == nil {
		return nil
	}
	return c.requestJudge
}

// adoptJudgeOf hands the controller the judge of an adoption; nil without a delete target document.
func adoptJudgeOf(c *deleteConfig) controlledwrite.AdoptJudge {
	if c == nil {
		return nil
	}
	return c.adoptJudge
}

// externalAbsenceJudgeOf hands the controller the judge of an ending: the absence judge of the same delete target document, which shows an
// object gone from the host's own whole listings. nil without one.
func externalAbsenceJudgeOf(c *deleteConfig) controlledwrite.ExternalAbsenceJudge {
	if c == nil {
		return nil
	}
	j, _ := c.judge.(controlledwrite.ExternalAbsenceJudge)
	return j
}

// bindJudgeOf hands the controller the judge of a create's object the document configured; nil without one.
func bindJudgeOf(c *deleteConfig) controlledwrite.BindJudge {
	if c == nil {
		return nil
	}
	return c.bindJudge
}

// absenceJudgeOf hands the controller the judge of an absence the document configured; nil without one.
func absenceJudgeOf(c *deleteConfig) controlledwrite.AbsenceJudge {
	if c == nil {
		return nil
	}
	return c.judge
}
