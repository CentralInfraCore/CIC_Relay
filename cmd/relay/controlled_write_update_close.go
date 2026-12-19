package main

import (
	"bytes"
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
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// An update the provider accepted stays HELD in the ledger after its resolution: the resolution says the request was accepted, not that
// the update completed, nor what state the object is in. This file is the third statement. The host reads the object itself, after the
// request, through the pinned list read (/update-state), and a second Approval, for a closing Decision of its own, closes the update on
// that evidence (/update-close): the ledger then releases the object. Nothing here is sent to the provider but the pinned read.

// updateStateJudgeOf hands the controller the judge of the state after an accepted update; nil without one.
func updateStateJudgeOf(j *requestJudges) controlledwrite.UpdateStateJudge {
	if j == nil || j.state == nil {
		return nil
	}
	return j.state
}

// writeClosedKind is the kind of the package of an accepted update that was closed on the state after it.
const writeClosedKind = "write-closed"

// readWriteResolution returns the files and record the host kept of the resolution of an uncertain create or update.
func (wf *writeFiles) readWriteResolution(approvalDigest string) (*writeResolutionDoc, map[string][]byte, error) {
	if wf == nil || wf.packageDir == "" {
		return nil, nil, fmt.Errorf("no package directory is configured")
	}
	dir := filepath.Join(wf.packageDir, writeResolutionPrefix+strings.TrimPrefix(approvalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "resolution.json")) // #nosec G304 -- the operator's directory plus a digest
	if err != nil {
		return nil, nil, fmt.Errorf("no resolution record of this write: %w", err)
	}
	var doc writeResolutionDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Kind != writeResolutionKind || doc.ApprovalDigest != approvalDigest {
		return nil, nil, fmt.Errorf("resolution.json is not the resolution record of this write")
	}
	files := map[string][]byte{}
	for n, d := range doc.Files {
		b, err := os.ReadFile(filepath.Join(dir, n)) // #nosec G304 -- names the record itself digests
		if err != nil || fileDigest(b) != d {
			return nil, nil, fmt.Errorf("the resolution record's %s is not what it digests", n)
		}
		files[n] = b
	}
	return &doc, files, nil
}

// writeKept is what the host kept of one uncertain write: the files of its attempt and the host's claims of the body derivation.
type writeKept struct {
	files                                map[string][]byte
	authorizedAt                         time.Time
	serializerID, expectedPRR, actualPRR string
	method, path                         string
}

// keptCreate returns the retained attempt of an uncertain create.
func (wf *writeFiles) keptCreate(rd *approval.ResolutionDecision) (*writeKept, error) {
	if _, _, err := wf.loadAttempt(rd); err != nil {
		return nil, err
	}
	dir := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(rd.UncertainApprovalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "attempt.json")) // #nosec G304
	if err != nil {
		return nil, err
	}
	var doc attemptDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339, doc.AuthorizedAt)
	if err != nil {
		return nil, err
	}
	k := &writeKept{files: map[string][]byte{}, authorizedAt: at.UTC(), serializerID: doc.SerializerID, expectedPRR: doc.ExpectedPRR, actualPRR: doc.ActualPRR, method: doc.Method, path: doc.Path}
	for _, n := range []string{"decision.json", "approval.json", "scs.json", "absence.json", "sent_body.bin", "contract.json"} {
		if k.files[n], err = os.ReadFile(filepath.Join(dir, n)); err != nil { // #nosec G304 -- fixed names, digested by loadAttempt
			return nil, err
		}
	}
	if k.serializerID == "" || k.expectedPRR == "" || k.actualPRR == "" {
		return nil, fmt.Errorf("the create attempt carries no record of the body derivation")
	}
	return k, nil
}

// keptUpdate returns the retained attempt of an uncertain update.
func (wf *writeFiles) keptUpdate(approvalDigest string) (*writeKept, error) {
	doc, files, err := wf.loadUpdateAttempt(approvalDigest)
	if err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339, doc.AuthorizedAt)
	if err != nil {
		return nil, err
	}
	return &writeKept{files: files, authorizedAt: at.UTC(), serializerID: doc.Record.SerializerID, expectedPRR: doc.Record.ExpectedPRRDigest, actualPRR: doc.Record.ActualPRRDigest}, nil
}

// writeWriteResolutionPackage writes the evidence package of a resolved create or update (and, with a closing, of a closed update) from
// what the host kept: the attempt, the resolution, the host's own record of the request with its authority and, for a closing, the host's
// read of the state after it. The ledger is final whether or not this succeeds, and nothing here touches it or the sender. nil without a
// package directory or a policy.
func (wf *writeFiles) writeWriteResolutionPackage(rd *approval.ResolutionDecision, isUpdate bool, cl *updateClosing) *packageReport {
	if wf == nil || wf.packageDir == "" || wf.policy == nil {
		return nil
	}
	var k *writeKept
	var err error
	if isUpdate {
		k, err = wf.keptUpdate(rd.UncertainApprovalDigest)
	} else {
		k, err = wf.keptCreate(rd)
	}
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	res, resFiles, err := wf.readWriteResolution(rd.UncertainApprovalDigest)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	rat, err := time.Parse(time.RFC3339, res.ResolvedAt)
	if err != nil {
		return &packageReport{Error: "the resolution record has no time"}
	}
	if !knownHostWrite(res.RequestDigest) {
		return &packageReport{Error: "the resolution's record of the request is not in the host's log"}
	}
	reqRaw, err := engineRecordJSON(res.RequestDigest)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	reqAuthz, err := os.ReadFile(authzFile(wf.packageDir, res.RequestDigest)) // #nosec G304 -- the operator's directory and a digest the host computed
	if err != nil {
		return &packageReport{Error: "no authorization is kept for the request: " + err.Error()}
	}
	w := pkgwriter.WriteResolutionPackage{Creates: !isUpdate, Decision: k.files["decision.json"], Approval: k.files["approval.json"], SCS: k.files["scs.json"],
		Contract: k.files["contract.json"], Sent: k.files["sent_body.bin"], Observed: k.files["observed.json"], Absence: k.files["absence.json"],
		Method: k.method, Path: k.path, SerializerID: k.serializerID, ExpectedPRRDigest: k.expectedPRR, ActualPRRDigest: k.actualPRR, AuthorizedAt: k.authorizedAt, SignedAt: k.authorizedAt,
		RequestRecord: reqRaw, RequestAuthz: reqAuthz, ResolutionDecision: resFiles["resolution_decision.json"], ResolutionApproval: resFiles["resolution_approval.json"],
		ResolutionEvidence: resFiles["resolution_evidence.json"], ResolvedAt: rat.UTC()}
	kind := m5evidence.KindWriteResolution
	if cl != nil {
		sd, err := resolutionjudge.ReadInteractionDigest(cl.evidence)
		if err != nil {
			return &packageReport{Error: err.Error()}
		}
		az, err := os.ReadFile(authzFile(wf.packageDir, sd)) // #nosec G304
		if err != nil {
			return &packageReport{Error: "no authorization is kept for the state read: " + err.Error()}
		}
		grants, err := json.Marshal(map[string]json.RawMessage{sd: az})
		if err != nil {
			return &packageReport{Error: err.Error()}
		}
		w.Close = &pkgwriter.WriteClosing{Decision: cl.decision, Approval: cl.approval, State: cl.evidence, StateAuthz: grants, ClosedAt: wf.now().UTC()}
		kind = writeClosedKind
	}
	return wf.publishPackage(kind, rd.UncertainApprovalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
		m.AuthorizedAt, m.SignedAt = k.authorizedAt, k.authorizedAt
		return pkgwriter.WriteWriteResolution(dir, w, m, v)
	})
}

// updateClosing is the closing of an accepted update, as presented.
type updateClosing struct{ decision, approval, evidence []byte }

// controlledWriteUpdateStateRequest is the wire form of POST /v1/controlled-write/update-state.
type controlledWriteUpdateStateRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose list operation the read is.
	ModuleID string `json:"module_id"`
	// ApprovalDigest names the accepted update the read is of.
	ApprovalDigest string `json:"approval_digest"`
	// ScopeID and LogicalTarget are the query of the pinned list read: the scope and the logical name the object is listed under.
	ScopeID       string `json:"scope_id"`
	LogicalTarget string `json:"logical_target"`
}

// acceptedUpdateOf returns the attempt of an update whose resolution says the provider accepted the request, and that is still held.
func (wf *writeFiles) acceptedUpdateOf(approvalDigest string) (*approval.Decision, *writeKept, error) {
	res, _, err := wf.readWriteResolution(approvalDigest)
	if err != nil {
		return nil, nil, err
	}
	if res.Outcome != "EFFECTED" {
		return nil, nil, fmt.Errorf("the resolution of this update is %s: only an update the provider accepted has a state to show", res.Outcome)
	}
	k, err := wf.keptUpdate(approvalDigest)
	if err != nil {
		return nil, nil, err
	}
	d, err := approval.ParseDecision(k.files["decision.json"])
	if err != nil {
		return nil, nil, err
	}
	return d, k, nil
}

// controlledWriteUpdateStateHandler handles POST /v1/controlled-write/update-state: the host reads, through the pinned list read, the object
// of an accepted update, after the request, and answers the evidence a closing takes and what the judge finds in it. The read is kept like
// every read of the host; nothing is written to the ledger.
func (s *relayServer) controlledWriteUpdateStateHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteUpdateStateRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf, pins, obs, jd := k.files, k.pins, controlledWriteObserver, k.judges
	if wf == nil || wf.packageDir == "" || pins == nil || obs == nil || jd == nil || jd.state == nil {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no engine, read pins, update_state pins or retention directory: nothing is read")
		return
	}
	d, kept, err := wf.acceptedUpdateOf(req.ApprovalDigest)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "UPDATE_NOT_ACCEPTED", Detail: err.Error()}})
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, pins.operation, cabinet.EffectExternalRead)
	if !ok {
		return
	}
	o, err := obs.Observe(r.Context(), hostsender.ObserveRequest{Operation: pins.operation, Path: pins.path,
		Query:      map[string]string{pins.scopeKey: req.ScopeID, pins.nameKey: req.LogicalTarget},
		ResourceID: req.LogicalTarget, BindingDigest: pins.bindingDigest})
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
	ev, err := resolutionjudge.Assemble(req.ScopeID, req.LogicalTarget, o.Record, o.HeadersDoc, o.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
		return
	}
	scs, err := realizationrel.ParseSCS(kept.files["scs.json"])
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the attempt's change set cannot be read")
		return
	}
	resp := map[string]any{"evidence_base64": base64.StdEncoding.EncodeToString(ev), "interaction_digest": o.Digest, "module": grant, "shown": true}
	if jerr := jd.state.JudgeUpdateState(d, req.ApprovalDigest, scs, ev); jerr != nil {
		resp["shown"], resp["shown_detail"] = false, jerr.Error()
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// controlledWriteUpdateCloseRequest is the wire form of POST /v1/controlled-write/update-close.
type controlledWriteUpdateCloseRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	// UpdateApprovalDigest names the accepted update that is closed; the host takes its Decision and change set from the attempt it kept.
	UpdateApprovalDigest string `json:"update_approval_digest"`
	// EvidenceBase64 is the state evidence as /update-state answered it.
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteUpdateCloseHandler handles POST /v1/controlled-write/update-close: the closing of an accepted update. Nothing is sent. The
// ledger releases the object only when the closing Approval verifies, is not one already used, and the judge finds the state the update
// asked for in the host's own read made after the request.
func (s *relayServer) controlledWriteUpdateCloseHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteUpdateCloseRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	wf := k.files
	if wf == nil || wf.packageDir == "" {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no retention directory: an update cannot be closed")
		return
	}
	_, kept, err := wf.acceptedUpdateOf(req.UpdateApprovalDigest)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "close", Code: "UPDATE_NOT_ACCEPTED", Detail: err.Error()}})
		return
	}
	ev, err := base64.StdEncoding.Strict().DecodeString(req.EvidenceBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_field", "evidence_base64 is standard base64")
		return
	}
	err = k.writer.CloseUpdate(controlledwrite.CloseUpdateInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval),
		UpdateDecisionRaw: kept.files["decision.json"], SCSRaw: kept.files["scs.json"], Evidence: ev})
	if d, ok := err.(*controlledwrite.Denial); ok {
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the closing failed")
		return
	}
	resp := map[string]any{"state": "RELEASED", "update_approval_digest": req.UpdateApprovalDigest}
	rd := &approval.ResolutionDecision{UncertainApprovalDigest: req.UpdateApprovalDigest}
	if rep := wf.writeWriteResolutionPackage(rd, true, &updateClosing{decision: bytes.Clone(req.Decision), approval: bytes.Clone(req.Approval), evidence: ev}); rep != nil {
		resp["package"] = rep
	}
	writeJSONStatus(w, http.StatusOK, resp)
}
