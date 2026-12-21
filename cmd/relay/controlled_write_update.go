package main

import (
	"bytes"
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
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
)

// An update leaves two kinds of record. At the write the host keeps the UPDATE ATTEMPT: the Decision, the Approval, the desired state,
// the observed state the write was made against, the exact bytes it handed to the sender and its own record of the outcome, whether
// the write completed or its outcome is unknown. The attempt claims nothing about the provider's side. Only afterwards, when the state
// of the object after the write is presented, can the evidence package of the update be written: the verifier checks that the state
// after is the state the write was to produce. An update whose outcome is unknown has an attempt and no package; the ledger keeps
// blocking the object until a resolution is defined for updates (it is not yet).

// updateAttemptKind is the kind of the attempt record of an update.
const updateAttemptKind = "CICM5UpdateAttemptV0"

// updateAttemptPrefix names the attempt record directory of an update.
const updateAttemptPrefix = "update-attempt-"

// updateAttemptDoc is the attempt record of an update.
type updateAttemptDoc struct {
	Kind           string `json:"kind"`
	State          string `json:"state"`
	Reason         string `json:"reason"`
	ApprovalDigest string `json:"approval_digest"`
	DecisionDigest string `json:"decision_digest"`
	// AuthorizedAt is the instant the Approval was judged at, RFC 3339 UTC with whole seconds.
	AuthorizedAt string `json:"authorized_at"`
	// Record is the host's proof record of the write as the controller made it.
	Record controlledwrite.Record  `json:"record"`
	Files  map[string]string       `json:"files"`
	Module *cabinet.OperationGrant `json:"module,omitempty"`
}

// writeUpdateAttempt keeps the attempt record of an update beside the packages. nil when no package directory is configured.
func (wf *writeFiles) writeUpdateAttempt(out *controlledwrite.Outcome, in controlledwrite.Input, grant *cabinet.OperationGrant) *attemptReport {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	if out == nil || out.Sent == nil {
		return &attemptReport{Error: "the attempt is not complete: nothing was handed to the sender, or its bytes are unknown"}
	}
	files := map[string][]byte{"decision.json": in.DecisionRaw, "approval.json": in.ApprovalRaw, "scs.json": in.SCSRaw, "observed.json": in.ObservedRaw,
		"sent_body.bin": out.Sent, "contract.json": wf.contract}
	doc := updateAttemptDoc{Kind: updateAttemptKind, State: string(out.State), Reason: out.Reason, ApprovalDigest: out.Record.ApprovalDigest, DecisionDigest: out.Record.DecisionDigest,
		AuthorizedAt: wf.now().UTC().Format(time.RFC3339), Record: out.Record, Files: map[string]string{}, Module: grant}
	for n, b := range files {
		doc.Files[n] = fileDigest(b)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return &attemptReport{Error: err.Error()}
	}
	files["attempt.json"] = raw
	return wf.commitAttemptDir(filepath.Join(wf.packageDir, updateAttemptPrefix+strings.TrimPrefix(out.Record.ApprovalDigest, "sha256:")), files, raw)
}

// loadUpdateAttempt reads the attempt record of the update of an Approval and checks that every file is what the record digests.
func (wf *writeFiles) loadUpdateAttempt(approvalDigest string) (*updateAttemptDoc, map[string][]byte, error) {
	if wf == nil || wf.packageDir == "" {
		return nil, nil, fmt.Errorf("no package directory is configured")
	}
	dir := filepath.Join(wf.packageDir, updateAttemptPrefix+strings.TrimPrefix(approvalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "attempt.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("no attempt record of an update under this Approval: %w", err)
	}
	var doc updateAttemptDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Kind != updateAttemptKind {
		return nil, nil, fmt.Errorf("attempt.json is not a %s", updateAttemptKind)
	}
	if doc.ApprovalDigest != approvalDigest || doc.Record.ApprovalDigest != approvalDigest {
		return nil, nil, fmt.Errorf("the attempt record is of another Approval")
	}
	files := map[string][]byte{}
	for n, d := range doc.Files {
		b, err := os.ReadFile(filepath.Join(dir, n))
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

// controlledWriteUpdateEvidenceRequest is the wire form of POST /v1/controlled-write/update-evidence.
type controlledWriteUpdateEvidenceRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ApprovalDigest names the update the evidence is for.
	ApprovalDigest string `json:"approval_digest"`
	// ObservedAfter is the observed projection of the object after the write and ETagAfter its etag.
	ObservedAfter json.RawMessage `json:"observed_after"`
	ETagAfter     string          `json:"etag_after"`
}

// controlledWriteUpdateEvidenceHandler handles POST /v1/controlled-write/update-evidence: the evidence package of a COMPLETED update.
// The host holds the attempt; the caller presents the state after the write. The package is written only when the offline verifier
// accepts it, which includes that the state after is the state before changed exactly as the approved desired state says. An update
// whose outcome is unknown has no package.
func (s *relayServer) controlledWriteUpdateEvidenceHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteUpdateEvidenceRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf := k.files
	if wf == nil || wf.packageDir == "" || wf.policy == nil {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "PACKAGES_NOT_CONFIGURED", Detail: "no package directory and policy are configured"}})
		return
	}
	if req.ETagAfter == "" || len(req.ObservedAfter) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_field", "observed_after and etag_after are required")
		return
	}
	att, files, err := wf.loadUpdateAttempt(req.ApprovalDigest)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: err.Error()}})
		return
	}
	if att.State != string(controlledwrite.StateCompleted) {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "UPDATE_NOT_COMPLETED",
			Detail: fmt.Sprintf("the update is %s: an update whose outcome is unknown has an attempt and no package", att.State)}})
		return
	}
	if _, err := realizationrel.ParseObserved(req.ObservedAfter); err != nil {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "OBSERVED_AFTER_INVALID", Detail: err.Error()}})
		return
	}
	if code, detail := wf.requireHostReadAfter(att.ApprovalDigest, files["decision.json"], req.ObservedAfter, req.ETagAfter); code != "" {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: code, Detail: detail}})
		return
	}
	observation := func(etag string, observed json.RawMessage) ([]byte, error) {
		return json.Marshal(map[string]any{"kind": "CICObservationEvidenceV0", "etag": etag, "observed": observed})
	}
	o1, err := observation(att.Record.IfMatch, files["observed.json"])
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the observation could not be assembled")
		return
	}
	o2, err := observation(req.ETagAfter, bytes.Clone(req.ObservedAfter))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the observation could not be assembled")
		return
	}
	at, err := time.Parse(time.RFC3339, att.AuthorizedAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the attempt record has no authorization time")
		return
	}
	out := &controlledwrite.Outcome{State: controlledwrite.StateCompleted, Record: att.Record, Sent: files["sent_body.bin"]}
	rep := wf.publishPackage(m5evidence.KindUpdate, att.ApprovalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
		m.AuthorizedAt, m.SignedAt = at, at
		return pkgwriter.WriteUpdate(dir, out, pkgwriter.Update{Decision: files["decision.json"], Approval: files["approval.json"], SCS: files["scs.json"],
			Contract: files["contract.json"], Observe1: o1, Observe2: o2, Sent: files["sent_body.bin"]}, m, v)
	})
	if rep == nil || !rep.Written {
		detail := "no package was written"
		if rep != nil {
			detail = rep.Error
		}
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: "evidence", Code: "UPDATE_PACKAGE_NOT_WRITTEN", Detail: detail}, "package": rep})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"package": rep, "approval_digest": att.ApprovalDigest})
}

// requireHostReadAfter refuses a state after the write that the host did not itself read after the write: the state is the host's read of the
// object, of the object and binding the Decision names, at the revision given, kept in the host's record log after the record of the write.
// The caller's word that the object now looks as it was asked to is not a state after.
func (wf *writeFiles) requireHostReadAfter(approvalDigest string, decisionRaw []byte, observedAfter json.RawMessage, etagAfter string) (code, detail string) {
	dec, err := approval.ParseDecision(decisionRaw)
	if err != nil {
		return "OBSERVED_AFTER_NOT_HOST_READ", err.Error()
	}
	parsed, err := realizationrel.ParseObserved(observedAfter)
	if err != nil {
		return "OBSERVED_AFTER_INVALID", err.Error()
	}
	digest, err := realizationrel.ObservedDigest(parsed)
	if err != nil {
		return "OBSERVED_AFTER_INVALID", err.Error()
	}
	recs, err := wf.hostObservedFor(digest)
	if err != nil {
		return "OBSERVED_AFTER_NOT_HOST_READ", err.Error()
	}
	written, ok := wf.writeRecordOf(approvalDigest)
	if !ok || wf.hostlog == nil {
		return "OBSERVED_AFTER_NOT_HOST_READ", "the host kept no record of the write: nothing is known to have come after it"
	}
	at, member, err := wf.hostlog.Member(written)
	if err != nil || !member {
		return "OBSERVED_AFTER_NOT_HOST_READ", "the record of the write is not in the host's record log"
	}
	for _, rec := range recs {
		if rec.ResourceID != dec.Target.ResourceID || rec.BindingDigest != dec.Target.BindingDigest || rec.Revision != etagAfter || rec.ContractDigest != dec.MemberContractDigest {
			continue
		}
		read, member, err := wf.hostlog.Member(rec.InteractionDigest)
		if err == nil && member && read.Seq > at.Seq {
			return "", ""
		}
	}
	return "OBSERVED_AFTER_NOT_HOST_READ", "no read of the host after the write produced this state for this object, binding, revision and contract"
}
