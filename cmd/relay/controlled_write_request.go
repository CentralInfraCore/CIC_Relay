package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/strictjson"
)

// This file resolves an UNCERTAIN create or update from the host's own record of the request, through the same Resolution mechanism and
// the same durable retention as a delete (controlled_write_delete.go). Three claims stay three: the provider accepted the request, the
// operation completed, and the state after it is the state asked for. A resolution says the first (or its negative) and nothing more.

// controlledWriteRequestPinsEnv is the path of the document that pins what the provider's answers to a create and to an update mean. Without
// it an uncertain update cannot be resolved, and an uncertain create only as effected, on the marker.
const controlledWriteRequestPinsEnv = "CIC_CONTROLLED_WRITE_REQUEST_PINS"

// statusPinsDoc is the semantics of one operation's answers: the statuses that are an acceptance and those that are a refusal. Every other
// status decides nothing, whatever its class.
type statusPinsDoc struct {
	AcceptedStatuses []int `json:"accepted_statuses"`
	RefusedStatuses  []int `json:"refused_statuses"`
}

// requestPinsDoc is the wire form of the document.
type requestPinsDoc struct {
	Create statusPinsDoc `json:"create"`
	Update statusPinsDoc `json:"update"`
}

// requestJudges are the judges the document configured.
type requestJudges struct {
	create, update controlledwrite.EvidenceJudge
}

// controlledWriteRequestJudges are the judges of the loaded configuration; nil when no pins are configured.
var controlledWriteRequestJudges *requestJudges

// loadRequestJudges reads the pins document, when one is named, and builds the judges of the pinned create and update. The create target
// may be absent (then only the update is judged); the update target is always pinned.
func loadRequestJudges(ct *controlledwrite.CreateTarget, td targetDoc) (*requestJudges, error) {
	p := strings.TrimSpace(os.Getenv(controlledWriteRequestPinsEnv))
	if p == "" {
		return nil, nil
	}
	raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteRequestPinsEnv, err)
	}
	var d requestPinsDoc
	if err := decodeAllMembers(raw, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteRequestPinsEnv, err)
	}
	out := &requestJudges{}
	if ct != nil {
		if !controlledwrite.ValidStatusPins(d.Create.AcceptedStatuses, d.Create.RefusedStatuses) {
			return nil, fmt.Errorf("%s: the create's accepted and refused statuses must be non-empty, sorted, unique, in 100..599 and disjoint", controlledWriteRequestPinsEnv)
		}
		out.create = resolutionjudge.WriteRequestJudge{Creates: true, Operation: ct.Operation, BindingDigest: ct.BindingDigest, Method: ct.Method, Path: ct.Path,
			AcceptedStatuses: d.Create.AcceptedStatuses, RefusedStatuses: d.Create.RefusedStatuses, Known: knownHostWrite}
	}
	if !controlledwrite.ValidStatusPins(d.Update.AcceptedStatuses, d.Update.RefusedStatuses) {
		return nil, fmt.Errorf("%s: the update's accepted and refused statuses must be non-empty, sorted, unique, in 100..599 and disjoint", controlledWriteRequestPinsEnv)
	}
	out.update = resolutionjudge.WriteRequestJudge{Operation: td.Operation, BindingDigest: td.BindingDigest, Method: td.Method, PathTemplate: td.PathTemplate,
		Placeholder: controlledwrite.ResourcePlaceholder, AcceptedStatuses: d.Update.AcceptedStatuses, RefusedStatuses: d.Update.RefusedStatuses, Known: knownHostWrite}
	return out, nil
}

// createRequestJudgeOf and updateRequestJudgeOf hand the controller the judges the document configured; nil without one.
func createRequestJudgeOf(j *requestJudges) controlledwrite.EvidenceJudge {
	if j == nil {
		return nil
	}
	return j.create
}

// updateRequestJudgeOf is createRequestJudgeOf for the update.
func updateRequestJudgeOf(j *requestJudges) controlledwrite.EvidenceJudge {
	if j == nil {
		return nil
	}
	return j.update
}

// requestResolution says whether a resolution is of the kind this file handles: an uncertain update, or an uncertain create resolved as
// NOT_EFFECTED, with the judges configured. isUpdate tells which.
func requestResolution(rd *approval.ResolutionDecision) (handles, isUpdate bool) {
	j, wf := controlledWriteRequestJudges, controlledWriteFiles
	if j == nil || wf == nil {
		return false, false
	}
	switch {
	case wf.createOperation != "" && strings.HasPrefix(rd.Target, wf.createOperation+"|create@"):
		return j.create != nil && rd.Outcome == "NOT_EFFECTED", false
	case controlledWriteUpdateOperation != "" && strings.HasPrefix(rd.Target, controlledWriteUpdateOperation+"|"):
		return j.update != nil, true
	}
	return false, false
}

// writeResolutionKind and writeResolutionPrefix name the record of the resolution of an uncertain create or update.
const (
	// writeResolutionKind is the kind of that record.
	writeResolutionKind = "CICWriteResolutionRecordV0"
	// writeResolutionPrefix names the directory of that record.
	writeResolutionPrefix = "write-resolution-"
)

// writeResolutionDoc is the record of one such resolution: what the Resolution mechanism decided and the files it rests on.
type writeResolutionDoc struct {
	Kind           string            `json:"kind"`
	ApprovalDigest string            `json:"approval_digest"`
	Outcome        string            `json:"outcome"`
	RequestDigest  string            `json:"request_digest"`
	ResolvedAt     string            `json:"resolved_at"`
	Files          map[string]string `json:"files"`
}

// writeRequestResolution keeps the resolution of an UNCERTAIN create or update beside the retained records. Never over an existing record.
func (wf *writeFiles) writeRequestResolution(rd *approval.ResolutionDecision, in controlledwrite.ResolveInput) error {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	reqDigest, err := resolutionjudge.WriteRequestDigest(in.Evidence)
	if err != nil {
		return err
	}
	files := map[string][]byte{"resolution_decision.json": in.DecisionRaw, "resolution_approval.json": in.ApprovalRaw, "resolution_evidence.json": in.Evidence}
	doc := writeResolutionDoc{Kind: writeResolutionKind, ApprovalDigest: rd.UncertainApprovalDigest, Outcome: rd.Outcome, RequestDigest: reqDigest,
		ResolvedAt: wf.now().UTC().Format(time.RFC3339), Files: map[string]string{}}
	for n, b := range files {
		doc.Files[n] = fileDigest(b)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	files["resolution.json"] = raw
	if rep := wf.commitAttemptDir(filepath.Join(wf.packageDir, writeResolutionPrefix+strings.TrimPrefix(rd.UncertainApprovalDigest, "sha256:")), files, raw); !rep.Written {
		return fmt.Errorf("%s", rep.Error)
	}
	return nil
}

// resolveRequestHandler resolves an UNCERTAIN create (as not effected) or update (either way): what the provider answered to the request,
// by the host's own record of it. It states acceptance or refusal and nothing else. An accepted update leaves its object held in the
// ledger: that the update completed, and that the state after it is the one asked for, are two more statements with evidence of their own,
// not made here.
func (s *relayServer) resolveRequestHandler(w http.ResponseWriter, in controlledwrite.ResolveInput, rd *approval.ResolutionDecision, isUpdate bool) {
	wf := controlledWriteFiles
	if wf != nil && wf.packageDir != "" && !isUpdate {
		// the create's own attempt must be on hand and be the one this Decision names, before the judge or the ledger is touched
		if _, _, err := wf.loadAttempt(rd); err != nil {
			writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "resolution", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: err.Error()}})
			return
		}
	}
	if err := controlledWriter.Resolve(in); err != nil {
		if d, ok := err.(*controlledwrite.Denial); ok {
			writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Realization: string(d.Realization), Detail: d.Detail}})
			return
		}
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the resolution failed")
		return
	}
	resp := map[string]any{"resolved": true, "outcome": rd.Outcome, "approval_digest": rd.UncertainApprovalDigest}
	if isUpdate && rd.Outcome == "EFFECTED" {
		resp["held"] = true
		resp["held_detail"] = "the provider accepted the update; that it completed and that the state after it is the one asked for are not shown, and the object stays held"
	}
	if err := wf.writeRequestResolution(rd, in); err != nil {
		resp["resolution_record_error"] = err.Error()
	}
	writeJSONStatus(w, http.StatusOK, resp)
}
