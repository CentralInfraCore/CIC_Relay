// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"centralrelay/pkg/controlledwrite"
)

// endDirName is where the host keeps what ended a binding, one directory per ending, under the package directory.
const endDirName = "endings"

// controlledWriteEndRequest is the wire form of POST /v1/controlled-write/end-binding.
type controlledWriteEndRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	// EvidenceBase64 is the evidence of the absence: a read that listed the object and the later reads that show it gone, bundled (see
	// resolutionjudge.AssembleExternalAbsence). Every read in it must be one the host made itself (POST /v1/controlled-write/observe).
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteEndHandler handles POST /v1/controlled-write/end-binding: the ending of the binding of an object that was removed outside
// the relay. Nothing is sent to the provider, and it is not a delete. The ledger ends the binding only when the Approval verifies and is not one
// already used, the Decision names the binding the ledger holds, the evidence is the one the Decision names and the judge finds the object
// listed and later gone in it, and nothing is running, unresolved or open on the binding.
func (s *relayServer) controlledWriteEndHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteEndRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	if writeKinds == nil {
		writeError(w, http.StatusServiceUnavailable, "controlled_write_not_configured", "no controlled write is configured")
		return
	}
	ev, err := base64.StdEncoding.Strict().DecodeString(req.EvidenceBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_field", "evidence_base64 is standard base64")
		return
	}
	ref, err := k.writer.EndBinding(controlledwrite.EndInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), Evidence: ev})
	if d, ok := err.(*controlledwrite.Denial); ok {
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the ending failed")
		return
	}
	resp := map[string]any{"state": "ENDED", "approval_digest": ref.ApprovalDigest, "decision_digest": ref.DecisionDigest, "target": ref.Target}
	if dir, err := k.files.keepEnding(ref.ApprovalDigest, bytes.Clone(req.Decision), bytes.Clone(req.Approval), ev); err != nil {
		resp["retained_error"] = err.Error()
	} else if dir != "" {
		resp["retained"] = true
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// keepEnding keeps the Decision, the Approval and the evidence of an ending beside the host's own log, so that the ending can be shown again
// from what the host holds. The ledger is final whether or not this succeeds, and nothing here touches it. "" without a package directory.
func (wf *writeFiles) keepEnding(approvalDigest string, decision, approvalRaw, evidence []byte) (string, error) {
	if wf == nil || wf.packageDir == "" {
		return "", nil
	}
	dir := filepath.Join(wf.packageDir, endDirName, strings.TrimPrefix(approvalDigest, "sha256:"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for name, b := range map[string][]byte{"decision.json": decision, "approval.json": approvalRaw, "evidence.bin": evidence} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { // #nosec G304 -- the operator's directory and a digest the ledger accepted
			return "", err
		}
	}
	return dir, nil
}
