// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// controlledWriteBindCreatedRequest is the wire form of POST /v1/controlled-write/bind-created.
type controlledWriteBindCreatedRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// CreateApprovalDigest is the Approval of the create whose object is bound: a create that was COMPLETED, or UNCERTAIN and resolved as effected.
	CreateApprovalDigest string `json:"create_approval_digest"`
	// EvidenceBase64 is the host's own list read that shows the object, as /observe answered it. The read may be of the name the object has now.
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteBindCreatedHandler handles POST /v1/controlled-write/bind-created: the provider identity of the object a create made. Nothing
// is sent and no Approval is asked: the identity is not authorised but shown, by the host's own whole list read in which exactly one element
// carries the create's marker; nothing the caller says names the object. The ledger records it once; a missing or uncertain identity leaves
// the create unbound, and the answer says so. The evidence package of the binding is written when a package directory is configured.
func (s *relayServer) controlledWriteBindCreatedHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteBindCreatedRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	// the kind is the one the host's own ledger says the create is of; a name the request adds must agree with it
	var ops []string
	if ref, found := controlledWriteLedger.CreateRef(req.CreateApprovalDigest); found {
		op, _, _ := strings.Cut(ref.Target, "|")
		ops = append(ops, op)
	}
	k, ok := kindForOps(w, req.Kind, ops...)
	if !ok {
		return
	}
	ev, err := base64.StdEncoding.Strict().DecodeString(req.EvidenceBase64)
	if err != nil || len(ev) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_field", "evidence_base64 is standard base64 of a document")
		return
	}
	led := controlledWriteLedger
	ref, found := led.CreateRef(req.CreateApprovalDigest)
	obj, err := k.writer.BindCreated(controlledwrite.BindInput{CreateApprovalDigest: req.CreateApprovalDigest, Evidence: ev})
	if d, ok := err.(*controlledwrite.Denial); ok {
		writeJSONStatus(w, denialStatus(d), map[string]any{"bound": false, "error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	if err != nil || !found {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the binding failed")
		return
	}
	resp := map[string]any{"bound": true, "object": obj, "approval_digest": ref.ApprovalDigest, "decision_digest": ref.DecisionDigest, "target": ref.Target}
	if rep := k.files.writeBindingPackage(ref.ApprovalDigest, ref.DecisionDigest, strings.TrimPrefix(obj, controlledwrite.ObjectKey("")), bytes.Clone(ev)); rep != nil {
		resp["package"] = rep
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// writeBindingPackage writes the evidence package of a binding from the create's retained attempt (its Decision and Approval), the host's own
// read and the authority that read was made under. The ledger is final whether or not this succeeds. nil without a package directory or policy.
func (wf *writeFiles) writeBindingPackage(approvalDigest, decisionDigest, resourceID string, evidence []byte) *packageReport {
	if wf == nil || wf.packageDir == "" || wf.policy == nil {
		return nil
	}
	rd, err := resolutionjudge.ReadInteractionDigest(evidence)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	az, err := os.ReadFile(authzFile(wf.packageDir, rd)) // #nosec G304 -- the operator's directory and a digest the host computed
	if err != nil {
		return &packageReport{Error: "no authorization is kept for the read: " + err.Error()}
	}
	grants, err := json.Marshal(map[string]json.RawMessage{rd: az})
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	dec, apr, at, err := wf.keptCreateDocuments(approvalDigest)
	if err != nil {
		return &packageReport{Error: "the create's documents are not kept: " + err.Error()}
	}
	return wf.publishPackage(m5evidence.KindBinding, approvalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
		m.AuthorizedAt = at
		return pkgwriter.WriteBinding(dir, pkgwriter.BindingPackage{Decision: dec, Approval: apr, Evidence: evidence,
			ReadAuthz: grants, ResourceID: resourceID}, m, v)
	})
}

// keptCreateDocuments returns the Decision and the Approval of a create and the time it was authorised at, from what the host kept of it: the
// package of a create that was COMPLETED, or the retained attempt of one that was UNCERTAIN.
func (wf *writeFiles) keptCreateDocuments(approvalDigest string) (decision, approvalRaw []byte, at time.Time, err error) {
	hex := strings.TrimPrefix(approvalDigest, "sha256:")
	read := func(dir, name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the operator's package directory, a digest the ledger holds and fixed names
	}
	for _, c := range []struct{ dir, record, key string }{
		{dirName(m5evidence.KindCreate, approvalDigest), "record.json", "authorized_at"},
		{attemptDirPrefix + hex, "attempt.json", "authorized_at"},
	} {
		dir := filepath.Join(wf.packageDir, c.dir)
		rec, rerr := read(dir, c.record)
		if rerr != nil {
			err = rerr
			continue
		}
		var m map[string]any
		if err = json.Unmarshal(rec, &m); err != nil {
			continue
		}
		text, _ := m[c.key].(string)
		if at, err = time.Parse(time.RFC3339, text); err != nil {
			continue
		}
		if decision, err = read(dir, "decision.json"); err != nil {
			continue
		}
		if approvalRaw, err = read(dir, "approval.json"); err != nil {
			continue
		}
		return decision, approvalRaw, at.UTC(), nil
	}
	return nil, nil, time.Time{}, err
}
