package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence/pkgwriter"
)

// An uncertain write has no write-evidence package: the outcome is unknown and nothing is proven of the provider's side. What the
// host does hold is the original attempt: the Decision, the Approval, the desired state, the exact bytes it handed to the sender and
// its own record of the attempt. That is kept beside the packages as an attempt record, so a later resolution can be tied to the
// attempt it resolves instead of resting on the ledger entry alone.

// attemptKind is the kind of the attempt record.
const attemptKind = "CICM5AttemptV0"

// attemptDirPrefix names the attempt record directory of an Approval.
const attemptDirPrefix = "attempt-"

// attemptDoc is the attempt record: the digests of the files kept beside it, and the host's own account of the attempt.
type attemptDoc struct {
	Kind           string `json:"kind"`
	ApprovalDigest string `json:"approval_digest"`
	DecisionDigest string `json:"decision_digest"`
	Reason         string `json:"reason"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	RequestBody    string `json:"request_body_sha256"`
	ScopeID        string `json:"scope_id"`
	LogicalTarget  string `json:"logical_target"`
	// SerializerID, ExpectedPRR and ActualPRR are the host's claims of the body derivation (the controller's own record of the attempt).
	SerializerID string `json:"serializer_id,omitempty"`
	ExpectedPRR  string `json:"expected_prr_digest,omitempty"`
	ActualPRR    string `json:"actual_prr_digest,omitempty"`
	// AuthorizedAt is the instant the Approval was judged at, RFC 3339 UTC with whole seconds.
	AuthorizedAt string            `json:"authorized_at"`
	Files        map[string]string `json:"files"`
	// Module is the authority the write was made under: the admitted module, its envelope and profile, and the operation.
	Module *cabinet.OperationGrant `json:"module,omitempty"`
}

// attemptReport is what the answer says about the attempt record.
type attemptReport struct {
	// Written is true when the record is kept at Path; Digest is the digest of attempt.json.
	Written bool   `json:"written"`
	Path    string `json:"path,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Error   string `json:"error,omitempty"`
}

// fileDigest is the sha256: digest of the bytes.
func fileDigest(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// writeAttempt keeps the attempt record of an uncertain create beside the packages. Like a package it is written beside and renamed,
// and never overwrites; unlike a package it claims nothing about the provider. nil when no package directory is configured.
func (wf *writeFiles) writeAttempt(out *controlledwrite.Outcome, in controlledwrite.CreateInput, info *controlledwrite.CreateInfo, absence []byte, grant *cabinet.OperationGrant) *attemptReport {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	if out == nil || info == nil || out.Sent == nil {
		return &attemptReport{Error: "the attempt is not complete: nothing was handed to the sender, or its bytes are unknown"}
	}
	files := map[string][]byte{"decision.json": in.DecisionRaw, "approval.json": in.ApprovalRaw, "scs.json": in.SCSRaw, "absence.json": absence, "sent_body.bin": out.Sent, "contract.json": wf.contract}
	doc := attemptDoc{AuthorizedAt: wf.now().UTC().Format(time.RFC3339), Kind: attemptKind, ApprovalDigest: out.Record.ApprovalDigest, DecisionDigest: out.Record.DecisionDigest, Reason: out.Reason, Method: out.Record.Method,
		Path: out.Record.Path, RequestBody: out.Record.RequestBodySHA256, SerializerID: out.Record.SerializerID, ExpectedPRR: out.Record.ExpectedPRRDigest, ActualPRR: out.Record.ActualPRRDigest, ScopeID: info.ScopeID, LogicalTarget: info.LogicalTarget, Files: map[string]string{}, Module: grant}
	for n, b := range files {
		doc.Files[n] = fileDigest(b)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return &attemptReport{Error: err.Error()}
	}
	files["attempt.json"] = raw
	return wf.commitAttemptDir(filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(out.Record.ApprovalDigest, "sha256:")), files, raw)
}

// commitAttemptDir writes the files of an attempt record beside the packages and renames them into place: never over an existing
// record, never half written. raw is attempt.json, whose digest the report carries.
func (wf *writeFiles) commitAttemptDir(final string, files map[string][]byte, raw []byte) *attemptReport {
	if err := os.MkdirAll(wf.packageDir, 0o700); err != nil {
		return &attemptReport{Error: err.Error()}
	}
	tmp, err := os.MkdirTemp(wf.packageDir, ".attempt-")
	if err != nil {
		return &attemptReport{Error: err.Error()}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(tmp, n), files[n], 0o600); err != nil {
			_ = os.RemoveAll(tmp)
			return &attemptReport{Error: err.Error()}
		}
	}
	if _, err := os.Lstat(final); err == nil {
		_ = os.RemoveAll(tmp)
		return &attemptReport{Error: "an attempt record of this Approval exists: it is never overwritten"}
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.RemoveAll(tmp)
		return &attemptReport{Error: err.Error()}
	}
	return &attemptReport{Written: true, Path: final, Digest: fileDigest(raw)}
}

// errNoAttempt is wrapped by every refusal of a resolution for want of the original attempt.
var errNoAttempt = errors.New("no attempt record binds this resolution to the original attempt")

// checkAttempt verifies that the attempt a resolution names is the one that was kept: the record exists, every file is what the
// record digests, it is of this very Approval and Decision, and the Approval and Decision files are the ones those digests name.
// It is required before the ledger is touched whenever a package directory is configured.
func (wf *writeFiles) checkAttempt(d *approval.ResolutionDecision) (string, error) {
	_, digest, err := wf.loadAttempt(d)
	return digest, err
}

// loadAttempt is checkAttempt that also returns the attempt as the format 1 resolution package carries it.
func (wf *writeFiles) loadAttempt(d *approval.ResolutionDecision) (*pkgwriter.Attempt, string, error) {
	dir := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(d.UncertainApprovalDigest, "sha256:"))
	raw, err := os.ReadFile(filepath.Join(dir, "attempt.json")) // #nosec G304 -- the operator's package directory plus a digest
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errNoAttempt, err)
	}
	var doc attemptDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Kind != attemptKind {
		return nil, "", fmt.Errorf("%w: attempt.json is not a %s", errNoAttempt, attemptKind)
	}
	if doc.ApprovalDigest != d.UncertainApprovalDigest || doc.DecisionDigest != d.UncertainDecisionDigest {
		return nil, "", fmt.Errorf("%w: the attempt is of another Approval or Decision", errNoAttempt)
	}
	for _, n := range []string{"decision.json", "approval.json", "scs.json", "absence.json", "sent_body.bin", "contract.json"} {
		b, err := os.ReadFile(filepath.Join(dir, n)) // #nosec G304 -- fixed names under the attempt directory
		if err != nil || fileDigest(b) != doc.Files[n] {
			return nil, "", fmt.Errorf("%w: %s is not what the attempt record digests", errNoAttempt, n)
		}
		if n == "sent_body.bin" && fileDigest(b) != doc.RequestBody {
			return nil, "", fmt.Errorf("%w: the sent bytes are not the request body the host recorded", errNoAttempt)
		}
	}
	dec, err := os.ReadFile(filepath.Join(dir, "decision.json")) // #nosec G304
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errNoAttempt, err)
	}
	cd, err := approval.ParseCreateDecision(dec)
	if err != nil {
		return nil, "", fmt.Errorf("%w: decision.json: %v", errNoAttempt, err)
	}
	if dg, err := cd.Digest(); err != nil || dg != d.UncertainDecisionDigest {
		return nil, "", fmt.Errorf("%w: decision.json is not the Decision the resolution names", errNoAttempt)
	}
	ap, err := os.ReadFile(filepath.Join(dir, "approval.json")) // #nosec G304
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errNoAttempt, err)
	}
	pa, err := approval.ParseApproval(ap)
	if err != nil {
		return nil, "", fmt.Errorf("%w: approval.json: %v", errNoAttempt, err)
	}
	if dg, err := pa.Payload.Digest(); err != nil || dg != d.UncertainApprovalDigest {
		return nil, "", fmt.Errorf("%w: approval.json is not the Approval the resolution names", errNoAttempt)
	}
	at, err := time.Parse(time.RFC3339, doc.AuthorizedAt)
	if err != nil || at.UTC().Format(time.RFC3339) != doc.AuthorizedAt {
		return nil, "", fmt.Errorf("%w: authorized_at is not an RFC 3339 UTC time with whole seconds", errNoAttempt)
	}
	if doc.Module == nil {
		return nil, "", fmt.Errorf("%w: the attempt names no module grant", errNoAttempt)
	}
	grant, err := json.Marshal(doc.Module)
	if err != nil {
		return nil, "", err
	}
	read := func(n string) []byte { b, _ := os.ReadFile(filepath.Join(dir, n)); return b } // #nosec G304 -- digested above
	return &pkgwriter.Attempt{Decision: dec, Approval: ap, SCS: read("scs.json"), Contract: read("contract.json"), Absence: read("absence.json"), Sent: read("sent_body.bin"),
		AuthorizedAt: at.UTC(), Reason: doc.Reason, Method: doc.Method, Path: doc.Path, Module: grant}, fileDigest(raw), nil
}
