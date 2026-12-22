// Package pkgwriter writes the evidence package of a write the controller made, at run time, in format 1 (the record names the
// host's interaction record of the send). It is the production counterpart of the verifier in pkg/m5evidence.
//
// A package is a copy of what the run already retained; writing it again from the same material gives the same bytes. Its failure
// therefore never calls for the write to be repeated, and cannot cause it: the Approval is consumed by the ledger before the send, a
// COMPLETED, UNCERTAIN or REFUSED entry is final, and nothing here touches the ledger, the sender or the controller. A package is
// published only whole: it is written beside its place, checked by the verifier when one is given, and renamed into place; a failure
// removes what was written and leaves no directory that could be taken for a package.
package pkgwriter

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// Bundle is one trust bundle of the admission history, as retained.
type Bundle struct {
	// Version and Digest identify the bundle; Bytes are its exact content.
	Version uint64
	Digest  string
	Bytes   []byte
}

// Material is what the operator's runtime holds beside one write: the ledger it ran against and the trust material that was current.
type Material struct {
	// LedgerDir holds approvals.ledger and approvals.highwater.
	LedgerDir string
	// History is the admission history, ascending; the last is the current bundle.
	History []Bundle
	// Keys maps a key id to its public key (SPKI DER).
	Keys map[string][]byte
	// Revoked is the revocation list of the current bundle.
	Revoked []string
	// AuthorizedAt is the instant the Approval was judged at; SignedAt the instant the request was signed.
	AuthorizedAt, SignedAt time.Time
}

// Update is the raw material of an update package, besides what the Outcome records.
type Update struct {
	Decision, Approval, SCS, Contract, Observe1, Observe2, Sent []byte
}

// Create is the raw material of a create package, besides what the Outcome records.
type Create struct {
	Input    controlledwrite.CreateInput
	Info     *controlledwrite.CreateInfo
	Contract []byte
	Absence  []byte
	Sent     []byte
}

// Resolution is the raw material of a resolution package.
type Resolution struct {
	Input controlledwrite.ResolveInput
	// Attempt is the original attempt the resolution closes and the authority of the observation it rests on. With it the package is
	// of format 1; without it, of format 0, which names the uncertain write by its digests only.
	Attempt *Attempt
}

// Attempt is the original attempt of an uncertain create, as the host kept it, and the grant the observation was made under.
type Attempt struct {
	// Decision, Approval, SCS, Contract, Absence and Sent are the exact bytes of the attempt.
	Decision, Approval, SCS, Contract, Absence, Sent []byte
	// AuthorizedAt is the instant the original Approval was judged at.
	AuthorizedAt time.Time
	// Reason is why the outcome was unknown; Method and Path are the request that was handed over.
	Reason, Method, Path string
	// Module is the module grant of the attempt (the admission's answer for the create), as JSON.
	Module json.RawMessage
	// ReadAuthz is the module grant of the observation, as the host kept it.
	ReadAuthz []byte
}

// Delete is the raw material of a delete package, besides what the Outcome of the delete records.
type Delete struct {
	// Input is the delete as it was made: the Decision, its Approval and the observed projection the Decision binds.
	Input controlledwrite.DeleteInput
	// Contract is the member contract; Etag the etag the observed state was read at (the Decision's).
	Contract []byte
	// RequestRecord is the host's interaction record of the DELETE, as JSON.
	RequestRecord []byte
	// Absence is the evidence of the absence and ReadAuthz the authority of each of its reads (interaction digest to module grant), as JSON.
	Absence, ReadAuthz []byte
	// Dependents is the host's own dependents read the delete rests on and DependentsAuthz the authority it was made under (interaction digest
	// to module grant), as JSON; both empty for a delete that pinned no such read.
	Dependents, DependentsAuthz []byte
	// Close is the closing that released the logical target and ClosedAt the instant its Approval was judged at.
	Close    controlledwrite.CloseInput
	ClosedAt time.Time
	// Resolution is set when the delete was UNCERTAIN and the provider's acceptance was established by a resolution on the host's record
	// of the request; the outcome is then the controller's UNCERTAIN one and the package rests on this resolution instead of an answer.
	Resolution *DeleteResolution
}

// DeleteResolution is the resolution of an UNCERTAIN delete as the package retains it.
type DeleteResolution struct {
	// Decision and Approval are the ResolutionDecision and its Approval; Evidence is the evidence of the request the Decision names.
	Decision, Approval, Evidence []byte
	// ResolvedAt is the instant the resolution's Approval was judged at.
	ResolvedAt time.Time
}

// Error codes of a refusal to write a package.
var (
	// ErrNotRequested: only a delete the provider accepted has a delete package, and only once its release is closed.
	ErrNotRequested = errors.New("pkgwriter: the outcome is not a delete the provider accepted")
	// ErrNotCompleted: only a completed write has a package of the update or create kind.
	ErrNotCompleted = errors.New("pkgwriter: the outcome is not a completed write")
	// ErrNoInteraction: the outcome does not name the host's interaction record, so a format 1 package cannot be written.
	ErrNoInteraction = errors.New("pkgwriter: the outcome names no interaction record of the send")
	// ErrNoDate: the host did not keep the provider's Date header, which the package must hold.
	ErrNoDate = errors.New("pkgwriter: the host kept no Date response header (allow it in the send policy)")
	// ErrBodyMismatch: the sent bytes are not those the outcome's request digest names.
	ErrBodyMismatch = errors.New("pkgwriter: the sent bytes do not match the outcome's request digest")
	// ErrExists: the package directory is already there; nothing is overwritten.
	ErrExists = errors.New("pkgwriter: the package directory exists")
	// ErrNotVerified: the finished package does not verify; it is not published.
	ErrNotVerified = errors.New("pkgwriter: the finished package does not verify")
)

// Verifier checks a finished package; it is the operator's verification under the operator's policy.
type Verifier func(fs.FS) m5evidence.Result

// hexSum is the sha256: digest of the bytes.
func hexSum(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// js encodes a value as the package's JSON.
func js(v any) ([]byte, error) { return json.Marshal(v) }

// common adds the trust material and the ledger, the files every package holds.
func common(files map[string][]byte, m Material) error {
	led, err := os.ReadFile(filepath.Join(m.LedgerDir, "approvals.ledger")) // #nosec G304 -- operator-supplied directory
	if err != nil {
		return err
	}
	hw, err := os.ReadFile(filepath.Join(m.LedgerDir, "approvals.highwater")) // #nosec G304 -- operator-supplied directory
	if err != nil {
		return err
	}
	files["ledger.log"], files["ledger.highwater"] = led, hw
	hist := []any{}
	for _, b := range m.History {
		hist = append(hist, map[string]any{"version": b.Version, "digest": b.Digest})
		files["bundles/"+strconv.FormatUint(b.Version, 10)+".json"] = b.Bytes
	}
	if files["history.json"], err = js(map[string]any{"admission_history": hist}); err != nil {
		return err
	}
	keys := map[string]string{}
	for id, spki := range m.Keys {
		keys[id] = base64.StdEncoding.EncodeToString(spki)
	}
	files["keys.json"], err = js(keys)
	return err
}

// revokesDigest is the digest of the revocation list the record claims.
func revokesDigest(revoked []string) (string, error) {
	list := append([]string{}, revoked...)
	sort.Strings(list)
	b, err := js(list)
	return hexSum(b), err
}

// prove builds proof.json over the named files, in order, as the verifier recomputes it.
func prove(files map[string][]byte, steps [][2]string) ([]byte, error) {
	link := "CICM5PROOFv0"
	list := []any{}
	for _, s := range steps {
		d := hexSum(files[s[1]])
		list = append(list, map[string]any{"step": s[0], "digest": d})
		link = hexSum([]byte(link + "\n" + s[0] + "\n" + d))
	}
	return js(map[string]any{"kind": "CICM5ProofV0", "steps": list, "head": link})
}

// current is the last bundle of the history, the one in force.
func current(m Material) (Bundle, error) {
	if len(m.History) == 0 {
		return Bundle{}, errors.New("pkgwriter: no trust bundle in the history")
	}
	return m.History[len(m.History)-1], nil
}

// executeResult is execute_result.json of an outcome; the provider's Date header must have been kept.
func executeResult(rec controlledwrite.Record) ([]byte, error) {
	if rec.ResponseDate == "" {
		return nil, ErrNoDate
	}
	return js(map[string]any{"kind": "CICM5ExecuteResultV0", "status": rec.Status, "etag": rec.ETag, "opc_request_id": rec.OpcRequestID, "date": rec.ResponseDate})
}

// timeText is an RFC 3339 UTC time with whole seconds, as the record holds it.
func timeText(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// WriteUpdate writes the package of a completed update to dir (which must not exist).
func WriteUpdate(dir string, out *controlledwrite.Outcome, u Update, m Material, verify Verifier) error {
	if out == nil || out.State != controlledwrite.StateCompleted {
		return ErrNotCompleted
	}
	rec := out.Record
	if rec.InteractionDigest == "" {
		return ErrNoInteraction
	}
	if hexSum(u.Sent) != rec.RequestBodySHA256 {
		return ErrBodyMismatch
	}
	files := map[string][]byte{"decision.json": u.Decision, "approval.json": u.Approval, "scs.json": u.SCS, "contract.json": u.Contract,
		"observe1.json": u.Observe1, "observe2.json": u.Observe2, "sent_body.bin": u.Sent}
	exec, err := executeResult(rec)
	if err != nil {
		return err
	}
	files["execute_result.json"] = exec
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	if files["record.json"], err = js(map[string]any{"kind": "CICM5RecordV0", "approval_digest": rec.ApprovalDigest, "decision_digest": rec.DecisionDigest,
		"authorized_at": timeText(m.AuthorizedAt), "bundle_version": rec.BundleVersion, "bundle_digest": rec.BundleDigest, "revokes_digest": rev,
		"member_contract_digest": rec.MemberContractDigest, "if_match": rec.IfMatch, "serializer_id": rec.SerializerID,
		"expected_prr_digest": rec.ExpectedPRRDigest, "actual_prr_digest": rec.ActualPRRDigest, "request_body_sha256": rec.RequestBodySHA256,
		"signed_at": timeText(m.SignedAt), "interaction_digest": rec.InteractionDigest}); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.FormatIDv1}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, [][2]string{{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
		{"record", "record.json"}, {"execute", "execute_result.json"}, {"observe2", "observe2.json"}}); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// WriteCreate writes the package of a completed create to dir (which must not exist).
func WriteCreate(dir string, out *controlledwrite.Outcome, c Create, m Material, verify Verifier) error {
	if out == nil || out.State != controlledwrite.StateCompleted || c.Info == nil {
		return ErrNotCompleted
	}
	rec := out.Record
	if rec.InteractionDigest == "" {
		return ErrNoInteraction
	}
	if hexSum(c.Sent) != rec.RequestBodySHA256 {
		return ErrBodyMismatch
	}
	files := map[string][]byte{"decision.json": c.Input.DecisionRaw, "approval.json": c.Input.ApprovalRaw, "scs.json": c.Input.SCSRaw,
		"contract.json": c.Contract, "absence.json": c.Absence, "sent_body.bin": c.Sent}
	exec, err := executeResult(rec)
	if err != nil {
		return err
	}
	files["execute_result.json"] = exec
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	if files["record.json"], err = js(map[string]any{"kind": "CICM5CreateRecordV0", "approval_digest": rec.ApprovalDigest, "decision_digest": rec.DecisionDigest,
		"authorized_at": timeText(m.AuthorizedAt), "bundle_version": rec.BundleVersion, "bundle_digest": rec.BundleDigest, "revokes_digest": rev,
		"member_contract_digest": rec.MemberContractDigest, "serializer_id": rec.SerializerID, "expected_prr_digest": rec.ExpectedPRRDigest,
		"actual_prr_digest": rec.ActualPRRDigest, "request_body_sha256": rec.RequestBodySHA256, "method": rec.Method, "path": rec.Path,
		"scope_id": c.Info.ScopeID, "logical_target": c.Info.LogicalTarget, "absence_digest": c.Info.AbsenceDigest,
		"signed_at": timeText(m.SignedAt), "interaction_digest": rec.InteractionDigest}); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.CreateFormatIDv1}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
		{"record", "record.json"}, {"execute", "execute_result.json"}}); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// WriteDelete writes the package of a delete the provider accepted and whose absence was closed, to dir (which must not exist).
func WriteDelete(dir string, out *controlledwrite.Outcome, d Delete, m Material, verify Verifier) error {
	resolved := d.Resolution != nil
	if out == nil || (resolved && out.State != controlledwrite.StateUncertain) || (!resolved && out.State != controlledwrite.StateRequested) {
		return ErrNotRequested
	}
	rec := out.Record
	if resolved {
		// the controller never saw the answer: the host's own record of the request is what carries it
		var hr hostsign.Record
		if err := json.Unmarshal(d.RequestRecord, &hr); err != nil {
			return err
		}
		dg, err := hostsign.RecordDigest(hr)
		if err != nil {
			return err
		}
		rec.InteractionDigest = dg
	}
	if rec.InteractionDigest == "" {
		return ErrNoInteraction
	}
	dec, err := approval.ParseDeleteDecision(d.Input.DecisionRaw)
	if err != nil {
		return err
	}
	capp, err := approval.ParseApproval(d.Close.ApprovalRaw)
	if err != nil {
		return err
	}
	closeApproval, err := capp.Payload.Digest()
	if err != nil {
		return err
	}
	cd, err := approval.ParseAbsenceClose(d.Close.DecisionRaw)
	if err != nil {
		return err
	}
	closeDecision, err := cd.Digest()
	if err != nil {
		return err
	}
	observe1, err := js(map[string]any{"kind": "CICObservationEvidenceV0", "etag": dec.ETag, "observed": json.RawMessage(d.Input.ObservedRaw)})
	if err != nil {
		return err
	}
	files := map[string][]byte{"decision.json": d.Input.DecisionRaw, "approval.json": d.Input.ApprovalRaw, "observe1.json": observe1, "contract.json": d.Contract,
		"request_record.json": d.RequestRecord, "absence.bin": d.Absence, "read_authz.json": d.ReadAuthz,
		"close_decision.json": d.Close.DecisionRaw, "close_approval.json": d.Close.ApprovalRaw}
	if !resolved {
		if files["execute_result.json"], err = executeResult(rec); err != nil {
			return err
		}
	}
	if len(d.Dependents) > 0 || len(d.DependentsAuthz) > 0 {
		files[m5evidence.DependentsEvidenceFile], files[m5evidence.DependentsAuthzFile] = d.Dependents, d.DependentsAuthz
	}
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	recMap := map[string]any{"kind": "CICM5DeleteRecordV0", "approval_digest": rec.ApprovalDigest, "decision_digest": rec.DecisionDigest,
		"authorized_at": timeText(m.AuthorizedAt), "bundle_version": rec.BundleVersion, "bundle_digest": rec.BundleDigest, "revokes_digest": rev,
		"member_contract_digest": rec.MemberContractDigest, "method": rec.Method, "path": rec.Path, "if_match": rec.IfMatch, "scope_id": dec.ScopeID,
		"logical_target": dec.LogicalTarget, "resource_id": dec.Target.ResourceID, "signed_at": timeText(m.SignedAt), "interaction_digest": rec.InteractionDigest,
		"close_approval_digest": closeApproval, "close_decision_digest": closeDecision, "closed_at": timeText(d.ClosedAt), "evidence_digest": hexSum(d.Absence)}
	steps := [][2]string{{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
		{"request_record", "request_record.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}, {"absence", "absence.bin"},
		{"read_authz", "read_authz.json"}, {"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"}}
	if resolved {
		rp, err := approval.ParseApproval(d.Resolution.Approval)
		if err != nil {
			return err
		}
		rpd, err := rp.Payload.Digest()
		if err != nil {
			return err
		}
		rd, err := approval.ParseResolutionDecision(d.Resolution.Decision)
		if err != nil {
			return err
		}
		rdd, err := rd.Digest()
		if err != nil {
			return err
		}
		files["resolution_decision.json"], files["resolution_approval.json"], files["resolution_evidence.json"] = d.Resolution.Decision, d.Resolution.Approval, d.Resolution.Evidence
		recMap["resolution_approval_digest"], recMap["resolution_decision_digest"], recMap["resolution_evidence_digest"] = rpd, rdd, hexSum(d.Resolution.Evidence)
		recMap["resolved_at"] = timeText(d.Resolution.ResolvedAt)
		steps = [][2]string{{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"request_record", "request_record.json"},
			{"record", "record.json"}, {"resolution_decision", "resolution_decision.json"}, {"resolution_approval", "resolution_approval.json"},
			{"resolution_evidence", "resolution_evidence.json"}, {"absence", "absence.bin"}, {"read_authz", "read_authz.json"},
			{"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"}}
	}
	if _, has := files[m5evidence.DependentsEvidenceFile]; has {
		steps = append(steps[:1:1], append([][2]string{{"dependents", m5evidence.DependentsEvidenceFile}, {"dependents_authz", m5evidence.DependentsAuthzFile}}, steps[1:]...)...)
	}
	if files["record.json"], err = js(recMap); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.DeleteFormatID}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, steps); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// WriteResolution writes the package of a resolution, which the controller accepted, to dir (which must not exist).
func WriteResolution(dir string, r Resolution, m Material, verify Verifier) error {
	cur, err := current(m)
	if err != nil {
		return err
	}
	ap, err := approval.ParseApproval(r.Input.ApprovalRaw)
	if err != nil {
		return err
	}
	apDigest, err := ap.Payload.Digest()
	if err != nil {
		return err
	}
	rd, err := approval.ParseResolutionDecision(r.Input.DecisionRaw)
	if err != nil {
		return err
	}
	decDigest, err := rd.Digest()
	if err != nil {
		return err
	}
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	files := map[string][]byte{"decision.json": r.Input.DecisionRaw, "approval.json": r.Input.ApprovalRaw, "evidence.bin": r.Input.Evidence}
	record := map[string]any{"kind": "CICM5ResolutionRecordV0", "approval_digest": apDigest, "decision_digest": decDigest,
		"authorized_at": timeText(m.AuthorizedAt), "bundle_version": cur.Version, "bundle_digest": cur.Digest, "revokes_digest": rev}
	format := m5evidence.ResolutionFormatID
	steps := [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}
	if a := r.Attempt; a != nil {
		if err := attemptFiles(files, record, a, r.Input.Evidence); err != nil {
			return err
		}
		format = m5evidence.ResolutionFormatIDv1
		steps = [][2]string{{"attempt", "attempt.json"}, {"original_decision", "original_decision.json"}, {"original_approval", "original_approval.json"},
			{"evidence", "evidence.bin"}, {"read_authz", "read_authz.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}
	}
	if files["record.json"], err = js(record); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": format}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, steps); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// attemptFiles adds the files of a format 1 resolution package and the three digests of its record.
func attemptFiles(files map[string][]byte, record map[string]any, a *Attempt, evidence []byte) error {
	cd, err := approval.ParseCreateDecision(a.Decision)
	if err != nil {
		return fmt.Errorf("pkgwriter: the original Decision: %w", err)
	}
	dd, err := cd.Digest()
	if err != nil {
		return err
	}
	ap, err := approval.ParseApproval(a.Approval)
	if err != nil {
		return fmt.Errorf("pkgwriter: the original Approval: %w", err)
	}
	ad, err := ap.Payload.Digest()
	if err != nil {
		return err
	}
	readDigest, err := resolutionjudge.ReadInteractionDigest(evidence)
	if err != nil {
		return fmt.Errorf("pkgwriter: the observation: %w", err)
	}
	var module any
	if err := json.Unmarshal(a.Module, &module); err != nil || module == nil {
		return errors.New("pkgwriter: the attempt names no module grant")
	}
	files["original_decision.json"], files["original_approval.json"], files["scs.json"] = a.Decision, a.Approval, a.SCS
	files["contract.json"], files["absence.json"], files["sent_body.bin"], files["read_authz.json"] = a.Contract, a.Absence, a.Sent, a.ReadAuthz
	if files["attempt.json"], err = js(map[string]any{"kind": "CICM5AttemptV1", "approval_digest": ad, "decision_digest": dd, "authorized_at": timeText(a.AuthorizedAt),
		"reason": a.Reason, "method": a.Method, "path": a.Path, "request_body_sha256": hexSum(a.Sent), "scope_id": cd.ScopeID, "logical_target": cd.LogicalTarget,
		"module": module}); err != nil {
		return err
	}
	record["attempt_digest"], record["read_interaction_digest"], record["read_authz_digest"] = hexSum(files["attempt.json"]), readDigest, hexSum(a.ReadAuthz)
	return nil
}

// publish writes the files beside dir, verifies them, and renames the directory into place.
func publish(dir string, files map[string][]byte, verify Verifier) (err error) {
	if _, statErr := os.Lstat(dir); statErr == nil {
		return ErrExists
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".pkg-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(tmp)
		}
	}()
	for name, b := range files {
		p := filepath.Join(tmp, filepath.FromSlash(name))
		if err = os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err = os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
	}
	if verify != nil {
		if res := verify(os.DirFS(tmp)); !res.Accepted {
			return fmt.Errorf("%w: %s: %s", ErrNotVerified, res.Code, res.Detail)
		}
	}
	return os.Rename(tmp, dir)
}

// WriteResolutionPackage is the raw material of a write-resolution package: a create or an update that was UNCERTAIN, the resolution that
// established the provider's answer from the host's own record of the request, and, for an accepted update, the closing.
type WriteResolutionPackage struct {
	// Creates marks a create; Update then holds the update's own material and Create the create's.
	Creates bool
	// Decision, Approval, SCS, Contract and Sent are the exact bytes of the write; Observed is the observed projection (update) the Decision
	// binds, Etag the etag it was read at, and Absence the absence evidence (create).
	Decision, Approval, SCS, Contract, Sent, Observed, Absence []byte
	Etag                                                       string
	// Method and Path are the request a create was handed over as.
	Method, Path string
	// SerializerID, ExpectedPRRDigest and ActualPRRDigest are the host's claims of the body derivation, from its record of the attempt.
	SerializerID, ExpectedPRRDigest, ActualPRRDigest string
	// AuthorizedAt is the instant the write's Approval was judged at, SignedAt the instant the request was signed.
	AuthorizedAt, SignedAt time.Time
	// RequestRecord is the host's interaction record of the request, RequestAuthz the authority it was made under, as JSON.
	RequestRecord, RequestAuthz []byte
	// ResolutionDecision, ResolutionApproval and ResolutionEvidence are the resolution; ResolvedAt the instant its Approval was judged at.
	ResolutionDecision, ResolutionApproval, ResolutionEvidence []byte
	ResolvedAt                                                 time.Time
	// Close, set only for an accepted update that was closed: the closing, the host's own read of the state after the request and the
	// authority of that read.
	Close *WriteClosing
}

// WriteClosing is the closing of an accepted update.
type WriteClosing struct {
	Decision, Approval, State, StateAuthz []byte
	ClosedAt                              time.Time
}

// WriteWriteResolution writes the package of a resolved create or update to dir (which must not exist) and verifies it before publishing.
func WriteWriteResolution(dir string, w WriteResolutionPackage, m Material, verify Verifier) error {
	cur, err := current(m)
	if err != nil {
		return err
	}
	var hr hostsign.Record
	if err := json.Unmarshal(w.RequestRecord, &hr); err != nil {
		return err
	}
	interaction, err := hostsign.RecordDigest(hr)
	if err != nil {
		return err
	}
	ap, err := approval.ParseApproval(w.Approval)
	if err != nil {
		return err
	}
	apDigest, err := ap.Payload.Digest()
	if err != nil {
		return err
	}
	rp, err := approval.ParseApproval(w.ResolutionApproval)
	if err != nil {
		return err
	}
	rpd, err := rp.Payload.Digest()
	if err != nil {
		return err
	}
	rd, err := approval.ParseResolutionDecision(w.ResolutionDecision)
	if err != nil {
		return err
	}
	rdd, err := rd.Digest()
	if err != nil {
		return err
	}
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	files := map[string][]byte{"decision.json": w.Decision, "approval.json": w.Approval, "scs.json": w.SCS, "contract.json": w.Contract, "sent_body.bin": w.Sent,
		"request_record.json": w.RequestRecord, "request_authz.json": w.RequestAuthz, "resolution_decision.json": w.ResolutionDecision,
		"resolution_approval.json": w.ResolutionApproval, "resolution_evidence.json": w.ResolutionEvidence}
	rec := map[string]any{"kind": "CICM5WriteResolutionRecordV0", "approval_digest": apDigest, "authorized_at": timeText(m.AuthorizedAt),
		"bundle_version": cur.Version, "bundle_digest": cur.Digest, "revokes_digest": rev, "signed_at": timeText(m.SignedAt), "interaction_digest": interaction,
		"request_authz_digest": hexSum(w.RequestAuthz), "resolution_approval_digest": rpd, "resolution_decision_digest": rdd,
		"resolution_evidence_digest": hexSum(w.ResolutionEvidence), "resolved_at": timeText(w.ResolvedAt), "request_body_sha256": hexSum(w.Sent)}
	var decDigest, contractDigest string
	if w.Creates {
		d, err := approval.ParseCreateDecision(w.Decision)
		if err != nil {
			return err
		}
		if decDigest, err = d.Digest(); err != nil {
			return err
		}
		contractDigest = d.MemberContractDigest
		files["absence.json"] = w.Absence
		rec["write"], rec["scope_id"], rec["logical_target"], rec["absence_digest"] = "create", d.ScopeID, d.LogicalTarget, d.AbsenceDigest
		rec["method"], rec["path"] = w.Method, w.Path
	} else {
		d, err := approval.ParseDecision(w.Decision)
		if err != nil {
			return err
		}
		if decDigest, err = d.Digest(); err != nil {
			return err
		}
		contractDigest = d.MemberContractDigest
		if files["observe1.json"], err = js(map[string]any{"kind": "CICObservationEvidenceV0", "etag": d.ETag, "observed": json.RawMessage(w.Observed)}); err != nil {
			return err
		}
		rec["write"], rec["if_match"] = "update", d.ETag
	}
	rec["decision_digest"], rec["member_contract_digest"] = decDigest, contractDigest
	rec["serializer_id"], rec["expected_prr_digest"], rec["actual_prr_digest"] = w.SerializerID, w.ExpectedPRRDigest, w.ActualPRRDigest
	if w.Close != nil {
		cp, err := approval.ParseApproval(w.Close.Approval)
		if err != nil {
			return err
		}
		cpd, err := cp.Payload.Digest()
		if err != nil {
			return err
		}
		cd, err := approval.ParseUpdateClose(w.Close.Decision)
		if err != nil {
			return err
		}
		cdd, err := cd.Digest()
		if err != nil {
			return err
		}
		sd, err := resolutionjudge.ReadInteractionDigest(w.Close.State)
		if err != nil {
			return err
		}
		files["close_decision.json"], files["close_approval.json"], files["state.bin"], files["state_authz.json"] = w.Close.Decision, w.Close.Approval, w.Close.State, w.Close.StateAuthz
		rec["close_approval_digest"], rec["close_decision_digest"], rec["close_evidence_digest"] = cpd, cdd, hexSum(w.Close.State)
		rec["closed_at"], rec["state_interaction_digest"], rec["state_authz_digest"] = timeText(w.Close.ClosedAt), sd, hexSum(w.Close.StateAuthz)
	}
	if files["record.json"], err = js(rec); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.WriteResolutionFormatID}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, m5evidence.WriteResolutionProof(w.Creates, w.Close != nil)); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// AdoptionPackage is the raw material of an adoption package: the authorised binding of an existing object to a logical target.
type AdoptionPackage struct {
	// Decision and Approval are the exact bytes of the AdoptDecision and its Approval.
	Decision, Approval []byte
	// Evidence is the host's own list read the Decision names, as /adopt-observe answered it; ReadAuthz the authority of that read as JSON,
	// keyed by the read's interaction digest.
	Evidence, ReadAuthz []byte
}

// WriteAdoption writes the package of an adoption to dir (which must not exist) and verifies it before publishing.
func WriteAdoption(dir string, a AdoptionPackage, m Material, verify Verifier) error {
	cur, err := current(m)
	if err != nil {
		return err
	}
	ap, err := approval.ParseApproval(a.Approval)
	if err != nil {
		return err
	}
	apDigest, err := ap.Payload.Digest()
	if err != nil {
		return err
	}
	d, err := approval.ParseAdopt(a.Decision)
	if err != nil {
		return err
	}
	decDigest, err := d.Digest()
	if err != nil {
		return err
	}
	rd, err := resolutionjudge.ReadInteractionDigest(a.Evidence)
	if err != nil {
		return err
	}
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	files := map[string][]byte{"decision.json": a.Decision, "approval.json": a.Approval, "adopt_evidence.bin": a.Evidence, "read_authz.json": a.ReadAuthz}
	rec := map[string]any{"kind": "CICM5AdoptionRecordV0", "approval_digest": apDigest, "decision_digest": decDigest, "authorized_at": timeText(m.AuthorizedAt),
		"bundle_version": cur.Version, "bundle_digest": cur.Digest, "revokes_digest": rev, "operation": d.Operation, "binding_digest": d.BindingDigest,
		"scope_id": d.ScopeID, "logical_target": d.LogicalTarget, "resource_id": d.ResourceID, "evidence_digest": hexSum(a.Evidence),
		"read_interaction_digest": rd, "read_authz_digest": hexSum(a.ReadAuthz)}
	if files["record.json"], err = js(rec); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.AdoptionFormatID}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, m5evidence.AdoptionProof()); err != nil {
		return err
	}
	return publish(dir, files, verify)
}

// BindingPackage is the raw material of a binding package: the identity of the object a create made.
type BindingPackage struct {
	// Decision and Approval are the exact bytes of the create's CreateDecision and its Approval.
	Decision, Approval []byte
	// Evidence is the host's own list read that shows the object, as the observe route answered it; ReadAuthz the authority of that read as
	// JSON, keyed by the read's interaction digest.
	Evidence, ReadAuthz []byte
	// ResourceID is the object the judge found in the evidence.
	ResourceID string
}

// WriteBinding writes the package of a binding to dir (which must not exist) and verifies it before publishing. m.AuthorizedAt is the time the
// create's Approval was verified at (the create's own), not the time of the binding.
func WriteBinding(dir string, b BindingPackage, m Material, verify Verifier) error {
	cur, err := current(m)
	if err != nil {
		return err
	}
	ap, err := approval.ParseApproval(b.Approval)
	if err != nil {
		return err
	}
	apDigest, err := ap.Payload.Digest()
	if err != nil {
		return err
	}
	d, err := approval.ParseCreateDecision(b.Decision)
	if err != nil {
		return err
	}
	decDigest, err := d.Digest()
	if err != nil {
		return err
	}
	rd, err := resolutionjudge.ReadInteractionDigest(b.Evidence)
	if err != nil {
		return err
	}
	rev, err := revokesDigest(m.Revoked)
	if err != nil {
		return err
	}
	files := map[string][]byte{"decision.json": b.Decision, "approval.json": b.Approval, "bind_evidence.bin": b.Evidence, "read_authz.json": b.ReadAuthz}
	rec := map[string]any{"kind": "CICM5BindingRecordV0", "approval_digest": apDigest, "decision_digest": decDigest, "authorized_at": timeText(m.AuthorizedAt),
		"bundle_version": cur.Version, "bundle_digest": cur.Digest, "revokes_digest": rev, "operation": d.Operation, "binding_digest": d.BindingDigest,
		"scope_id": d.ScopeID, "logical_target": d.LogicalTarget, "resource_id": b.ResourceID, "evidence_digest": hexSum(b.Evidence),
		"read_interaction_digest": rd, "read_authz_digest": hexSum(b.ReadAuthz)}
	if files["record.json"], err = js(rec); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.BindingFormatID}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, m5evidence.BindingProof()); err != nil {
		return err
	}
	return publish(dir, files, verify)
}
