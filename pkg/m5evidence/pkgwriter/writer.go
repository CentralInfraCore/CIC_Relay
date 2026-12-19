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
	"centralrelay/pkg/m5evidence"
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
}

// Error codes of a refusal to write a package.
var (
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
	if files["record.json"], err = js(map[string]any{"kind": "CICM5ResolutionRecordV0", "approval_digest": apDigest, "decision_digest": decDigest,
		"authorized_at": timeText(m.AuthorizedAt), "bundle_version": cur.Version, "bundle_digest": cur.Digest, "revokes_digest": rev}); err != nil {
		return err
	}
	if files["manifest.json"], err = js(map[string]any{"format": m5evidence.ResolutionFormatID}); err != nil {
		return err
	}
	if err := common(files, m); err != nil {
		return err
	}
	if files["proof.json"], err = prove(files, [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}); err != nil {
		return err
	}
	return publish(dir, files, verify)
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
