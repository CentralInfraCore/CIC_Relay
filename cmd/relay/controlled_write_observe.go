package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// The observation of the present state of a scope, for the resolution of an uncertain create. It is not an observer of its own: the
// read goes through the same engine as every send (hostsender.Observe), under the operator's policy, retention and realization, and
// what it leaves is what the engine kept. This file only keeps that durably and hands the evidence to the caller.

// hostLogDir is the directory, under the package directory, of the host's authenticated record log: the chain, its head, and beside
// them the record and the authorization of every entry.
const hostLogDir = "host-log"

// observeDirName is where the objects of observations are kept (the engine's retention, content-addressed).
const observeDirName = "observation-objects"

// readPins are the operator's pins of the list read: the same members the judge checks, plus the binding the policy needs.
type readPins struct {
	operation, path, scopeKey, nameKey, bindingDigest string
}

// controlledWriteObserver is the controlled write's sender, kept to observe through; nil without a production sender.
var controlledWriteObserver *hostsender.Sender

// recordFile and authzFile are the files of an entry, named by the hex of the record digest.
func recordFile(dir, digest string) string {
	return filepath.Join(dir, hostLogDir, strings.TrimPrefix(digest, "sha256:")+".record.json")
}

// authzFile is the file of the authorization an entry was read under.
func authzFile(dir, digest string) string {
	return filepath.Join(dir, hostLogDir, strings.TrimPrefix(digest, "sha256:")+".authz.json")
}

// heldRecord returns the host's own record with the digest, if, and only if, it was kept by the host: the record is a member of the host's
// authenticated log (a chain that does not verify decides nothing), the record kept beside the entry is the bytes that digest, and the
// authorization kept beside it is the one the entry authenticates and carries the wanted effect for the very operation the record names.
// A digest that merely names a file, or a file that merely hashes to its name, is not enough. The same test serves reads and writes.
func (wf *writeFiles) heldRecord(digest, effect string) (hostsign.Record, bool) {
	if wf == nil || wf.hostlog == nil || !strings.HasPrefix(digest, "sha256:") || strings.ContainsAny(digest, "/\\.") {
		return hostsign.Record{}, false
	}
	e, ok, err := wf.hostlog.Member(digest)
	if err != nil || !ok {
		return hostsign.Record{}, false
	}
	raw, err := os.ReadFile(recordFile(wf.packageDir, digest)) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return hostsign.Record{}, false
	}
	var r hostsign.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return hostsign.Record{}, false
	}
	if d, err := hostsign.RecordDigest(r); err != nil || d != digest {
		return hostsign.Record{}, false
	}
	az, err := os.ReadFile(authzFile(wf.packageDir, digest)) // #nosec G304
	if err != nil || fileDigest(az) != e.Authz {
		return hostsign.Record{}, false
	}
	var g cabinet.OperationGrant
	if err := json.Unmarshal(az, &g); err != nil {
		return hostsign.Record{}, false
	}
	if g.Effect != effect || g.Operation == "" || g.Operation != r.Intent.Operation {
		return hostsign.Record{}, false
	}
	return r, true
}

// heldHostRead says whether the host itself made the read that has this record digest, for an authorised observation.
func (wf *writeFiles) heldHostRead(digest string) bool {
	_, ok := wf.heldRecord(digest, cabinet.EffectExternalRead)
	return ok
}

// heldHostWrite returns the host's own record of a write that reached the transport, kept durably under an authorised write.
func (wf *writeFiles) heldHostWrite(digest string) (hostsign.Record, bool) {
	return wf.heldRecord(digest, cabinet.EffectExternalWrite)
}

// writeIndexFile names the file that says which record the host kept of the write an Approval authorised.
func writeIndexFile(dir, approvalDigest string) string {
	return filepath.Join(dir, hostLogDir, strings.TrimPrefix(approvalDigest, "sha256:")+".write")
}

// writeRecordOf returns the digest of the record the host kept of the write the Approval authorised, if the host kept exactly one and it is
// held (a member of the log, with its authorization).
func (wf *writeFiles) writeRecordOf(approvalDigest string) (string, bool) {
	if wf == nil || wf.hostlog == nil || !digestFormRE.MatchString(approvalDigest) {
		return "", false
	}
	raw, err := os.ReadFile(writeIndexFile(wf.packageDir, approvalDigest)) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return "", false
	}
	digest := strings.TrimSpace(string(raw))
	r, ok := wf.heldHostWrite(digest)
	if !ok || r.Intent.ApprovalDigest == nil || *r.Intent.ApprovalDigest != approvalDigest {
		return "", false
	}
	return digest, true
}

// keepObservation keeps the engine's retained objects in the content-addressed store, and the host's record and the authorization it
// was read under beside the authenticated log, then appends the entry. The files come first: an entry is never written for a record
// that is not kept.
func (wf *writeFiles) keepObservation(o *hostsender.Observation, grant *cabinet.OperationGrant) error {
	store, err := evidencestore.Open(filepath.Join(wf.packageDir, observeDirName))
	if err != nil {
		return err
	}
	for _, ob := range o.Objects {
		if _, err := store.Put(ob); err != nil {
			return err
		}
	}
	return wf.keepRecord(o.Record, o.Digest, grant)
}

// keepRecord keeps the host's record of one interaction and the authorization it was made under beside the authenticated log, then
// appends the entry. The files come first: an entry is never written for a record that is not kept. It is the one mechanism for the
// host's reads and for its creates, updates and deletes, and it keeps a record exactly once.
func (wf *writeFiles) keepRecord(rec hostsign.Record, digest string, grant *cabinet.OperationGrant) error {
	if wf == nil || wf.hostlog == nil {
		return errors.New("no host record log is configured")
	}
	if grant == nil {
		return errors.New("a record is kept only with the authorization it was made under")
	}
	if d, err := hostsign.RecordDigest(rec); err != nil || d != digest {
		return errors.New("the record is not the one the digest names")
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	az, err := json.Marshal(grant)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(wf.packageDir, hostLogDir), 0o700); err != nil {
		return err
	}
	for p, b := range map[string][]byte{recordFile(wf.packageDir, digest): raw, authzFile(wf.packageDir, digest): az} {
		if err := writeFileDurably(p, b); err != nil {
			return err
		}
	}
	if _, member, err := wf.hostlog.Member(digest); err != nil {
		return err
	} else if member {
		return nil
	}
	_, err = wf.hostlog.Append(digest, fileDigest(az))
	return err
}

// writeGrantKey is the context key of the authorization a write is made under.
type writeGrantKey struct{}

// withWriteGrant returns a context that carries the grant the module's write operation was authorised under: the sender keeps it beside
// the record of the write. Only the routes set it, after the cabinet answered.
func withWriteGrant(ctx context.Context, g *cabinet.OperationGrant) context.Context {
	return context.WithValue(ctx, writeGrantKey{}, g)
}

// keepWrite is the sender's Keep: it keeps the record of a write that reached the transport, durably, and indexes it by the Approval
// that authorised it. It fails when nothing is configured to keep it to, so a write whose record cannot be kept is UNCERTAIN, not claimed.
func keepWrite(ctx context.Context, rec hostsign.Record) error {
	wf := controlledWriteFiles
	if wf == nil || wf.hostlog == nil {
		return nil // no retention is configured: nothing is promised
	}
	g, _ := ctx.Value(writeGrantKey{}).(*cabinet.OperationGrant)
	digest, err := hostsign.RecordDigest(rec)
	if err != nil {
		return err
	}
	if rec.Intent.ApprovalDigest == nil || !digestFormRE.MatchString(*rec.Intent.ApprovalDigest) {
		return errors.New("the record of a write carries no write link")
	}
	if err := wf.keepRecord(rec, digest, g); err != nil {
		return err
	}
	return writeFileDurably(writeIndexFile(wf.packageDir, *rec.Intent.ApprovalDigest), []byte(digest))
}

// durableNextSeq is the position the host's next interaction takes: above every record it kept before, so that the position says which
// came first across a restart. 0 when nothing was kept.
func durableNextSeq(dir string) int {
	if dir == "" {
		return 0
	}
	files, err := filepath.Glob(filepath.Join(dir, hostLogDir, "*.record.json"))
	if err != nil {
		return 0
	}
	next := 0
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- a file of the operator's own directory
		if err != nil {
			continue
		}
		var r hostsign.Record
		if json.Unmarshal(raw, &r) == nil && r.Seq+1 > next {
			next = r.Seq + 1
		}
	}
	return next
}

// writeFileDurably writes the file beside and renames it; the same bytes written again are no change, other bytes are refused.
func writeFileDurably(p string, b []byte) error {
	if have, err := os.ReadFile(p); err == nil { // #nosec G304 -- a path the host built
		if bytes.Equal(have, b) {
			return nil
		}
		return fmt.Errorf("%s exists with other content", filepath.Base(p))
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".w-")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// controlledWriteObserveRequest is the wire form of POST /v1/controlled-write/observe.
type controlledWriteObserveRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose list operation this observation is.
	ModuleID      string `json:"module_id"`
	ScopeID       string `json:"scope_id"`
	LogicalTarget string `json:"logical_target"`
}

// controlledWriteObserveHandler handles POST /v1/controlled-write/observe: it reads the present state of one scope for one logical name
// through the engine and answers the evidence a resolution takes. The read is kept durably before it is answered; without the
// retention directory nothing is read.
func (s *relayServer) controlledWriteObserveHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteObserveRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf, pins, obs := k.files, k.pins, controlledWriteObserver
	if wf == nil || wf.packageDir == "" || pins == nil || obs == nil {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no engine, read pins or retention directory: nothing is read")
		return
	}
	if req.ScopeID == "" || req.LogicalTarget == "" || strings.ContainsAny(req.ScopeID+req.LogicalTarget, "|/") {
		writeError(w, http.StatusBadRequest, "invalid_field", "scope_id and logical_target are required and carry no separator")
		return
	}
	allowed := false
	for _, sc := range wf.scopes {
		allowed = allowed || sc == req.ScopeID
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "SCOPE_NOT_ALLOWED", "the scope is not one pinned for the create")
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
		var he *hostsender.Error
		code := "observation_failed"
		if errors.As(err, &he) && he.Code != "" {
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
	writeJSONStatus(w, http.StatusOK, map[string]any{"evidence_base64": base64.StdEncoding.EncodeToString(ev), "interaction_digest": o.Digest, "module": grant})
}

// errNoRetention is returned at start-up for a production sender without retention.
var errNoRetention = fmt.Errorf("the controlled write's production sender needs %s and %s: write evidence and attempt records are not optional", controlledWritePackageDirEnv, controlledWritePackagePolicyEnv)

// attachRead adds to an attempt the authority the observation in evidence was made under: the grant the host kept beside the record the
// evidence carries. An observation the host holds no authorization for is not one a package can be written about.
func (wf *writeFiles) attachRead(a *pkgwriter.Attempt, evidence []byte) error {
	digest, err := resolutionjudge.ReadInteractionDigest(evidence)
	if err != nil {
		return fmt.Errorf("%w: the observation: %v", errNoAttempt, err)
	}
	if strings.ContainsAny(digest, "/\\.") || !strings.HasPrefix(digest, "sha256:") {
		return fmt.Errorf("%w: the observation names no usable record digest", errNoAttempt)
	}
	az, err := os.ReadFile(authzFile(wf.packageDir, digest)) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return fmt.Errorf("%w: no authorization is kept for the observation: %v", errNoAttempt, err)
	}
	a.ReadAuthz = az
	return nil
}
