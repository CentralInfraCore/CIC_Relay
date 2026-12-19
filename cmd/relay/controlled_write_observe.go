package main

import (
	"bytes"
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

// controlledWriteReadPins are the pins; nil unless a judge is configured.
var controlledWriteReadPins *readPins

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

// heldHostRead says whether the host itself made the read that has this record digest, for an authorised observation: the record is
// a member of the host's authenticated log (a chain that does not verify decides nothing), the record kept beside the entry is the
// bytes that digest, and the authorization kept beside it is the one the entry authenticates and is an external-read of the very
// operation the record names. A digest that merely names a file, or a file that merely hashes to its name, is not enough.
func (wf *writeFiles) heldHostRead(digest string) bool {
	if wf == nil || wf.hostlog == nil || !strings.HasPrefix(digest, "sha256:") || strings.ContainsAny(digest, "/\\.") {
		return false
	}
	e, ok, err := wf.hostlog.Member(digest)
	if err != nil || !ok {
		return false
	}
	raw, err := os.ReadFile(recordFile(wf.packageDir, digest)) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return false
	}
	var r hostsign.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return false
	}
	if d, err := hostsign.RecordDigest(r); err != nil || d != digest {
		return false
	}
	az, err := os.ReadFile(authzFile(wf.packageDir, digest)) // #nosec G304
	if err != nil || fileDigest(az) != e.Authz {
		return false
	}
	var g cabinet.OperationGrant
	if err := json.Unmarshal(az, &g); err != nil {
		return false
	}
	return g.Effect == cabinet.EffectExternalRead && g.Operation != "" && g.Operation == r.Intent.Operation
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
	rec, err := json.Marshal(o.Record)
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
	for p, b := range map[string][]byte{recordFile(wf.packageDir, o.Digest): rec, authzFile(wf.packageDir, o.Digest): az} {
		if err := writeFileDurably(p, b); err != nil {
			return err
		}
	}
	_, err = wf.hostlog.Append(o.Digest, fileDigest(az))
	return err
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
	wf, pins, obs := controlledWriteFiles, controlledWriteReadPins, controlledWriteObserver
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
