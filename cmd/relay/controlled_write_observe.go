package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/resolutionjudge"
)

// The observation of the present state of a scope, for the resolution of an uncertain create. It is not an observer of its own: the
// read goes through the same engine as every send (hostsender.Observe), under the operator's policy, retention and realization, and
// what it leaves is what the engine kept. This file only keeps that durably and hands the evidence to the caller.

// hostRecordsDir is where the host's own interaction records of observations are kept, beside the packages.
const hostRecordsDir = "host-records"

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

// persistedRecordPath is the file of a host record: named by the hex of its digest.
func persistedRecordPath(dir, digest string) string {
	return filepath.Join(dir, hostRecordsDir, strings.TrimPrefix(digest, "sha256:")+".json")
}

// persistedHostRecord says whether the host kept an interaction record with this digest on disk, and that what is kept hashes to it. A
// file that does not is not a record of this host.
func persistedHostRecord(dir, digest string) bool {
	if dir == "" || !strings.HasPrefix(digest, "sha256:") || strings.ContainsAny(digest, "/\\.") {
		return false
	}
	raw, err := os.ReadFile(persistedRecordPath(dir, digest)) // #nosec G304 -- the operator's directory and a validated digest
	if err != nil {
		return false
	}
	var r hostsign.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return false
	}
	d, err := hostsign.RecordDigest(r)
	return err == nil && d == digest
}

// keepObservation writes the engine's retained objects into the content-addressed store and the host record beside them, durably.
func (wf *writeFiles) keepObservation(o *hostsender.Observation) error {
	store, err := evidencestore.Open(filepath.Join(wf.packageDir, observeDirName))
	if err != nil {
		return err
	}
	for _, ob := range o.Objects {
		if _, err := store.Put(ob); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(o.Record)
	if err != nil {
		return err
	}
	p := persistedRecordPath(wf.packageDir, o.Digest)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if _, err := os.Lstat(p); err == nil {
		return nil // the same record, kept before
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".rec-")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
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
	if err := wf.keepObservation(o); err != nil {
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
	writeJSONStatus(w, http.StatusOK, map[string]any{"evidence_base64": base64.StdEncoding.EncodeToString(ev), "interaction_digest": o.Digest})
}

// errNoRetention is returned at start-up for a production sender without retention.
var errNoRetention = fmt.Errorf("the controlled write's production sender needs %s and %s: write evidence and attempt records are not optional", controlledWritePackageDirEnv, controlledWritePackagePolicyEnv)
