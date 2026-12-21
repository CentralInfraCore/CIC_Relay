// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
)

// The observed projection of an object the host read itself. The state an update is decided against is not the caller's claim: the host
// reads the object by its identifier through the engine (the policy's observe operation: the operator's policy, the realization context,
// the egress rules, retention of the response and of the headers that bind its revision), projects the provider's answer by the admitted
// contract's own mapping, and keeps what it made beside the record of the read. A Decision's observe_digest and etag can then be traced to
// a read, and the update route can refuse a state that no read of the host produced.

// controlledWriteObserveReadOperation is the policy operation of the host's read of one object by its identifier; it is the module's
// observe operation, authorised as an external read.
const controlledWriteObserveReadOperation = "observe"

// controlledWriteHostObservedEnv, set to "required", makes the update route refuse an observed projection the host did not produce.
const controlledWriteHostObservedEnv = "CIC_CONTROLLED_WRITE_HOST_OBSERVED"

// observedDirName is where the host keeps its observed projections, one file per digest, under the package directory.
const observedDirName = "observed"

// observedRecordKind is the kind of the file the host keeps for one projection.
const observedRecordKind = "CICHostObservedV0"

// observedRecord is what the host keeps about one projection: where it came from (the interaction record of the read), which object it is
// (resource, scope, binding), the revision (the entity tag the headers document of the same read holds) and the contract it was projected by.
type observedRecord struct {
	Kind              string          `json:"kind"`
	ObservedDigest    string          `json:"observed_digest"`
	Observed          json.RawMessage `json:"observed"`
	ResourceID        string          `json:"resource_id"`
	ScopeID           string          `json:"scope_id"`
	BindingDigest     string          `json:"binding_digest"`
	Revision          string          `json:"revision"`
	InteractionDigest string          `json:"interaction_digest"`
	ResponseSHA256    string          `json:"response_body_sha256"`
	ContractDigest    string          `json:"member_contract_digest"`
	Operation         string          `json:"operation"`
}

// controlledWriteObservedRequest is the wire form of POST /v1/controlled-write/observed.
type controlledWriteObservedRequest struct {
	// Kind names the resource kind; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose observe operation the read is.
	ModuleID string `json:"module_id"`
	// ResourceID is the identifier of the object the host reads; ScopeID the scope the object has to be in.
	ResourceID string `json:"resource_id"`
	ScopeID    string `json:"scope_id"`
}

// revisionOf reads the entity tag out of the response-headers document of the read: the one the record's digest binds, not a live header.
func revisionOf(headersDoc []byte) (string, error) {
	var doc struct {
		Headers map[string]struct {
			State  string   `json:"state"`
			Values []string `json:"values"`
		} `json:"headers"`
	}
	if err := json.Unmarshal(headersDoc, &doc); err != nil {
		return "", err
	}
	h, ok := doc.Headers["etag"]
	if !ok || h.State != hostsign.HeaderPresent || len(h.Values) != 1 || h.Values[0] == "" {
		return "", errors.New("the headers document of the read holds no single entity tag: the policy has to record the etag header")
	}
	return h.Values[0], nil
}

// controlledWriteObservedHandler handles POST /v1/controlled-write/observed: the host reads the object, projects it, keeps the projection
// and answers it with its origin. An object other than the one named (the answer's own id) or one outside the scope is refused.
func (s *relayServer) controlledWriteObservedHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteObservedRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	refuse := func(status int, stage, code, detail string) {
		writeJSONStatus(w, status, map[string]any{"error": controlledWriteError{Stage: stage, Code: code, Detail: detail}})
	}
	wf, obs := k.files, controlledWriteObserver
	if wf == nil || wf.packageDir == "" || obs == nil || k.contract == nil || k.updateTarget.PathTemplate == "" {
		refuse(http.StatusServiceUnavailable, "observation", "observation_not_configured", "no engine, retention directory, contract or update target: nothing is read")
		return
	}
	if req.ResourceID == "" || req.ScopeID == "" || strings.ContainsAny(req.ResourceID+req.ScopeID, "|/?#\\ ") {
		refuse(http.StatusBadRequest, "observation", "invalid_field", "resource_id and scope_id are required and carry no separator")
		return
	}
	allowed := false
	for _, sc := range wf.scopes {
		allowed = allowed || sc == req.ScopeID
	}
	if !allowed {
		refuse(http.StatusForbidden, "observation", "SCOPE_NOT_ALLOWED", "the scope is not one pinned for the kind")
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, controlledWriteObserveReadOperation, cabinet.EffectExternalRead)
	if !ok {
		return
	}
	path := strings.Replace(k.updateTarget.PathTemplate, controlledwrite.ResourcePlaceholder, req.ResourceID, 1)
	o, err := obs.Observe(r.Context(), hostsender.ObserveRequest{Operation: controlledWriteObserveReadOperation, Path: path, ResourceID: req.ResourceID, BindingDigest: k.updateTarget.BindingDigest})
	if err != nil {
		var he *hostsender.Error
		code := "observation_failed"
		if errors.As(err, &he) && he.Code != "" {
			code = he.Code
		}
		refuse(http.StatusBadGateway, "observation", code, err.Error())
		return
	}
	if err := wf.keepObservation(o, grant); err != nil {
		refuse(http.StatusInternalServerError, "observation", "EVIDENCE_NOT_KEPT", err.Error())
		return
	}
	if o.Record.Status == nil || *o.Record.Status != http.StatusOK || o.HeadersDoc == nil || o.Record.ResponseBodySHA256 == nil {
		refuse(http.StatusBadGateway, "observation", "READ_NOT_COMPLETE", "the read is not a complete 200 answer with its headers document")
		return
	}
	revision, err := revisionOf(o.HeadersDoc)
	if err != nil {
		refuse(http.StatusBadGateway, "observation", "REVISION_NOT_OBSERVED", err.Error())
		return
	}
	var provider map[string]any
	if err := json.Unmarshal(o.Body, &provider); err != nil {
		refuse(http.StatusBadGateway, "observation", "BODY_NOT_AN_OBJECT", "the provider's answer is not a JSON object")
		return
	}
	if id, _ := provider["id"].(string); id != req.ResourceID {
		refuse(http.StatusUnprocessableEntity, "observation", "OBJECT_IDENTITY_MISMATCH", "the provider's answer is for another object than the one asked for")
		return
	}
	if sc, _ := provider["compartmentId"].(string); sc != "" && sc != req.ScopeID {
		refuse(http.StatusUnprocessableEntity, "observation", "OBJECT_SCOPE_MISMATCH", "the object is in another scope than the one named")
		return
	}
	observed, err := realizationrel.ObservedFromProvider(k.contract, provider)
	if err != nil {
		refuse(http.StatusUnprocessableEntity, "observation", "PROJECTION_FAILED", err.Error())
		return
	}
	digest, err := realizationrel.ObservedDigest(observed)
	if err != nil {
		refuse(http.StatusUnprocessableEntity, "observation", "PROJECTION_FAILED", err.Error())
		return
	}
	obsRaw, err := json.Marshal(observed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the projection could not be encoded")
		return
	}
	rec := observedRecord{Kind: observedRecordKind, ObservedDigest: digest, Observed: obsRaw, ResourceID: req.ResourceID, ScopeID: req.ScopeID, BindingDigest: k.updateTarget.BindingDigest,
		Revision: revision, InteractionDigest: o.Digest, ResponseSHA256: *o.Record.ResponseBodySHA256, ContractDigest: k.contract.Digest(), Operation: controlledWriteObserveReadOperation}
	if err := wf.keepObserved(rec); err != nil {
		refuse(http.StatusInternalServerError, "observation", "OBSERVED_NOT_KEPT", err.Error())
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"record": rec, "provider_state": json.RawMessage(o.Body), "module": grant})
}

// keepObserved keeps the projection's record under the package directory, once: a second keeping of the same digest must be the same record.
func (wf *writeFiles) keepObserved(rec observedRecord) error {
	dir := filepath.Join(wf.packageDir, observedDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, strings.TrimPrefix(rec.ObservedDigest, "sha256:")+"."+strings.TrimPrefix(rec.InteractionDigest, "sha256:")[:16]+".json")
	if err := os.WriteFile(p, raw, 0o600); err != nil { // #nosec G306 -- the operator's own directory
		return err
	}
	return nil
}

// hostObservedFor finds the record the host kept for a projection and an interaction-independent view of it: every record of the digest.
func (wf *writeFiles) hostObservedFor(observedDigest string) ([]observedRecord, error) {
	matches, err := filepath.Glob(filepath.Join(wf.packageDir, observedDirName, strings.TrimPrefix(observedDigest, "sha256:")+".*.json"))
	if err != nil {
		return nil, err
	}
	var out []observedRecord
	for _, m := range matches {
		raw, err := os.ReadFile(m) // #nosec G304 -- a path the host built under its own directory
		if err != nil {
			return nil, err
		}
		var rec observedRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.Kind != observedRecordKind || rec.ObservedDigest != observedDigest {
			return nil, fmt.Errorf("the kept record %s is not a projection record of this digest", filepath.Base(m))
		}
		out = append(out, rec)
	}
	return out, nil
}

// requireHostObserved refuses an update whose observed projection the host did not produce for the object, binding and revision the
// Decision names: the projection's digest is the Decision's observe_digest, the record is of the same resource under the same binding, and
// the revision the host read is the Decision's etag. It answers a refusal code and detail, or "" when the update may go on.
func (wf *writeFiles) requireHostObserved(decisionRaw []byte) (code, detail string) {
	dec, err := approval.ParseDecision(decisionRaw)
	if err != nil {
		return "OBSERVED_DECISION_UNREADABLE", err.Error()
	}
	recs, err := wf.hostObservedFor(dec.ObserveDigest)
	if err != nil {
		return "OBSERVED_RECORD_UNREADABLE", err.Error()
	}
	for _, rec := range recs {
		if rec.ResourceID == dec.Target.ResourceID && rec.BindingDigest == dec.Target.BindingDigest && rec.Revision == dec.ETag && rec.ContractDigest == dec.MemberContractDigest {
			return "", ""
		}
	}
	return "OBSERVED_NOT_HOST_READ", "no read of the host produced this projection for this object, binding, revision and contract"
}
