package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/resolutionjudge"
)

// The dependents read: before a delete is signed the host reads, with its own engine and into its own record log, the objects that
// the provider shows as depending on the object. The caller never supplies that list: it presents the evidence the host produced, and
// the delete gate judges it again. The route only reads; it changes neither the ledger nor the provider.

// dependentsDoc is the wire form of the pinned dependents read, a member of the delete target document.
type dependentsDoc struct {
	// Operation, Path and BindingDigest are the pinned list read of the send policy.
	Operation     string `json:"operation"`
	Path          string `json:"path"`
	BindingDigest string `json:"binding_digest"`
	// ScopeQueryKey and ParentQueryKey carry the scope and the parent object in the query; the query is exactly these two. ScopeQueryKey may be
	// "" (the member stays, empty) for a read the provider filters by the parent alone.
	ScopeQueryKey  string `json:"scope_query_key"`
	ParentQueryKey string `json:"parent_query_key"`
	// PagingHeader is the response header whose presence says another page exists.
	PagingHeader string `json:"paging_header"`
	// IDField is the member of a listed element that holds its identifier, ParentField the member that names the parent.
	IDField     string `json:"id_field"`
	ParentField string `json:"parent_field"`
	// DigestPath is the logical path of the observed state that carries the digest of the evidence.
	DigestPath string `json:"digest_path"`
}

// dependentsPins is the pinned dependents read as the route uses it.
type dependentsPins struct {
	operation, path, scopeKey, parentKey, bindingDigest string
}

// dependentsQuery is the query of the host's dependents read: the parent, and the scope when the pinned read carries it.
func dependentsQuery(p *dependentsPins, scope, parent string) map[string]string {
	q := map[string]string{p.parentKey: parent}
	if p.scopeKey != "" {
		q[p.scopeKey] = scope
	}
	return q
}

// pinDependents reads the dependents pins of the delete target document and builds the judge of the host's read. A half pinned read
// stops the start-up: it must not look like none.
func (c *deleteConfig) pinDependents(d *dependentsDoc, scopes []string) error {
	for name, v := range map[string]string{"operation": d.Operation, "path": d.Path, "binding_digest": d.BindingDigest,
		"parent_query_key": d.ParentQueryKey, "paging_header": d.PagingHeader, "id_field": d.IDField, "parent_field": d.ParentField, "digest_path": d.DigestPath} {
		if v == "" {
			return fmt.Errorf("dependents: %s is required", name)
		}
	}
	if !strings.HasPrefix(d.Path, "/") {
		return fmt.Errorf("dependents: path must be absolute")
	}
	if d.ScopeQueryKey == d.ParentQueryKey {
		return fmt.Errorf("dependents: the scope and the parent are different query keys")
	}
	c.dependents = &dependentsPins{operation: d.Operation, path: d.Path, scopeKey: d.ScopeQueryKey, parentKey: d.ParentQueryKey, bindingDigest: d.BindingDigest}
	c.dependentsJudge = resolutionjudge.DependentsOrigin{Known: knownHostRead, Inner: resolutionjudge.DependentsJudge{ReadOperation: d.Operation, ReadPath: d.Path,
		ScopeQueryKey: d.ScopeQueryKey, ParentQueryKey: d.ParentQueryKey, PagingHeader: d.PagingHeader, IDField: d.IDField, ParentField: d.ParentField}}
	return nil
}

// dependentsJudgeOf returns the judge of the dependents read of the delete config, nil when none is pinned.
func dependentsJudgeOf(c *deleteConfig) controlledwrite.DependentsJudge {
	if c == nil {
		return nil
	}
	return c.dependentsJudge
}

// controlledWriteDependentsRequest is the wire form of POST /v1/controlled-write/dependents.
type controlledWriteDependentsRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose list operation the read is.
	ModuleID string `json:"module_id"`
	// ScopeID is the scope the object is in and ResourceID the object whose dependents are read.
	ScopeID    string `json:"scope_id"`
	ResourceID string `json:"resource_id"`
}

// controlledWriteDependentsHandler handles POST /v1/controlled-write/dependents: one read, made by the host through the engine and kept
// in its record log, of the objects the provider shows as depending on the object. It answers the evidence (to be put into the observed
// state by its digest and presented with the delete) and what the judge makes of it; it decides nothing.
func (s *relayServer) controlledWriteDependentsHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteDependentsRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf, obs, dc := k.files, controlledWriteObserver, k.del
	if wf == nil || wf.packageDir == "" || obs == nil || dc == nil || dc.dependents == nil || dc.dependentsJudge == nil {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no engine, dependents read pin or retention directory: nothing is read")
		return
	}
	if req.ScopeID == "" || req.ResourceID == "" || strings.ContainsAny(req.ScopeID+req.ResourceID, "|") {
		writeError(w, http.StatusBadRequest, "invalid_field", "scope_id and resource_id are required")
		return
	}
	pins := dc.dependents
	grant, ok := authorizeModule(w, req.ModuleID, pins.operation, cabinet.EffectExternalRead)
	if !ok {
		return
	}
	o, err := obs.Observe(r.Context(), hostsender.ObserveRequest{Operation: pins.operation, Path: pins.path,
		Query:      dependentsQuery(pins, req.ScopeID, req.ResourceID),
		ResourceID: req.ResourceID, BindingDigest: pins.bindingDigest})
	if err != nil {
		code := "observation_failed"
		if he, ok := err.(*hostsender.Error); ok && he.Code != "" {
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
	ev, err := resolutionjudge.AssembleDependents(req.ScopeID, req.ResourceID, o.Record, o.HeadersDoc, o.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
		return
	}
	sum := sha256.Sum256(ev)
	resp := map[string]any{"evidence_base64": base64.StdEncoding.EncodeToString(ev), "evidence_digest": "sha256:" + hex.EncodeToString(sum[:]),
		"interaction_digest": o.Digest, "digest_path": k.del.target.DependentsDigestPath, "module": grant}
	if ids, jerr := dc.dependentsJudge.Judge(req.ScopeID, req.ResourceID, ev); jerr != nil {
		resp["judge_error"] = jerr.Error()
	} else {
		resp["dependents"] = ids
	}
	writeJSONStatus(w, http.StatusOK, resp)
}
