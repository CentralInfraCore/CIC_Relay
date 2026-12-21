package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// Taking an object that already exists into management is a binding, authorised by an Approval and held by the ledger: the logical target
// is occupied and the object bound, durably, exactly as the occupation of a create. Nothing is written to the provider. The host reads the
// object itself through the pinned list read (/adopt-observe) and the Approval for an AdoptDecision binds it (/adopt). That the object is
// in the state a desired state asks for is another statement, not made here: an object that has drifted is adopted all the same.

// controlledWriteAdoptObserveRequest is the wire form of POST /v1/controlled-write/adopt-observe.
type controlledWriteAdoptObserveRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose list operation the read is.
	ModuleID string `json:"module_id"`
	// ScopeID and LogicalTarget are the query of the pinned list read: the scope and the logical name the object is listed under.
	ScopeID       string `json:"scope_id"`
	LogicalTarget string `json:"logical_target"`
	// ResourceID is the object the caller means to adopt; the answer says whether the read shows exactly it.
	ResourceID string `json:"resource_id"`
}

// controlledWriteAdoptObserveHandler handles POST /v1/controlled-write/adopt-observe: the host reads the logical name through the pinned
// list read and answers the evidence an adoption takes. The read is kept like every read of the host; nothing is written to the ledger.
func (s *relayServer) controlledWriteAdoptObserveHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteAdoptObserveRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind)
	if !ok {
		return
	}
	wf, pins, obs, dc := k.files, k.pins, controlledWriteObserver, k.del
	if wf == nil || wf.packageDir == "" || pins == nil || obs == nil || dc == nil || dc.adoptJudge == nil {
		writeError(w, http.StatusServiceUnavailable, "observation_not_configured", "no engine, read pins, delete target or retention directory: nothing is read")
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
	ev, err := resolutionjudge.Assemble(req.ScopeID, req.LogicalTarget, o.Record, o.HeadersDoc, o.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
		return
	}
	related := map[string][]byte{}
	if aj, ok := dc.adoptJudge.(resolutionjudge.AdoptJudge); ok {
		for member, rel := range aj.Relations {
			// the relation the provider keeps in another resource: the host reads that resource itself, for this object, under the same binding
			rgrant, ok := authorizeModule(w, req.ModuleID, rel.GrantOperation, cabinet.EffectExternalRead)
			if !ok {
				return
			}
			ro, err := obs.Observe(r.Context(), hostsender.ObserveRequest{Operation: rel.ReadOperation, Path: rel.ReadPath,
				Query:      map[string]string{rel.ScopeQueryKey: req.ScopeID, rel.NameQueryKey: req.ResourceID},
				ResourceID: req.ResourceID, BindingDigest: pins.bindingDigest})
			if err != nil {
				code := "observation_failed"
				if he, ok := err.(*hostsender.Error); ok && he.Code != "" {
					code = he.Code
				}
				writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": controlledWriteError{Stage: "observation", Code: code, Detail: err.Error()}})
				return
			}
			if err := wf.keepObservation(ro, rgrant); err != nil {
				writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "EVIDENCE_NOT_KEPT", Detail: err.Error()}})
				return
			}
			if ro.HeadersDoc == nil {
				writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": controlledWriteError{Stage: "observation", Code: "HEADERS_NOT_OBSERVED", Detail: "the relation read has no headers document: the list is not shown to be whole"}})
				return
			}
			rev, err := resolutionjudge.Assemble(req.ScopeID, req.ResourceID, ro.Record, ro.HeadersDoc, ro.Body)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the relation evidence could not be assembled")
				return
			}
			related[member] = rev
		}
		if ev, err = resolutionjudge.AssembleAdoption(ev, related); err != nil {
			writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the evidence could not be assembled")
			return
		}
	}
	resp := map[string]any{"evidence_base64": base64.StdEncoding.EncodeToString(ev), "interaction_digest": o.Digest, "module": grant, "shown": true}
	probe := &approval.AdoptDecision{ScopeID: req.ScopeID, LogicalTarget: req.LogicalTarget, ResourceID: req.ResourceID}
	if jerr := dc.adoptJudge.JudgeAdopt(probe, ev); jerr != nil {
		resp["shown"], resp["shown_detail"] = false, jerr.Error()
	} else if pj, ok := dc.adoptJudge.(controlledwrite.AdoptParents); ok && len(related) > 0 {
		if _, perr := pj.ParentsOf(probe, ev); perr != nil {
			resp["parents_shown"], resp["parents_detail"] = false, perr.Error()
		} else {
			resp["parents_shown"] = true
		}
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// controlledWriteAdoptRequest is the wire form of POST /v1/controlled-write/adopt.
type controlledWriteAdoptRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	// EvidenceBase64 is the evidence as /adopt-observe answered it.
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteAdoptHandler handles POST /v1/controlled-write/adopt: the binding of an existing object to a logical target. Nothing is
// sent. The ledger records the binding only when the Approval verifies, is not one already used, the evidence is the one the Decision
// names and shows the object under the name, and neither the name nor the object is held by a create, an adoption or an unresolved write.
func (s *relayServer) controlledWriteAdoptHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteAdoptRequest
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
	ref, err := k.writer.Adopt(controlledwrite.AdoptInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), Evidence: ev})
	if d, ok := err.(*controlledwrite.Denial); ok {
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the adoption failed")
		return
	}
	resp := map[string]any{"state": "ADOPTED", "approval_digest": ref.ApprovalDigest, "decision_digest": ref.DecisionDigest, "target": ref.Target}
	if rep := k.files.writeAdoptionPackage(bytes.Clone(req.Decision), bytes.Clone(req.Approval), ev, ref.ApprovalDigest); rep != nil {
		resp["package"] = rep
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// writeAdoptionPackage writes the evidence package of an adoption from the Decision, the Approval and the host's own read the Decision names,
// with the authority that read was made under. The ledger is final whether or not this succeeds, and nothing here touches it. nil without a
// package directory or a policy.
func (wf *writeFiles) writeAdoptionPackage(decision, approvalRaw, evidence []byte, approvalDigest string) *packageReport {
	if wf == nil || wf.packageDir == "" || wf.policy == nil {
		return nil
	}
	digests, err := resolutionjudge.ReadInteractionDigests(evidence)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	kept := map[string]json.RawMessage{}
	for _, rd := range digests {
		az, err := os.ReadFile(authzFile(wf.packageDir, rd)) // #nosec G304 -- the operator's directory and a digest the host computed
		if err != nil {
			return &packageReport{Error: "no authorization is kept for the read: " + err.Error()}
		}
		kept[rd] = az
	}
	grants, err := json.Marshal(kept)
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	return wf.publishPackage(m5evidence.KindAdoption, approvalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
		return pkgwriter.WriteAdoption(dir, pkgwriter.AdoptionPackage{Decision: decision, Approval: approvalRaw, Evidence: evidence, ReadAuthz: grants}, m, v)
	})
}
