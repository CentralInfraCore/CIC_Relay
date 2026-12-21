package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostrecordlog"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/strictjson"
)

// The operator's configuration of the create and resolve routes. Like the rest of the controlled write it is the operator's trust
// domain; none of it is read from a Decision, an Approval or a module. All of it is optional: without a create target the create route
// answers 503, without a judge no resolution is accepted, without a package directory no package is written.
const (
	// controlledWriteCreateTargetEnv is the path of the pinned create target document.
	controlledWriteCreateTargetEnv = "CIC_CONTROLLED_WRITE_CREATE_TARGET"
	// controlledWriteJudgeEnv is the path of the resolution judge document (the pinned list read and the marker).
	controlledWriteJudgeEnv = "CIC_CONTROLLED_WRITE_RESOLUTION_JUDGE"
	// controlledWritePackageDirEnv is the directory evidence packages are written into; it needs the package policy.
	controlledWritePackageDirEnv = "CIC_CONTROLLED_WRITE_PACKAGE_DIR"
	// controlledWriteLogKeyEnv is the file holding the key (at least 32 bytes) the host authenticates its record log under.
	controlledWriteLogKeyEnv = "CIC_CONTROLLED_WRITE_LOG_KEY_FILE"
	// controlledWritePackagePolicyEnv is the policy file (m5evidence) every package is verified under before it is published.
	controlledWritePackagePolicyEnv = "CIC_CONTROLLED_WRITE_PACKAGE_POLICY"
)

// createTargetDoc is the wire form of the pinned create target document.
type createTargetDoc struct {
	Operation     string   `json:"operation"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	BindingDigest string   `json:"binding_digest"`
	Scopes        []string `json:"scopes"`
	ScopePath     string   `json:"scope_path"`
	NamePath      string   `json:"name_path"`
	// CorrelationPath is where the host puts the marker of the create (the Approval's digest); the judge looks for it in the listing.
	CorrelationPath string `json:"correlation_path"`
}

// decodeAllMembers decodes an operator document that must name every member of v and no other: an unknown member is a mistake the
// operator should hear about at start-up, and an absent one would leave a pin empty.
func decodeAllMembers(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	var want map[string]json.RawMessage
	full, _ := json.Marshal(v)
	_ = json.Unmarshal(full, &want)
	for k := range want {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("member %q is required", k)
		}
	}
	return nil
}

// judgeDoc is the wire form of the resolution judge document.
type judgeDoc struct {
	// ReadBindingDigest is the binding the send policy has for the list read; the judge does not need it, the observation does.
	ReadBindingDigest string `json:"read_binding_digest"`
	Operation         string `json:"operation"`
	NameField         string `json:"name_field"`
	CorrelationField  string `json:"correlation_field"`
	ReadOperation     string `json:"read_operation"`
	ReadPath          string `json:"read_path"`
	ScopeQueryKey     string `json:"scope_query_key"`
	NameQueryKey      string `json:"name_query_key"`
	PagingHeader      string `json:"paging_header"`
}

// writeFiles is what the routes keep of the start-up for writing evidence packages.
type writeFiles struct {
	// contract is the exact bytes of the admitted member contract.
	contract []byte
	// keys is every public key of the approver keys file (SPKI DER); the writer's key is in it too.
	keys map[string][]byte
	// ledgerDir is the ledger directory.
	ledgerDir string
	// scopes are the scopes the create target pins; an observation is made for these only; createOperation is its operation.
	scopes          []string
	createOperation string
	// hostlog is the authenticated log of the host's own reads; set with the package directory.
	hostlog *hostrecordlog.Log
	// packageDir and policy are set together or not at all.
	packageDir string
	policy     *m5evidence.Policy
	now        func() time.Time
}

// controlledWriteFiles is the files of the default kind (the shared retention is the same in every kind); nil when the controlled write is
// not configured. A route takes the files of the kind it serves from writeKind.files.
var controlledWriteFiles *writeFiles

// kindExtras is what a kind's create target, resolution judge and delete target documents give.
type kindExtras struct {
	ct      *controlledwrite.CreateTarget
	judge   controlledwrite.EvidenceJudge
	judgeD  *judgeDoc
	pins    *readPins
	del     *deleteConfig
	scopes  []string
	createO string
}

// loadKindExtras reads the optional create target, judge and delete target of one kind from its settings.
func loadKindExtras(src kindSource) (*kindExtras, error) {
	x := &kindExtras{}
	if p := strings.TrimSpace(src.get(controlledWriteCreateTargetEnv)); p != "" {
		raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteCreateTargetEnv, err)
		}
		var d createTargetDoc
		if err := decodeAllMembers(raw, &d); err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteCreateTargetEnv, err)
		}
		x.scopes, x.createO = d.Scopes, d.Operation
		x.ct = &controlledwrite.CreateTarget{Operation: d.Operation, Method: d.Method, Path: d.Path, BindingDigest: d.BindingDigest, Scopes: d.Scopes, ScopePath: d.ScopePath, NamePath: d.NamePath, CorrelationPath: d.CorrelationPath}
	}
	if p := strings.TrimSpace(src.get(controlledWriteJudgeEnv)); p != "" {
		raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteJudgeEnv, err)
		}
		var d judgeDoc
		if err := decodeAllMembers(raw, &d); err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteJudgeEnv, err)
		}
		x.judgeD = &d
		x.pins = &readPins{operation: d.ReadOperation, path: d.ReadPath, scopeKey: d.ScopeQueryKey, nameKey: d.NameQueryKey, bindingDigest: d.ReadBindingDigest}
		x.judge = resolutionjudge.Origin{Known: knownHostRead, Inner: resolutionjudge.Judge{Operation: d.Operation, NameField: d.NameField, CorrelationField: d.CorrelationField, ReadOperation: d.ReadOperation,
			ReadPath: d.ReadPath, ScopeQueryKey: d.ScopeQueryKey, NameQueryKey: d.NameQueryKey, PagingHeader: d.PagingHeader}}
	}
	dc, err := loadDeleteConfig(src, x.judgeD, x.scopes)
	if err != nil {
		return nil, err
	}
	x.del = dc
	return x, nil
}

// loadSharedFiles reads the retention configuration every kind shares: the package directory with its policy and the host's authenticated
// log. Any failure stops the start-up.
func loadSharedFiles(keys map[string][]byte, ledgerDir string, now func() time.Time) (*writeFiles, error) {
	wf := &writeFiles{keys: keys, ledgerDir: ledgerDir, now: now}
	dir, polPath := strings.TrimSpace(os.Getenv(controlledWritePackageDirEnv)), strings.TrimSpace(os.Getenv(controlledWritePackagePolicyEnv))
	if (dir == "") != (polPath == "") {
		return nil, fmt.Errorf("%s and %s go together: a package is published only after it verifies under the operator's policy", controlledWritePackageDirEnv, controlledWritePackagePolicyEnv)
	}
	if dir != "" {
		raw, err := os.ReadFile(polPath) // #nosec G304 -- operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWritePackagePolicyEnv, err)
		}
		pol, err := m5evidence.ParsePolicy(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWritePackagePolicyEnv, err)
		}
		keyPath := strings.TrimSpace(os.Getenv(controlledWriteLogKeyEnv))
		if keyPath == "" {
			return nil, fmt.Errorf("%s is required with %s: a record is the host's own only if it is a member of the host's authenticated log", controlledWriteLogKeyEnv, controlledWritePackageDirEnv)
		}
		key, err := os.ReadFile(keyPath) // #nosec G304 -- operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("%s: %w", controlledWriteLogKeyEnv, err)
		}
		hl, err := hostrecordlog.Open(filepath.Join(dir, hostLogDir), key)
		if err != nil {
			return nil, fmt.Errorf("host record log: %w", err)
		}
		wf.packageDir, wf.policy, wf.hostlog = dir, &pol, hl
	}
	return wf, nil
}

// packageReport is what the answer says about the evidence package of a write. A package failure never changes the write: the
// ledger entry is final and the answer says what the write was.
type packageReport struct {
	// Written is true when a verified package was published at Path.
	Written bool   `json:"written"`
	Path    string `json:"path,omitempty"`
	// Error says why none was written ("" when Written or when no package directory is configured).
	Error string `json:"error,omitempty"`
}

// material builds what a package holds beside the write: the ledger, the admitted history, the keys and the revocations.
func (wf *writeFiles) material() (pkgwriter.Material, error) {
	if admittedApprovalTrust == nil {
		return pkgwriter.Material{}, fmt.Errorf("no admitted trust bundle")
	}
	var hist []pkgwriter.Bundle
	for _, h := range admittedApprovalTrust.state.History {
		b, ok := admittedApprovalTrust.store.Lookup(h.Version)
		if !ok {
			return pkgwriter.Material{}, fmt.Errorf("the bundle %d of the history is not retained", h.Version)
		}
		hist = append(hist, pkgwriter.Bundle{Version: h.Version, Digest: h.Digest, Bytes: b})
	}
	now := wf.now()
	return pkgwriter.Material{LedgerDir: wf.ledgerDir, History: hist, Keys: wf.keys, Revoked: admittedApprovalTrust.state.Revoked, AuthorizedAt: now, SignedAt: now}, nil
}

// verifier verifies a finished package of a kind under the operator's policy.
func (wf *writeFiles) verifier(kind string) pkgwriter.Verifier {
	return func(f fs.FS) m5evidence.Result {
		switch kind {
		case m5evidence.KindCreate:
			return m5evidence.VerifyCreate(f, *wf.policy)
		case m5evidence.KindResolution:
			return m5evidence.VerifyResolution(f, *wf.policy)
		case m5evidence.KindDelete:
			return m5evidence.VerifyDelete(f, *wf.policy)
		case m5evidence.KindWriteResolution, writeClosedKind:
			return m5evidence.VerifyWriteResolution(f, *wf.policy)
		case m5evidence.KindAdoption:
			return m5evidence.VerifyAdoption(f, *wf.policy)
		case m5evidence.KindBinding:
			return m5evidence.VerifyBinding(f, *wf.policy)
		}
		return m5evidence.Verify(f, *wf.policy)
	}
}

// dirName is the package directory of a write: the kind and the Approval digest it rests on.
func dirName(kind, approvalDigest string) string {
	return kind + "-" + strings.TrimPrefix(approvalDigest, "sha256:")
}

// publishPackage writes the package with write and reports the result; without a package directory it reports nothing.
func (wf *writeFiles) publishPackage(kind, approvalDigest string, write func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error) *packageReport {
	if wf == nil || wf.packageDir == "" {
		return nil
	}
	m, err := wf.material()
	if err != nil {
		return &packageReport{Error: err.Error()}
	}
	dir := filepath.Join(wf.packageDir, dirName(kind, approvalDigest))
	if err := write(dir, m, wf.verifier(kind)); err != nil {
		return &packageReport{Error: err.Error()}
	}
	return &packageReport{Written: true, Path: dir}
}

// controlledWriteCreateRequest is the wire form of POST /v1/controlled-write/create.
type controlledWriteCreateRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind string `json:"kind"`
	// ModuleID is the admitted module whose create operation this is.
	ModuleID string          `json:"module_id"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	SCS      json.RawMessage `json:"scs"`
	// Absence is the evidence of absence the Decision names (its digest is the Decision's absence_digest); the package retains it.
	Absence json.RawMessage `json:"absence"`
	// ModuleInput is the request of the module's create operation (its plan, desired state and target). The module builds the
	// proposal from it; the caller supplies no request of its own.
	ModuleInput json.RawMessage `json:"module_input"`
	// Request is not accepted: a request of the caller's own is refused rather than ignored, so a caller that still sends one learns
	// that it is not what gets written.
	Request json.RawMessage `json:"request"`
}

// readBody reads and bounds a request body.
func (s *relayServer) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST method is allowed")
		return nil, false
	}
	if writeKinds == nil {
		writeError(w, http.StatusServiceUnavailable, "controlled_write_not_configured", "the controlled write is not configured on this relay")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, s.config.MaxJSONInputSize+1))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_error", "Failed to read request")
		return nil, false
	}
	defer r.Body.Close()
	if int64(len(body)) > s.config.MaxJSONInputSize {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body too large")
		return nil, false
	}
	return body, true
}

// controlledWriteCreateHandler handles POST /v1/controlled-write/create: the create of an object that does not exist, through the same
// controller, ledger, sender and Approval verification as the update route.
func (s *relayServer) controlledWriteCreateHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteCreateRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	if wf := k.files; wf == nil || wf.createOperation == "" {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: controlledwrite.CodeCreateNotConfigured, Detail: "no create target is pinned"}})
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, k.files.createOperation, cabinet.EffectExternalWrite)
	if !ok {
		return
	}
	if len(req.Request) != 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "REQUEST_NOT_ACCEPTED",
			Detail: "the request of a create is built by the module: send module_input, not request"}})
		return
	}
	proposal, ok := proposeWrite(w, r.Context(), req.ModuleID, k.files.createOperation, req.ModuleInput)
	if !ok {
		return
	}
	in := controlledwrite.CreateInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), SCSRaw: bytes.Clone(req.SCS), Module: *proposal}
	out, info, err := k.writer.ExecuteCreate(withWriteGrant(context.WithoutCancel(r.Context()), grant), in)
	if d, ok := err.(*controlledwrite.Denial); ok && out == nil {
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Realization: string(d.Realization), Detail: d.Detail}})
		return
	}
	if out == nil {
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the controlled write failed")
		return
	}
	status := http.StatusOK
	if out.State == controlledwrite.StateUncertain {
		status = http.StatusAccepted
	}
	resp := map[string]any{"state": out.State, "succeeded": out.Succeeded(), "conflict": out.Conflict, "reason": out.Reason, "record": out.Record, "module": grant}
	if d, ok := err.(*controlledwrite.Denial); ok {
		resp["error"] = controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}
		status = http.StatusInternalServerError
	}
	if out.State == controlledwrite.StateUncertain && info != nil {
		if rep := k.files.writeAttempt(out, in, info, bytes.Clone(req.Absence), grant); rep != nil {
			resp["attempt"] = rep
		}
	}
	if out.State == controlledwrite.StateCompleted && info != nil {
		rep := k.files.publishPackage(m5evidence.KindCreate, out.Record.ApprovalDigest, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
			return pkgwriter.WriteCreate(dir, out, pkgwriter.Create{Input: in, Info: info, Contract: k.files.contract, Absence: bytes.Clone(req.Absence), Sent: out.Sent}, m, v)
		})
		if rep != nil {
			resp["package"] = rep
		}
	}
	writeJSONStatus(w, status, resp)
}

// controlledWriteResolveRequest is the wire form of POST /v1/controlled-write/resolve.
type controlledWriteResolveRequest struct {
	// Kind names the resource kind the request is for; it may be left out only when one kind is configured.
	Kind     string          `json:"kind"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	// EvidenceBase64 is the retained evidence, exactly as the Decision's evidence_digest names it.
	EvidenceBase64 string `json:"evidence_base64"`
}

// controlledWriteResolveHandler handles POST /v1/controlled-write/resolve: the closing of one uncertain write. The Approval, the evidence
// digest and the judge are three separate conditions; without a judge nothing resolves.
func (s *relayServer) controlledWriteResolveHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteResolveRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindFor(w, req.Kind, req.Decision)
	if !ok {
		return
	}
	evidence, err := base64.StdEncoding.Strict().DecodeString(req.EvidenceBase64)
	if err != nil || len(evidence) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_field", "evidence_base64 is not standard base64 of a document")
		return
	}
	in := controlledwrite.ResolveInput{DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), Evidence: evidence}
	resp := map[string]any{}
	if rd, perr := approval.ParseResolutionDecision(in.DecisionRaw); perr == nil && k.del != nil && strings.HasPrefix(rd.Target, k.del.op+"|delete@") {
		s.resolveDeleteHandler(w, k, in, rd)
		return
	}
	if rd, perr := approval.ParseResolutionDecision(in.DecisionRaw); perr == nil {
		if handles, isUpdate := requestResolution(k, rd); handles {
			s.resolveRequestHandler(w, k, in, rd, isUpdate)
			return
		}
	}
	var attempt *pkgwriter.Attempt
	// With a package directory the original attempt must be on hand and must be the one this Decision names, before the judge or
	// the ledger is touched: a resolution that cannot be tied to its attempt is not accepted.
	if k.files != nil && k.files.packageDir != "" {
		rd, perr := approval.ParseResolutionDecision(in.DecisionRaw)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid_field", "decision is not a resolution decision")
			return
		}
		att, ad, aerr := k.files.loadAttempt(rd)
		if aerr == nil {
			aerr = k.files.attachRead(att, evidence)
		}
		if aerr != nil {
			writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "resolution", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: aerr.Error()}})
			return
		}
		attempt = att
		resp["attempt_digest"] = ad
	}
	if err := k.writer.Resolve(in); err != nil {
		if d, ok := err.(*controlledwrite.Denial); ok {
			writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Realization: string(d.Realization), Detail: d.Detail}})
			return
		}
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the resolution failed")
		return
	}
	resp["resolved"] = true
	ap, perr := approval.ParseApproval(in.ApprovalRaw)
	if perr == nil {
		if dg, derr := ap.Payload.Digest(); derr == nil {
			if rep := k.files.publishPackage(m5evidence.KindResolution, dg, func(dir string, m pkgwriter.Material, v pkgwriter.Verifier) error {
				return pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in, Attempt: attempt}, m, v)
			}); rep != nil {
				resp["package"] = rep
			}
		}
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// resolveDeleteHandler resolves an UNCERTAIN delete: whether the provider accepted the request, by the host's own record of the request. It
// is one statement; that the object is gone, and that the logical target is free, are two more, each by its own evidence and Approval
// (/absence and /close). The resolution is tied to the delete's own attempt before the judge or the ledger is touched.
func (s *relayServer) resolveDeleteHandler(w http.ResponseWriter, k *writeKind, in controlledwrite.ResolveInput, rd *approval.ResolutionDecision) {
	wf := k.files
	if wf != nil && wf.packageDir != "" {
		att, _, err := wf.loadDeleteAttempt(rd.UncertainApprovalDigest)
		if err == nil && (att.State != string(controlledwrite.StateUncertain) || att.DecisionDigest != rd.UncertainDecisionDigest) {
			err = fmt.Errorf("the attempt record is of a delete that is %s, or of another Decision", att.State)
		}
		if err != nil {
			writeJSONStatus(w, http.StatusConflict, map[string]any{"error": controlledWriteError{Stage: "resolution", Code: "ATTEMPT_EVIDENCE_MISSING", Detail: err.Error()}})
			return
		}
	}
	if err := k.writer.Resolve(in); err != nil {
		if d, ok := err.(*controlledwrite.Denial); ok {
			writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Realization: string(d.Realization), Detail: d.Detail}})
			return
		}
		writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the resolution failed")
		return
	}
	resp := map[string]any{"resolved": true, "outcome": rd.Outcome, "delete_approval_digest": rd.UncertainApprovalDigest}
	if err := wf.writeDeleteResolution(rd, in); err != nil {
		// the ledger is final; without the record the delete cannot be closed into a package, and /absence and /close refuse it
		resp["resolution_record_error"] = err.Error()
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

// controlledWriteReferencesRequest is the wire form of POST /v1/controlled-write/references.
type controlledWriteReferencesRequest struct {
	// Kind names the kind of the create the desired state is for.
	Kind string          `json:"kind"`
	SCS  json.RawMessage `json:"scs"`
}

// controlledWriteReferencesHandler handles POST /v1/controlled-write/references: the provider identifiers the ledger's bindings give for the
// references of a desired state, as the controller of the kind would resolve them at the create. It reads the ledger and records nothing. The
// operator builds the module's plan on them; a create whose body carries any other identifier is refused by the controller, which resolves
// again from the desired state the Decision digests, so the answer is a convenience and never an authority.
func (s *relayServer) controlledWriteReferencesHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWriteReferencesRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	k, ok := kindForOps(w, req.Kind)
	if !ok {
		return
	}
	scs, err := realizationrel.ParseSCS(req.SCS)
	if err != nil {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageBinding, Code: string(realizationrel.CodeOf(err)), Detail: err.Error()}})
		return
	}
	_, refs, derr := k.writer.ResolveReferences(scs)
	if derr != nil {
		d, _ := derr.(*controlledwrite.Denial)
		if d == nil {
			writeError(w, http.StatusInternalServerError, "controlled_write_failed", "the references could not be resolved")
			return
		}
		writeJSONStatus(w, denialStatus(d), map[string]any{"error": controlledWriteError{Stage: d.Stage, Code: d.Primary(), Detail: d.Detail}})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"kind": k.name, "references": refs})
}
