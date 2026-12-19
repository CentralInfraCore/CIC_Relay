package main

import (
	"bytes"
	"centralrelay/core/cabinet"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/strictjson"
)

// The operator's controlled-write configuration (M5 WP5). Every value is the operator's trust domain: none of it is read from a
// Decision, an Approval or a module. CIC_CONTROLLED_WRITE_DIR switches the feature on; without it the route answers 503.
const (
	// controlledWriteDirEnv is the directory of the approval consumption ledger (required to enable the feature).
	controlledWriteDirEnv = "CIC_CONTROLLED_WRITE_DIR"
	// controlledWriteContractEnv is the path of the member contract document.
	controlledWriteContractEnv = "CIC_CONTROLLED_WRITE_CONTRACT"
	// controlledWritePinsEnv is the comma-separated list of member_contract_digest values the operator pins.
	controlledWritePinsEnv = "CIC_CONTROLLED_WRITE_CONTRACT_PINS"
	// controlledWriteEvidenceDirEnv is the directory of measurement evidence artifacts, named <hex digest>.json.
	controlledWriteEvidenceDirEnv = "CIC_CONTROLLED_WRITE_EVIDENCE_DIR"
	// controlledWriteTargetEnv is the path of the pinned write target document.
	controlledWriteTargetEnv = "CIC_CONTROLLED_WRITE_TARGET"
	// approverKeysEnv is the path of the approver public keys: a JSON object of key_id to base64 DER SubjectPublicKeyInfo.
	approverKeysEnv = "CIC_APPROVER_KEYS"
	// changeWriterKeyEnv is the key_id of the writer principal, which can never be an approver.
	changeWriterKeyEnv = "CIC_CHANGE_WRITER_KEY_ID"
)

// controlledWriter is the controller the execute route runs; nil unless loadControlledWrite configured it.
var controlledWriter *controlledwrite.Controller

// controlledWriteLedger is the ledger of controlledWriter, kept to close it; nil when not configured.
var controlledWriteLedger *approvalledger.Ledger

// controlledWriteSender is the provider seam of the controlled write. This build wires no real provider (the real OCI sender
// is a later work package that needs its own owner decision), so it is nil, and a configured controller then refuses every
// execution with SENDER_UNAVAILABLE before it reserves anything. Tests install the synthetic provider here.
var controlledWriteSender controlledwrite.Sender

// controlledWriteSenderTap, when set, wraps the sender the controller is given. It exists only so that a test can lose an answer between the
// host and the controller (the host has kept its record; the controller never sees the answer). Nothing in the relay assigns it.
var controlledWriteSenderTap func(controlledwrite.Sender) controlledwrite.Sender

// digestFormRE is the closed digest form, used to keep an evidence file name free of path elements.
var digestFormRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// targetDoc is the wire form of the pinned write target document.
type targetDoc struct {
	Operation     string `json:"operation"`
	Method        string `json:"method"`
	PathTemplate  string `json:"path_template"`
	BindingDigest string `json:"binding_digest"`
}

// readStrictFile reads a file and refuses a duplicate member anywhere in it.
func readStrictFile(path string, shape *strictjson.Shape) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied trust-domain path
	if err != nil {
		return nil, err
	}
	if err := strictjson.Scan(raw, shape); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return raw, nil
}

// loadApproverVerifier reads the approver public keys of the operator. The key_id of each entry must be the digest of the
// key material, which approval.ECDSAP256Verifier enforces on every verification.
func loadApproverVerifier(path string) (approval.ECDSAP256Verifier, error) {
	raw, err := readStrictFile(path, &strictjson.Shape{Free: true})
	if err != nil {
		return approval.ECDSAP256Verifier{}, fmt.Errorf("%s: %w", approverKeysEnv, err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return approval.ECDSAP256Verifier{}, fmt.Errorf("%s: want a non-empty object of key_id to base64 DER SubjectPublicKeyInfo", approverKeysEnv)
	}
	v := approval.ECDSAP256Verifier{SPKI: map[string][]byte{}}
	for id, b64 := range m {
		der, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil || len(der) == 0 {
			return approval.ECDSAP256Verifier{}, fmt.Errorf("%s: the key %q is not standard base64", approverKeysEnv, id)
		}
		v.SPKI[id] = der
	}
	return v, nil
}

// evidenceDirSource serves measurement evidence artifacts from the operator's directory; a digest that is not in the closed
// form is never turned into a path.
func evidenceDirSource(dir string) controlledwrite.EvidenceSource {
	if dir == "" {
		return nil
	}
	return func(digest string) ([]byte, bool) {
		if !digestFormRE.MatchString(digest) {
			return nil, false
		}
		b, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(digest, "sha256:")+".json")) // #nosec G304 -- closed-form digest inside the operator's directory
		return b, err == nil
	}
}

// loadControlledWrite builds the controlled-write controller from the operator's configuration. Unset
// (CIC_CONTROLLED_WRITE_DIR empty): nothing changes. Set: a trust bundle must have been admitted (loadTrustBundle), the
// contract, its pins, the target and the approver keys are required, the contract goes through controlledwrite.AdmitContract
// (pin, evidence, unmeasured refusal), and the ledger is opened. Any failure is an error and the caller stops the start-up.
func loadControlledWrite(logger *logrus.Logger, now func() time.Time) error {
	dir := strings.TrimSpace(os.Getenv(controlledWriteDirEnv))
	if dir == "" {
		return nil
	}
	if admittedApprovalTrust == nil {
		return fmt.Errorf("%s is set but no trust bundle was admitted: an Approval is verified against the admitted bundle only", controlledWriteDirEnv)
	}
	contractPath := strings.TrimSpace(os.Getenv(controlledWriteContractEnv))
	targetPath := strings.TrimSpace(os.Getenv(controlledWriteTargetEnv))
	keysPath := strings.TrimSpace(os.Getenv(approverKeysEnv))
	writerKey := strings.TrimSpace(os.Getenv(changeWriterKeyEnv))
	var pins []string
	for _, p := range strings.Split(os.Getenv(controlledWritePinsEnv), ",") {
		if p = strings.TrimSpace(p); p != "" {
			pins = append(pins, p)
		}
	}
	if contractPath == "" || targetPath == "" || keysPath == "" || writerKey == "" || len(pins) == 0 {
		return fmt.Errorf("%s needs %s, %s, %s, %s and %s", controlledWriteDirEnv, controlledWriteContractEnv, controlledWritePinsEnv, controlledWriteTargetEnv, approverKeysEnv, changeWriterKeyEnv)
	}
	contractRaw, err := os.ReadFile(contractPath) // #nosec G304 -- operator-supplied path
	if err != nil {
		return fmt.Errorf("%s: %w", controlledWriteContractEnv, err)
	}
	contract, err := controlledwrite.AdmitContract(contractRaw, pins, evidenceDirSource(strings.TrimSpace(os.Getenv(controlledWriteEvidenceDirEnv))))
	if err != nil {
		return fmt.Errorf("member contract admission: %w", err)
	}
	traw, err := readStrictFile(targetPath, &strictjson.Shape{Keys: map[string]*strictjson.Shape{"operation": nil, "method": nil, "path_template": nil, "binding_digest": nil},
		Required: []string{"operation", "method", "path_template", "binding_digest"}})
	if err != nil {
		return fmt.Errorf("%s: %w", controlledWriteTargetEnv, err)
	}
	var td targetDoc
	if err := json.Unmarshal(traw, &td); err != nil {
		return fmt.Errorf("%s: %w", controlledWriteTargetEnv, err)
	}
	verifier, err := loadApproverVerifier(keysPath)
	if err != nil {
		return err
	}
	ct, judge, err := loadControlledWriteExtras(contractRaw, verifier.SPKI, dir, now)
	if err != nil {
		return err
	}
	controlledWriteUpdateOperation = td.Operation
	reqJudges, err := loadRequestJudges(ct, td)
	if err != nil {
		return err
	}
	controlledWriteRequestJudges = reqJudges
	sender := controlledWriteSender
	if sender == nil {
		if sender, err = buildControlledWriteSender(); err != nil {
			return err
		}
	}
	if controlledWriteSenderTap != nil {
		sender = controlledWriteSenderTap(sender)
	}
	led, err := approvalledger.Open(dir)
	if err != nil {
		return fmt.Errorf("approval ledger: %w", err)
	}
	trust := admittedApprovalTrust
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: contract, Ledger: led,
		Target: controlledwrite.Target{Operation: td.Operation, Method: td.Method, PathTemplate: td.PathTemplate, BindingDigest: td.BindingDigest},
		View: func() (approval.View, error) {
			return trust.view(verifier, writerKey), nil
		},
		Sender: sender, Now: now, CreateTarget: ct, Judge: judge, DeleteTarget: deleteTargetOf(controlledWriteDelete), AbsenceJudge: absenceJudgeOf(controlledWriteDelete), DeleteJudge: deleteJudgeOf(controlledWriteDelete),
		CreateRequestJudge: createRequestJudgeOf(reqJudges), UpdateRequestJudge: updateRequestJudgeOf(reqJudges), UpdateStateJudge: updateStateJudgeOf(reqJudges), AdoptJudge: adoptJudgeOf(controlledWriteDelete),
	})
	if err != nil {
		_ = led.Close()
		return err
	}
	controlledWriter, controlledWriteLedger = c, led
	logger.WithFields(logrus.Fields{"contract": contract.ID(), "measured": contract.Measured(), "sender_configured": sender != nil}).
		Info("controlled write configured (Approval verified against the admitted trust bundle)")
	return nil
}

// controlledWriteRequest is the wire form of POST /v1/controlled-write/execute. The four documents are passed as the exact
// bytes the caller sent: the digests the host checks are computed from them, never from the caller's claims.
type controlledWriteRequest struct {
	// ModuleID is the admitted module whose operation this write is; the host asks the cabinet whether it may.
	ModuleID string          `json:"module_id"`
	Decision json.RawMessage `json:"decision"`
	Approval json.RawMessage `json:"approval"`
	SCS      json.RawMessage `json:"scs"`
	Observed json.RawMessage `json:"observed"`
	// ModuleInput is the request of the module's update operation (its plan, desired state, the observed state it is made against and
	// the target). The module builds the proposal from it.
	ModuleInput json.RawMessage `json:"module_input"`
	// Request is not accepted: a provider request of the caller's own is refused rather than ignored.
	Request json.RawMessage `json:"request"`
}

// controlledWriteError is the error body of the execute route.
type controlledWriteError struct {
	Stage       string `json:"stage"`
	Code        string `json:"code"`
	Realization string `json:"realization_code,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// writeJSONStatus writes v as the JSON body of an answer with the given status.
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// denialStatus maps the stage of a refusal to an HTTP status: an unauthorized Approval is 403, a missing provider 503, and
// every other refusal is a request the host will not carry out, 422.
func denialStatus(d *controlledwrite.Denial) int {
	switch {
	case d.Stage == controlledwrite.StageAuthorization:
		return http.StatusForbidden
	case d.Code == controlledwrite.CodeSenderUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusUnprocessableEntity
}

// controlledWriteHandler handles POST /v1/controlled-write/execute: the single runtime entry of the controlled write. It
// decodes the request and hands it to the configured controller, which runs Approval verification (the eight normative steps
// against the admitted trust bundle and its retained history), the digest bindings, the host-side derivation and enforcement,
// the ledger reservation and only then the provider sender.
func (s *relayServer) controlledWriteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST method is allowed")
		return
	}
	if controlledWriter == nil {
		writeError(w, http.StatusServiceUnavailable, "controlled_write_not_configured", "the controlled write is not configured on this relay")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, s.config.MaxJSONInputSize+1))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_error", "Failed to read request")
		return
	}
	defer r.Body.Close()
	if int64(len(body)) > s.config.MaxJSONInputSize {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body too large")
		return
	}
	var req controlledWriteRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	grant, ok := authorizeModule(w, req.ModuleID, controlledWriteUpdateOperation, cabinet.EffectExternalWrite)
	if !ok {
		return
	}
	if len(req.Request) != 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "REQUEST_NOT_ACCEPTED",
			Detail: "the request of an update is built by the module: send module_input, not request"}})
		return
	}
	proposal, ok := proposeWrite(w, r.Context(), req.ModuleID, controlledWriteUpdateOperation, req.ModuleInput)
	if !ok {
		return
	}
	in := controlledwrite.Input{
		DecisionRaw: bytes.Clone(req.Decision), ApprovalRaw: bytes.Clone(req.Approval), SCSRaw: bytes.Clone(req.SCS), ObservedRaw: bytes.Clone(req.Observed), Module: *proposal,
	}
	out, err := controlledWriter.Execute(withWriteGrant(context.WithoutCancel(r.Context()), grant), in)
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
	if out.State == controlledwrite.StateCompleted || out.State == controlledwrite.StateUncertain {
		if rep := controlledWriteFiles.writeUpdateAttempt(out, in, grant); rep != nil {
			resp["attempt"] = rep
		}
	}
	writeJSONStatus(w, status, resp)
}

// closeControlledWrite releases the ledger lock of a configured controller.
func closeControlledWrite() {
	if controlledWriteLedger != nil {
		_ = controlledWriteLedger.Close()
		controlledWriteLedger, controlledWriter = nil, nil
	}
	controlledWriteFiles, controlledWriteObserver, controlledWriteReadPins, controlledWriteUpdateOperation, controlledWriteDelete = nil, nil, nil, "", nil
	controlledWriteRequestJudges, controlledWriteJudgeDoc = nil, nil
}
