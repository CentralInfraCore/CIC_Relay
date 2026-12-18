package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/merkle"
)

type executionRoute struct {
	path    string
	body    map[string]any
	handler func(*relayServer) http.HandlerFunc
}

// executionRoutes are the routes that run a workflow, each with a request that reaches the execution.
func executionRoutes(setWorkflow string, setPayload map[string]any) map[string]executionRoute {
	return map[string]executionRoute{
		"set": {"/set", map[string]any{"workflow_id": setWorkflow, "payload": setPayload},
			func(s *relayServer) http.HandlerFunc { return s.setHandler }},
		"compile": {"/v1/schema/compile", map[string]any{"schema": "postgresql", "version": "v0.18.dev"},
			func(s *relayServer) http.HandlerFunc { return s.compileHandler }},
		"pipeline": {"/v1/schemas/pipeline", map[string]any{"schema": "postgresql", "version": "v0.18.dev", "repo_url": "https://example.invalid/r", "branch": "main"},
			func(s *relayServer) http.HandlerFunc { return s.pipelineHandler }},
		"repo": {"/v1/repo/ci", map[string]any{"repo_url": "https://example.invalid/r", "branch": "main", "artifact_output": "out"},
			func(s *relayServer) http.HandlerFunc { return s.repoCIHandler }},
	}
}

func call(t *testing.T, svc cabinet.Cabinet, r executionRoute) (int, map[string]any) {
	t.Helper()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	s := &relayServer{api: svc, config: &config{MaxJSONInputSize: 1 << 20}, logger: logger}
	raw, err := json.Marshal(r.body)
	require.NoError(t, err)
	op := cabinet.WithPrincipal(context.Background(), cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService})
	w := httptest.NewRecorder()
	r.handler(s)(w, httptest.NewRequest(http.MethodPost, r.path, bytes.NewReader(raw)).WithContext(op))
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	return w.Code, body
}

// One execution state has one answer, whichever route ran the workflow.
func TestEveryExecutionRouteAnswersAStateAlike(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		status int
		fields map[string]any
	}{
		"completed, evidence lost": {&cabinet.EvidenceRequiredError{ChainHash: "ab", ErrorCode: cabinet.ProofErrRecordFailed}, 503,
			map[string]any{"code": "evidence_required", "execution": "completed", "execution_completed": true, "retry_safe": false, "chain_hash": "ab"}},
		"indeterminate": {&cabinet.EvidenceRequiredError{ErrorCode: cabinet.ProofErrEvidenceNotStored, Indeterminate: true}, 503,
			map[string]any{"code": "evidence_required", "execution": "indeterminate", "retry_safe": false}},
		"refused":      {fmt.Errorf("%w: refused", cabinet.ErrInvalid), 400, map[string]any{"code": "invalid_request"}},
		"unauthorized": {cabinet.ErrUnauthorized, 401, map[string]any{"code": "unauthorized"}},
		"timeout":      {cabinet.ErrTimeout, 504, map[string]any{"code": "timeout"}},
		"failed":       {errors.New("boom"), 500, map[string]any{"code": "internal_error"}},
	} {
		for route, r := range executionRoutes("wf@1.0", nil) {
			t.Run(name+"/"+route, func(t *testing.T) {
				api := new(mockCabinetService)
				api.On("GetWorkflow", mock.Anything).Return(&cabinet.Workflow{}, nil)
				api.On("Setx", mock.Anything, mock.Anything).Return(nil, c.err)
				status, body := call(t, api, r)
				assert.Equal(t, c.status, status)
				for k, v := range c.fields {
					assert.Equal(t, v, body[k], k)
				}
				if c.fields["execution"] != "completed" {
					assert.NotContains(t, body, "execution_completed")
				}
			})
		}
	}
}

func registeredService(t *testing.T, signer *messageSigner, options ...cabinet.CabinetOption) cabinet.Cabinet {
	t.Helper()
	ctx := context.Background()
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), cabinet.NewMemModuleStore(), cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5},
		append(options, cabinet.WithProtectedModules(protectedModuleIDs...))...)
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	require.NoError(t, registerNativeComponents(ctx, svc, &PKIAssets{}, merkle.BuildContext{}, signer, &config{SchemaBuildDir: t.TempDir()}))
	return svc
}

// The compile route with its real workflow: the signature was made and the record failed, which is not a refusal.
func TestCompileWithALostRecordSaysItRan(t *testing.T) {
	signer := &messageSigner{}
	svc := registeredService(t, signer, cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(brokenRecorder{}))
	status, body := call(t, svc, executionRoutes("", nil)["compile"])
	assert.Equal(t, 503, status, body)
	assert.Equal(t, "completed", body["execution"])
	assert.Equal(t, false, body["retry_safe"])
	assert.Len(t, signer.messages, 1, "signed once")
}

// The git-based routes stay refused before their first step; the unified answer does not enable them.
func TestTheGitRoutesStayRefused(t *testing.T) {
	signer := &messageSigner{}
	svc := registeredService(t, signer)
	for _, route := range []string{"pipeline", "repo"} {
		status, body := call(t, svc, executionRoutes("", nil)[route])
		assert.Equal(t, 400, status, route)
		assert.Contains(t, body["error"], cabinet.CodeNativeGitRefused, route)
	}
	assert.Empty(t, signer.messages)
}

// A refusal by a gate keeps the code field invalid_request; its own code is in the error text.
func TestAGateRefusalNamesItsCodeInTheErrorText(t *testing.T) {
	run, _, _, _ := trySendE2EWith(t, sendHost, "GET", "observe", true, sendSetup{noV2: true})
	status, body := call(t, run.svc, executionRoutes(run.wfID, observeInput(t))["set"])
	assert.Equal(t, 400, status)
	assert.Equal(t, "invalid_request", body["code"])
	assert.Contains(t, body["error"], cabinet.CodeEvidenceNotRecordable)
}

// A run that fails after the signing component was called is not a plain failure: no evidence of it is kept.
func TestAFailureAfterSigningIsIndeterminate(t *testing.T) {
	records := &countingRecorder{}
	for name, options := range map[string][]cabinet.CabinetOption{
		"recording off":        nil,
		"evidence required":    {cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(records)},
		"V2 recording enabled": {cabinet.WithTraceV2(newTraceSource(newIdentityRegistry(), "prod", nil), func(context.Context, *cabinet.ProofArtifactV2) error { return nil })},
	} {
		for order, steps := range map[string][]string{
			"fails after":  {"cic.artifact.sign@1.0.sign(input)", "cic.source.assert@1.0.assert(input)"},
			"fails before": {"cic.source.assert@1.0.assert(input)", "cic.artifact.sign@1.0.sign(input)"},
		} {
			t.Run(name+"/"+order, func(t *testing.T) {
				signer := &messageSigner{}
				svc := registeredService(t, signer, options...)
				wf, err := cabinet.NewWorkflow(context.Background(), cabinet.WorkflowIdentity{Version: "1.0"},
					cabinet.WorkflowConfig{Name: "wf.then", Steps: steps}, cabinet.WorkflowSigning{})
				require.NoError(t, err)
				require.NoError(t, svc.PutWorkflow(wf))
				status, body := call(t, svc, executionRoutes(wf.ID(), map[string]any{"raw_artifact": "x", "source_assertion": "garbage"})["set"])
				if order == "fails before" {
					assert.Equal(t, 500, status, body)
					assert.Empty(t, signer.messages)
					return
				}
				assert.Equal(t, 503, status, body)
				assert.Equal(t, "indeterminate", body["execution"])
				assert.Equal(t, false, body["retry_safe"])
				assert.Len(t, signer.messages, 1)
				assert.Zero(t, records.records, "no V1 record of a failed run")
			})
		}
	}
}

// A completed run says the same about its evidence on every route: a lost record is visible wherever the run was started.
func TestEveryExecutionRouteReportsTheEvidenceOfACompletedRun(t *testing.T) {
	for name, proof := range map[string]*cabinet.ProofStatus{
		"stored":      {Persisted: true, Commit: "c0"},
		"no recorder": {ErrorCode: cabinet.ProofErrRecorderNotConfigured},
		"lost":        {ErrorCode: cabinet.ProofErrRecordFailed},
	} {
		want := map[string]any{"persisted": proof.Persisted}
		if proof.Commit != "" {
			want["commit"] = proof.Commit
		}
		if proof.ErrorCode != "" {
			want["error_code"] = proof.ErrorCode
		}
		for route, r := range executionRoutes("wf@1.0", nil) {
			t.Run(name+"/"+route, func(t *testing.T) {
				api := new(mockCabinetService)
				api.On("GetWorkflow", mock.Anything).Return(&cabinet.Workflow{}, nil)
				api.On("Setx", mock.Anything, mock.Anything).Return(&cabinet.SetResponse{Proof: proof}, nil)
				status, body := call(t, api, r)
				assert.Equal(t, 200, status, body)
				assert.Equal(t, want, body["proof"])
			})
		}
	}
}

// The compile route with its real workflow and no required evidence: it succeeds and says the record is missing.
func TestCompileSaysTheRecordIsMissing(t *testing.T) {
	for code, options := range map[string][]cabinet.CabinetOption{
		cabinet.ProofErrRecorderNotConfigured: nil,
		cabinet.ProofErrRecordFailed:          {cabinet.WithRecorder(brokenRecorder{})},
	} {
		signer := &messageSigner{}
		status, body := call(t, registeredService(t, signer, options...), executionRoutes("", nil)["compile"])
		assert.Equal(t, 200, status, body)
		assert.Equal(t, map[string]any{"persisted": false, "error_code": code}, body["proof"])
		assert.Len(t, signer.messages, 1)
	}
}
