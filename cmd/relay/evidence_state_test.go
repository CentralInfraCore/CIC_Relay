package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/merkle"
)

// With generic dispatch on and ProofTrace V2 recording off no provider step runs, with evidence not required either.
func TestAProviderStepNeedsRecordingOnByDefault(t *testing.T) {
	run, doer, sg, err := trySendE2EWith(t, sendHost, "GET", "observe", true, sendSetup{noV2: true})
	var gate *cabinet.ProfileGateError
	require.ErrorAs(t, err, &gate)
	assert.Equal(t, cabinet.CodeEvidenceNotRecordable, gate.Code)
	assert.Zero(t, doer.calls)
	assert.Nil(t, sg.gotData, "nothing was signed")
	assert.Nil(t, run.art)
}

// A run of the signing component succeeds without a V2 artifact; its response says so, machine-readably.
func TestASigningRunStatesItsMissingV2Evidence(t *testing.T) {
	kept := func(context.Context, *cabinet.ProofArtifactV2) error { return nil }
	failing := func(context.Context, *cabinet.ProofArtifactV2) error { return errors.New("disk full") }
	for name, c := range map[string]struct {
		module string
		sink   cabinet.TraceV2Sink
		code   string
	}{
		"sign, recording on":  {cabinet.SigningComponent, kept, cabinet.EvidenceV2NotBuilt},
		"sign, recording off": {cabinet.SigningComponent, nil, cabinet.EvidenceV2NotEnabled},
		"another native, off": {"core.test@1.0", nil, ""},
		"another native, on":  {"core.test@1.0", failing, cabinet.EvidenceV2NotBuilt},
	} {
		t.Run(name, func(t *testing.T) {
			resp := runNative(t, c.module, c.sink)
			raw, err := json.Marshal(resp)
			require.NoError(t, err)
			var body map[string]any
			require.NoError(t, json.Unmarshal(raw, &body))
			if c.code == "" {
				assert.NotContains(t, body, "evidence_v2")
				return
			}
			assert.Equal(t, map[string]any{"stored": false, "code": c.code}, body["evidence_v2"])
		})
	}
}

// runNative runs one of the relay's registered native components as an authenticated operator.
func runNative(t *testing.T, module string, sink cabinet.TraceV2Sink) *cabinet.SetResponse {
	t.Helper()
	ctx := context.Background()
	options := []cabinet.CabinetOption{cabinet.WithProtectedModules(protectedModuleIDs...)}
	if sink != nil {
		options = append(options, cabinet.WithTraceV2(newTraceSource(newIdentityRegistry(), "prod", nil), sink))
	}
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), cabinet.NewMemModuleStore(), cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5}, options...)
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	require.NoError(t, registerNativeComponents(ctx, svc, &PKIAssets{}, merkle.BuildContext{}, &messageSigner{}, &config{SchemaBuildDir: t.TempDir()}))
	step := module + ".sign(input)"
	if module != cabinet.SigningComponent {
		step = module + ".echo(input)"
	}
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"},
		cabinet.WorkflowConfig{Name: "wf.state", Steps: []string{step}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	resp, err := svc.Setx(cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService}),
		&cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"raw_artifact": "text"}})
	require.NoError(t, err)
	return resp
}

// Evidence required with recording off refuses a provider workflow even where generic dispatch is off, as accepted before.
func TestEvidenceRequiredRefusesAProviderWorkflowWithoutGenericDispatch(t *testing.T) {
	_, doer, _, err := trySendE2EWith(t, sendHost, "GET", "observe", true, sendSetup{noV2: true, options: []cabinet.CabinetOption{
		cabinet.WithGenericDispatch(false), cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(&countingRecorder{})}})
	var gate *cabinet.ProfileGateError
	require.ErrorAs(t, err, &gate)
	assert.Equal(t, cabinet.CodeEvidenceNotRecordable, gate.Code)
	assert.Zero(t, doer.calls)
}
