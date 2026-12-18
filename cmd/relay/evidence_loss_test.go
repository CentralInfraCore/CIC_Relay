package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

func nativeEcho(t *testing.T) *cabinet.ModuleDescriptor {
	t.Helper()
	m, err := cabinet.NewModuleDescriptor(context.Background(), cabinet.BaseBlock{Name: "core.test", Version: "1.0"}, "native/test", nil, nil, nil)
	require.NoError(t, err)
	m.NativeImpl = cabinet.NativeFunctions{"echo": cabinet.CoreEcho}
	return m
}

type brokenRecorder struct{}

func (brokenRecorder) Record(context.Context, string, interface{}) error {
	return errors.New("no space")
}

// unsealableSource gives every module an identity that no artifact can be sealed with.
type unsealableSource struct{ cabinet.TraceV2Source }

func (s unsealableSource) ExecutedIdentity(m *cabinet.ModuleDescriptor, op string) (cabinet.ExecutedIdentityV2, bool) {
	id, ok := s.TraceV2Source.ExecutedIdentity(m, op)
	id.ArtifactDigest = "not-a-digest"
	return id, ok
}

// A provider step whose execution could not be recorded is refused before anything is signed or sent.
func TestAnUnrecordableProviderWorkflowNeverSends(t *testing.T) {
	for name, setup := range map[string]sendSetup{
		"a step without an executed identity": {after: []*cabinet.ModuleDescriptor{nativeEcho(t)}},
		"evidence required, V2 recording off": {noV2: true, options: []cabinet.CabinetOption{cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(&countingRecorder{})}},
		"evidence required, no recorder":      {options: []cabinet.CabinetOption{cabinet.WithEvidenceRequired(true)}},
	} {
		t.Run(name, func(t *testing.T) {
			run, doer, sg, err := trySendE2EWith(t, sendHost, "GET", "observe", true, setup)
			var gate *cabinet.ProfileGateError
			require.ErrorAs(t, err, &gate)
			assert.Equal(t, cabinet.CodeEvidenceNotRecordable, gate.Code)
			assert.False(t, cabinet.IsEvidenceRequired(err), "refused, not executed without evidence")
			assert.Zero(t, doer.calls)
			assert.Nil(t, sg.gotData, "nothing was signed")
			assert.Nil(t, run.art)
		})
	}
}

// After an authorized send, evidence that is not built or not stored is never a success, with evidence required or not, and
// the relay does not repeat the send. The error says whether the run completed or its outcome is unknown.
func TestLostEvidenceAfterASendIsNotSuccess(t *testing.T) {
	diskFull := errors.New("disk full")
	required := []cabinet.CabinetOption{cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(&countingRecorder{})}
	badAnswer := `{"data":{"unexpected":true},"error":null}`
	for name, c := range map[string]struct {
		setup         sendSetup
		indeterminate bool
		chain         bool
	}{
		"the artifact is not stored":                    {sendSetup{sinkErr: diskFull}, false, true},
		"the artifact is not stored, evidence required": {sendSetup{sinkErr: diskFull, options: required}, false, true},
		"the artifact is not built":                     {sendSetup{source: func(s cabinet.TraceV2Source) cabinet.TraceV2Source { return unsealableSource{s} }}, false, false},
		"the run fails after the send, not stored":      {sendSetup{sinkErr: diskFull, response: badAnswer}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, doer, _, err := trySendE2EWith(t, sendHost, "GET", "observe", true, c.setup)
			var lost *cabinet.EvidenceRequiredError
			require.ErrorAs(t, err, &lost)
			assert.Equal(t, c.indeterminate, lost.Indeterminate)
			assert.Equal(t, cabinet.ProofErrEvidenceNotStored, lost.ErrorCode)
			assert.Equal(t, c.chain, lost.ChainHash != "")
			assert.Equal(t, 1, doer.calls, "sent once, never repeated")

			w := httptest.NewRecorder()
			writeEvidenceRequired(w, err)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			var body map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, false, body["retry_safe"])
			if c.indeterminate {
				assert.Equal(t, "indeterminate", body["execution"])
				assert.NotContains(t, body, "execution_completed", "neither outcome is claimed")
			} else {
				assert.Equal(t, "completed", body["execution"])
				assert.Equal(t, true, body["execution_completed"])
			}
		})
	}
}

// The run's own failure stays its answer when its evidence was kept.
func TestAFailedSendWithStoredEvidenceKeepsItsError(t *testing.T) {
	run, doer, _, err := trySendE2EWith(t, sendHost, "GET", "observe", true, sendSetup{response: `{"data":{"unexpected":true},"error":null}`})
	require.Error(t, err)
	assert.False(t, cabinet.IsEvidenceRequired(err))
	assert.Equal(t, 1, doer.calls)
	require.NotNil(t, run.art)
	assert.NotEqual(t, cabinet.ExecutionSucceeded, run.art.Outcome.Execution)
}

// A V1 record that fails after the steps completed does not turn a completed step into a failed one in the V2 artifact.
func TestAFailedV1RecordDoesNotFalsifyTheV2Artifact(t *testing.T) {
	run, doer, _, err := trySendE2EWith(t, sendHost, "GET", "observe", true,
		sendSetup{options: []cabinet.CabinetOption{cabinet.WithEvidenceRequired(true), cabinet.WithRecorder(brokenRecorder{})}})
	var lost *cabinet.EvidenceRequiredError
	require.ErrorAs(t, err, &lost)
	assert.False(t, lost.Indeterminate)
	assert.Equal(t, cabinet.ProofErrRecordFailed, lost.ErrorCode)
	assert.Equal(t, 1, doer.calls)
	require.NotNil(t, run.art)
	assert.Equal(t, cabinet.ExecutionSucceeded, run.art.Outcome.Execution)
	assert.Equal(t, cabinet.ExecutionSucceeded, run.art.Steps[0].Outcome.Execution)
	assert.NotNil(t, run.art.Steps[0].OutputDigest)
}
