package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// afterTheUpdate is the observed projection of the object after the scenario's write: before, with the approved changes applied.
func (x *cwCreate) afterTheUpdate(t *testing.T) map[string]any {
	t.Helper()
	var before map[string]any
	require.NoError(t, json.Unmarshal(x.sc.Input.ObservedRaw, &before))
	for k, c := range x.sc.SCS["changes"].(map[string]any) {
		before[k] = c.(map[string]any)["to"]
	}
	return before
}

func (x *cwCreate) evidence(approvalDigest string, observed any, etag string) (int, map[string]any) {
	return x.post("/v1/controlled-write/update-evidence", map[string]any{"approval_digest": approvalDigest, "observed_after": observed, "etag_after": etag})
}

// An update runs as the create does: the request is the module's, the host compares the host the module names with the pinned one,
// and the attempt is kept whether the write completed or its outcome is unknown.
func TestAnUpdateThroughTheRouteIsTheModulesAndLeavesItsAttempt(t *testing.T) {
	x := newCWCreate(t, true)
	// a provider request of the caller's own is refused, not ignored
	in := x.sc.Input
	code, body := x.post("/v1/controlled-write/execute", map[string]any{"module_id": cwModule, "decision": json.RawMessage(in.DecisionRaw), "approval": json.RawMessage(in.ApprovalRaw),
		"scs": json.RawMessage(in.SCSRaw), "observed": json.RawMessage(in.ObservedRaw), "request": map[string]any{"method": "PUT", "path": "/x"},
		"module_input": map[string]any{}})
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "REQUEST_NOT_ACCEPTED", errCode(body))
	assert.Equal(t, 0, x.snd.calls)
	// no module input at all
	code, body = x.post("/v1/controlled-write/execute", map[string]any{"module_id": cwModule, "decision": json.RawMessage(in.DecisionRaw), "approval": json.RawMessage(in.ApprovalRaw),
		"scs": json.RawMessage(in.SCSRaw), "observed": json.RawMessage(in.ObservedRaw)})
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "MODULE_INPUT_REQUIRED", errCode(body))

	code, body = x.execute()
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Equal(t, 1, x.snd.calls)
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	assert.FileExists(t, filepath.Join(att["path"].(string), "attempt.json"))
	assert.FileExists(t, filepath.Join(att["path"].(string), "observed.json"), "the state the write was made against is kept")
}

// A module that names another host than the pinned one is noticed, for the update and for the create alike: nothing is reserved.
func TestAModuleThatAimsAtAnotherHostIsNoticed(t *testing.T) {
	x := newCWCreate(t, true)
	in := x.sc.Input
	upd := func(host string) (int, map[string]any) {
		return x.post("/v1/controlled-write/execute", map[string]any{"module_id": cwModule, "decision": json.RawMessage(in.DecisionRaw), "approval": json.RawMessage(in.ApprovalRaw),
			"scs": json.RawMessage(in.SCSRaw), "observed": json.RawMessage(in.ObservedRaw),
			"module_input": map[string]any{"test_host": host, "test_request": map[string]any{"method": in.Module.Method, "path": in.Module.Path, "headers": in.Module.Headers, "body_base64": ""}}})
	}
	for _, host := range []string{"evil.example.com", "IAAS.eu-frankfurt-1.oraclecloud.com", "iaas.eu-frankfurt-1.oraclecloud.com.evil.com"} {
		code, body := upd(host)
		assert.Equal(t, http.StatusUnprocessableEntity, code, host)
		assert.Equal(t, "PROPOSAL_HOST_MISMATCH", errCode(body), host)
	}
	x.documents(cwName)
	code, body := x.post("/v1/controlled-write/create", map[string]any{"module_id": cwModule, "decision": json.RawMessage(x.decRaw), "approval": json.RawMessage(x.apRaw), "scs": json.RawMessage(x.scsRaw),
		"absence": json.RawMessage(x.absence), "module_input": map[string]any{"test_host": "evil.example.com", "test_body_base64": ""}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "PROPOSAL_HOST_MISMATCH", errCode(body))
	assert.Equal(t, 0, x.snd.calls, "nothing was sent")
	st, _ := controlledWriteLedger.State(x.approvalDigest)
	assert.Empty(t, string(st), "and nothing was reserved")
}

// The evidence package of an update is written from the attempt and the state after the write, and only when the verifier accepts it. The state
// after is the host's own read of the object: the object as the provider shows it, not as a caller says it looks.
func TestTheUpdateEvidenceNeedsTheStateAfterTheWriteToBeTheStateTheWriteWasToProduce(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pkgDir := controlledWriteFiles.packageDir
	evidence := func(digest string, observed json.RawMessage, etag string) (int, map[string]any) {
		return e.post("/v1/controlled-write/update-evidence", map[string]any{"approval_digest": digest, "observed_after": observed, "etag_after": etag})
	}
	after, afterEtag := e.hostReadAfter(t, afterProviderBody(vcnRenamed), "etag-after-1")

	// an Approval nothing was attempted under
	code, body2 := evidence("sha256:"+strings.Repeat("0", 64), after, afterEtag)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(body2))
	// a state after that the host read, but that is not the one the write was to produce: refused, nothing published
	wrongBody := strings.Replace(afterProviderBody(vcnRenamed), `"freeformTags":{`, `"freeformTags":{"env":"something-else",`, 1)
	wrong, wrongEtag := e.hostReadAfter(t, wrongBody, "etag-after-wrong")
	code, body2 = evidence(ad, wrong, wrongEtag)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", body2)
	assert.Equal(t, "UPDATE_PACKAGE_NOT_WRITTEN", errCode(body2))
	assert.NoDirExists(t, filepath.Join(pkgDir, "update-"+strings.TrimPrefix(ad, "sha256:")))
	// the attempt record is altered on disk: it is no longer the attempt
	attDir := filepath.Join(pkgDir, updateAttemptPrefix+strings.TrimPrefix(ad, "sha256:"))
	orig, err := os.ReadFile(filepath.Join(attDir, "scs.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(attDir, "scs.json"), append([]byte(" "), orig...), 0o600))
	code, body2 = evidence(ad, after, afterEtag)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(body2))
	require.NoError(t, os.WriteFile(filepath.Join(attDir, "scs.json"), orig, 0o600))
	// the state after the write
	code, body2 = evidence(ad, after, afterEtag)
	require.Equal(t, http.StatusOK, code, "%v", body2)
	pkg := body2["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res := m5evidence.Verify(os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	assert.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
}

// An update whose outcome is unknown has its attempt kept and no package: the evidence route says so, and the object stays blocked.
func TestAnUncertainUpdateKeepsItsAttemptAndHasNoPackage(t *testing.T) {
	x := newCWCreate(t, true)
	x.snd.fail = true
	code, body := x.execute()
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	code, body2 := x.evidence(ad, x.afterTheUpdate(t), "etag-after")
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "UPDATE_NOT_COMPLETED", errCode(body2))
	entries, err := os.ReadDir(x.pkgDir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), "update-") && !strings.HasPrefix(e.Name(), updateAttemptPrefix), "no package of an update was written: %s", e.Name())
	}
}
