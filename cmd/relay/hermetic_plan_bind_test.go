package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// The plan route with a planner that stands for the cabinet's local run: it answers what the planner answers, unchanged, and refuses what the
// planner refuses, with the gate's own code when there is one. The run with the real module is controlled_write_plan_test.go.
func TestThePlanRouteAnswersWhatThePlannerAnswersAndRefusesWhatItRefuses(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	t.Cleanup(func() { controlledWritePlanner = nil })
	var gotOp string
	var gotInput []byte
	controlledWritePlanner = func(_ context.Context, moduleID, operation string, input []byte) (*cabinet.LocalResult, error) {
		gotOp, gotInput = operation, input
		switch moduleID {
		case "gate":
			return nil, &cabinet.ProfileGateError{Phase: "policy", Code: "REQUEST_SCHEMA_REFUSED", Detail: "the request does not fit"}
		case "broken":
			return nil, errors.New("the module trapped")
		}
		return &cabinet.LocalResult{Response: []byte(`{"status":"ok","result":{"plan":1}}`)}, nil
	}
	in := json.RawMessage(`{"kind":"cic:network:vcn"}`)
	code, out := e.post("/v1/controlled-write/plan", map[string]any{"module_id": "m", "input": in})
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "plan", out["operation"])
	assert.Equal(t, "plan", gotOp)
	assert.JSONEq(t, string(in), string(gotInput), "the input reaches the planner as it is")
	assert.JSONEq(t, `{"status":"ok","result":{"plan":1}}`, mustJSON(t, out["response"]))

	code, out = e.post("/v1/controlled-write/plan", map[string]any{"module_id": "gate", "input": in})
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "REQUEST_SCHEMA_REFUSED", errCode(out), "the gate's own code")
	code, out = e.post("/v1/controlled-write/plan", map[string]any{"module_id": "broken", "input": in})
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "MODULE_PLAN_FAILED", errCode(out))
	code, out = e.post("/v1/controlled-write/plan", map[string]any{"module_id": "m"})
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "PLAN_INPUT_REQUIRED", errCode(out))
	code, out = e.post("/v1/controlled-write/plan", map[string]any{"input": in})
	assert.Equal(t, http.StatusBadRequest, code)
	controlledWritePlanner = nil
	code, out = e.post("/v1/controlled-write/plan", map[string]any{"module_id": "m", "input": in})
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
	assert.Equal(t, "MODULE_PLANNER_UNAVAILABLE", errCode(out))
	assert.Empty(t, e.d.seen, "a plan sends nothing")
}

// mustJSON is the JSON text of a decoded value.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// The package of a binding rests on the host's own read, its kept authorization and the create's kept documents: each of them missing or
// not what it should be gives a report that says so, and no package.
func TestTheBindingPackageRestsOnWhatTheHostKeptOfTheCreate(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad := e.hermeticCreated(t)
	e.d.list = markedListing(vcnName, ad)
	b64, ev := e.observeForBinding(t, vcnName)
	wf := controlledWriteFiles
	dd := "sha256:" + strings.Repeat("a", 64)

	assert.Nil(t, (*writeFiles)(nil).writeBindingPackage(ad, dd, vcnID, ev))
	assert.Nil(t, (&writeFiles{packageDir: wf.packageDir}).writeBindingPackage(ad, dd, vcnID, ev), "no policy, no package")
	rep := wf.writeBindingPackage(ad, dd, vcnID, []byte("not evidence"))
	require.NotNil(t, rep)
	assert.NotEmpty(t, rep.Error, "evidence that names no read")

	// the create's documents: from its package, then from nothing at all
	dec, apr, at, err := wf.keptCreateDocuments(ad)
	require.NoError(t, err)
	assert.NotEmpty(t, dec)
	assert.NotEmpty(t, apr)
	assert.False(t, at.IsZero())
	_, _, _, err = wf.keptCreateDocuments("sha256:" + strings.Repeat("b", 64))
	assert.Error(t, err)
	rep = wf.writeBindingPackage("sha256:"+strings.Repeat("b", 64), dd, vcnID, ev)
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "create's documents are not kept")

	// the create's record changed under the host: not JSON, no time, a time that is none, and a document gone
	dir := filepath.Join(wf.packageDir, dirName(m5evidence.KindCreate, ad))
	rec, err := os.ReadFile(filepath.Join(dir, "record.json"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "record.json"), rec, 0o600) })
	for name, body := range map[string]string{"not JSON": "nope", "no time": `{}`, "a time that is none": `{"authorized_at":"yesterday"}`} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "record.json"), []byte(body), 0o600))
		_, _, _, err = wf.keptCreateDocuments(ad)
		assert.Error(t, err, name)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "record.json"), rec, 0o600))
	for _, doc := range []string{"decision.json", "approval.json"} {
		kept, err := os.ReadFile(filepath.Join(dir, doc))
		require.NoError(t, err)
		require.NoError(t, os.Remove(filepath.Join(dir, doc)))
		_, _, _, err2 := wf.keptCreateDocuments(ad)
		assert.Error(t, err2, doc)
		require.NoError(t, os.WriteFile(filepath.Join(dir, doc), kept, 0o600))
	}
	_, _, _, err = wf.keptCreateDocuments(ad)
	require.NoError(t, err)

	// the authorization of the read is gone
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	authz := authzFile(wf.packageDir, rd)
	keptAuthz, err := os.ReadFile(authz)
	require.NoError(t, err)
	require.NoError(t, os.Remove(authz))
	rep = wf.writeBindingPackage(ad, dd, vcnID, ev)
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "no authorization is kept for the read")
	require.NoError(t, os.WriteFile(authz, keptAuthz, 0o600))
	_ = b64
}
