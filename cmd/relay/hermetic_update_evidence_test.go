package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
)

// The evidence package of a completed update rests on its kept attempt and on a state after it that parses; an update whose outcome is unknown
// has an attempt and no package. The attempt of an update is read back only whole, and written only when something was handed to the sender.

func TestTheEvidenceOfAnUpdateIsMadeOnlyForACompletedOneWithAStateAfterIt(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	after := json.RawMessage(`{"compartment":"` + vcnCompartment + `","name":"` + vcnRenamed + `","cidr":["10.0.0.0/16"],"tags.cic_approval":"sha256:` + strings.Repeat("c", 64) + `"}`)
	evidence := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/update-evidence", m) }
	good := func() map[string]any {
		return map[string]any{"approval_digest": ad, "observed_after": after, "etag_after": "etag-after-1"}
	}

	m := good()
	delete(m, "etag_after")
	code, out := evidence(m)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	m = good()
	delete(m, "observed_after")
	code, out = evidence(m)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	m = good()
	m["approval_digest"] = "sha256:" + strings.Repeat("d", 64)
	code, out = evidence(m)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(out))
	m = good()
	m["observed_after"] = json.RawMessage(`"not an observed state"`)
	code, out = evidence(m)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "OBSERVED_AFTER_INVALID", errCode(out))
	m = good()
	m["observed_after"] = json.RawMessage(`{"not":"the state the update asked for"}`)
	code, out = evidence(m)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "UPDATE_PACKAGE_NOT_WRITTEN", errCode(out), "a state that is not the one the update asked for gives no package")
	code, out = evidence(good())
	assert.Less(t, code, 500, "the whole request is not a server error: %v", out)

	// an update whose answer was lost has an attempt and no package
	e.d.err = io.ErrUnexpectedEOF
	u2 := e.updateDocuments(t, renameChange("another-name"))
	code, body = e.update(u2, hermeticUpdateInput(t, "another-name"))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	e.d.err = nil
	ad2 := body["record"].(map[string]any)["approval_digest"].(string)
	m = good()
	m["approval_digest"] = ad2
	code, out = evidence(m)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "UPDATE_NOT_COMPLETED", errCode(out))

	// no packages configured
	saved := controlledWriteFiles.packageDir
	t.Cleanup(func() { controlledWriteFiles.packageDir = saved })
	controlledWriteFiles.packageDir = ""
	code, out = evidence(good())
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "PACKAGES_NOT_CONFIGURED", errCode(out))
}

func TestTheAttemptRecordOfAnUpdateIsWrittenAndReadBackOnlyWhole(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	wf := controlledWriteFiles

	doc, files, err := wf.loadUpdateAttempt(ad)
	require.NoError(t, err)
	assert.Equal(t, "COMPLETED", doc.State)
	assert.Contains(t, files, "sent_body.bin")
	_, _, err = (*writeFiles)(nil).loadUpdateAttempt(ad)
	assert.Error(t, err)
	_, _, err = wf.loadUpdateAttempt("sha256:" + strings.Repeat("d", 64))
	assert.ErrorContains(t, err, "no attempt record")

	dir := filepath.Join(wf.packageDir, updateAttemptPrefix+strings.TrimPrefix(ad, "sha256:"))
	orig, err := os.ReadFile(filepath.Join(dir, "attempt.json"))
	require.NoError(t, err)
	restore := func() { require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), orig, 0o600)) }
	t.Cleanup(restore)
	patch := func(f func(m map[string]any)) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(orig, &m))
		f(m)
		b, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), b, 0o600))
	}
	patch(func(m map[string]any) { m["kind"] = "another" })
	_, _, err = wf.loadUpdateAttempt(ad)
	assert.ErrorContains(t, err, "is not a")
	patch(func(m map[string]any) { m["approval_digest"] = "sha256:" + strings.Repeat("d", 64) })
	_, _, err = wf.loadUpdateAttempt(ad)
	assert.ErrorContains(t, err, "another Approval")
	restore()
	f := filepath.Join(dir, "sent_body.bin")
	good, err := os.ReadFile(f)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f, append(good, ' '), 0o600))
	_, _, err = wf.loadUpdateAttempt(ad)
	assert.ErrorContains(t, err, "not what the record digests")
	require.NoError(t, os.Remove(f))
	_, _, err = wf.loadUpdateAttempt(ad)
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(f, good, 0o600))

	// writing one: no directory keeps nothing; no outcome and no bytes handed to the sender is an incomplete attempt
	assert.Nil(t, (*writeFiles)(nil).writeUpdateAttempt(nil, controlledwrite.Input{}, nil))
	assert.Nil(t, (&writeFiles{}).writeUpdateAttempt(nil, controlledwrite.Input{}, nil))
	rep := wf.writeUpdateAttempt(nil, controlledwrite.Input{}, nil)
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "not complete")
	rep = wf.writeUpdateAttempt(&controlledwrite.Outcome{}, controlledwrite.Input{}, nil)
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "not complete")
}
