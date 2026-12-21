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

	"centralrelay/pkg/approval"
)

// The attempt record of a create is what a resolution rests on: it is read back only whole, of this Approval and this Decision, with every file
// what the record digests; and it is written once, never over another and never half.

func TestTheAttemptRecordOfACreateIsReadBackOnlyWhole(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 400)
	ev := e.keptEvidence(t, ad)
	body := e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a")
	raw, err := json.Marshal(body["decision"])
	require.NoError(t, err)
	rd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	wf := controlledWriteFiles

	att, digest, err := wf.loadAttempt(rd)
	require.NoError(t, err)
	assert.NotEmpty(t, digest)
	assert.NotEmpty(t, att.Decision)
	assert.NotEmpty(t, att.Sent)

	dir := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(ad, "sha256:"))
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
	refused := func(why string) {
		_, _, err := wf.loadAttempt(rd)
		require.Error(t, err, why)
		assert.ErrorIs(t, err, errNoAttempt, why)
	}
	other := "sha256:" + strings.Repeat("e", 64)
	patch(func(m map[string]any) { m["kind"] = "another" })
	refused("another kind")
	patch(func(m map[string]any) { m["approval_digest"] = other })
	refused("another Approval")
	patch(func(m map[string]any) { m["decision_digest"] = other })
	refused("another Decision")
	patch(func(m map[string]any) { m["authorized_at"] = "2026-12-12T10:00:00.5+01:00" })
	refused("a time that is not UTC with whole seconds")
	patch(func(m map[string]any) { delete(m, "module") })
	refused("no module grant")
	patch(func(m map[string]any) { m["request_body_sha256"] = other })
	refused("sent bytes that are not the request body the host recorded")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), []byte("nope"), 0o600))
	refused("not JSON")
	require.NoError(t, os.Remove(filepath.Join(dir, "attempt.json")))
	refused("no record")
	restore()

	for _, n := range []string{"decision.json", "approval.json", "scs.json", "absence.json", "sent_body.bin", "contract.json"} {
		good, err := os.ReadFile(filepath.Join(dir, n))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), append(good, ' '), 0o600))
		refused(n + " changed")
		require.NoError(t, os.Remove(filepath.Join(dir, n)))
		refused(n + " gone")
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), good, 0o600))
	}
	_, _, err = wf.loadAttempt(rd)
	require.NoError(t, err)

	// a resolution of another Decision than the attempt's
	wrong := *rd
	wrong.UncertainDecisionDigest = other
	_, _, err = wf.loadAttempt(&wrong)
	assert.Error(t, err)
	code, out := e.post("/v1/controlled-write/resolve", body)
	assert.Equal(t, http.StatusOK, code, "%v", out)
}

// An attempt record is committed beside the packages once: not over an existing one, not into a directory that cannot be made, not half.
func TestAnAttemptRecordIsCommittedOnceAndNeverOverAnother(t *testing.T) {
	dir := t.TempDir()
	wf := &writeFiles{packageDir: filepath.Join(dir, "packages")}
	final := filepath.Join(wf.packageDir, "attempt-x")
	rep := wf.commitAttemptDir(final, map[string][]byte{"attempt.json": []byte("{}"), "a.txt": []byte("a")}, []byte("{}"))
	require.True(t, rep.Written, rep.Error)
	assert.Equal(t, final, rep.Path)
	assert.FileExists(t, filepath.Join(final, "a.txt"))
	rep = wf.commitAttemptDir(final, map[string][]byte{"attempt.json": []byte("{}")}, []byte("{}"))
	assert.False(t, rep.Written)
	assert.Contains(t, rep.Error, "never overwritten")
	left, err := filepath.Glob(filepath.Join(wf.packageDir, ".attempt-*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no half-written record is left")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600))
	blocked := &writeFiles{packageDir: filepath.Join(dir, "file", "sub")}
	rep = blocked.commitAttemptDir(filepath.Join(blocked.packageDir, "attempt-y"), map[string][]byte{"attempt.json": []byte("{}")}, []byte("{}"))
	assert.False(t, rep.Written)
	assert.NotEmpty(t, rep.Error, "a directory that cannot be made")
	rep = wf.commitAttemptDir(filepath.Join(wf.packageDir, "no", "such", "attempt-z"), map[string][]byte{"attempt.json": []byte("{}")}, []byte("{}"))
	assert.False(t, rep.Written)
	assert.NotEmpty(t, rep.Error, "a place the record cannot be renamed into")
	rep = wf.commitAttemptDir(filepath.Join(wf.packageDir, "attempt-w"), map[string][]byte{"no/such/dir/f": []byte("x")}, []byte("{}"))
	assert.False(t, rep.Written)
	assert.NotEmpty(t, rep.Error, "a file that cannot be written")
}
