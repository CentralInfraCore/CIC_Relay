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

// The package of a resolved write is made only from what the host kept, whole: each thing it rests on missing, changed or foreign gives a
// report that says so, and no package.

func TestTheResolutionPackageRestsOnlyOnWhatTheHostKeptWhole(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.hermeticUncertainUpdate(t, 200)
	ev := e.keptEvidence(t, ad)
	body := e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a")
	code, out := e.post("/v1/controlled-write/resolve", body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	raw, err := json.Marshal(body["decision"])
	require.NoError(t, err)
	rd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	wf := controlledWriteFiles

	doc, files, err := wf.readWriteResolution(ad)
	require.NoError(t, err)
	assert.NotEmpty(t, doc.RequestDigest)
	assert.NotEmpty(t, files)
	_, _, err = (*writeFiles)(nil).readWriteResolution(ad)
	assert.Error(t, err)
	_, _, err = wf.readWriteResolution("sha256:" + strings.Repeat("7", 64))
	assert.ErrorContains(t, err, "no resolution record")
	_, err = wf.keptUpdate("sha256:" + strings.Repeat("7", 64))
	assert.Error(t, err)
	_, err = wf.keptUpdate(ad)
	assert.NoError(t, err)
	assert.Nil(t, (*writeFiles)(nil).writeWriteResolutionPackage(rd, true, nil), "no directory, no package")
	assert.Nil(t, (&writeFiles{packageDir: wf.packageDir}).writeWriteResolutionPackage(rd, true, nil), "no policy, no package")

	// the record changed under the host, in each way the package could rest on it
	dir := filepath.Join(wf.packageDir, writeResolutionPrefix+strings.TrimPrefix(ad, "sha256:"))
	orig, err := os.ReadFile(filepath.Join(dir, "resolution.json"))
	require.NoError(t, err)
	restore := func() { require.NoError(t, os.WriteFile(filepath.Join(dir, "resolution.json"), orig, 0o600)) }
	t.Cleanup(restore)
	patch := func(f func(m map[string]any)) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(orig, &m))
		f(m)
		b, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "resolution.json"), b, 0o600))
	}
	report := func() string {
		r := wf.writeWriteResolutionPackage(rd, true, nil)
		require.NotNil(t, r)
		return r.Error
	}
	patch(func(m map[string]any) { m["kind"] = "another-kind" })
	assert.Contains(t, report(), "not the resolution record")
	_, _, err = wf.readWriteResolution(ad)
	assert.Error(t, err)
	patch(func(m map[string]any) { m["resolved_at"] = "yesterday" })
	assert.Contains(t, report(), "no time")
	patch(func(m map[string]any) { m["request_digest"] = "sha256:" + strings.Repeat("8", 64) })
	assert.Contains(t, report(), "not in the host's log")
	restore()
	first := ""
	for n := range files {
		first = n
		break
	}
	good, err := os.ReadFile(filepath.Join(dir, first))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, first), append(good, ' '), 0o600))
	assert.Contains(t, report(), "not what it digests")
	require.NoError(t, os.Remove(filepath.Join(dir, first)))
	assert.Contains(t, report(), "not what it digests")
	require.NoError(t, os.WriteFile(filepath.Join(dir, first), good, 0o600))

	// the host's authorization of the request is gone
	authz := authzFile(wf.packageDir, doc.RequestDigest)
	keptAuthz, err := os.ReadFile(authz)
	require.NoError(t, err)
	require.NoError(t, os.Remove(authz))
	assert.Contains(t, report(), "not in the host's log", "a record kept without its authorization is not one the host can vouch for")
	require.NoError(t, os.WriteFile(authz, keptAuthz, 0o600))

	// a resolution of a write whose attempt the host does not hold
	other := *rd
	other.UncertainApprovalDigest = "sha256:" + strings.Repeat("9", 64)
	r := wf.writeWriteResolutionPackage(&other, true, nil)
	require.NotNil(t, r)
	assert.NotEmpty(t, r.Error)
	r = wf.writeWriteResolutionPackage(&other, false, nil)
	require.NotNil(t, r)
	assert.NotEmpty(t, r.Error, "nor a create's")
}
