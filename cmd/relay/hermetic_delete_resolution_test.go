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

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
)

// The resolution of an uncertain delete is kept beside its attempt and read back whole; a delete counts as accepted only by the provider's own
// answer or by a resolution that says so, and the package of the closed delete rests on what the host kept.

// resolvedDelete makes a delete whose answer was lost, resolves it as accepted on the host's record of the request, and returns it.
func resolvedDelete(t *testing.T) (*engineFlow, deleteDocs, hostsign.Record) {
	t.Helper()
	e := newHermeticDeleteFlow(t)
	d, rec, _ := e.uncertainDeleteOf(t, 503)
	acc := rec
	st := 202
	acc.Status = &st
	accDigest, err := hostsign.RecordDigest(acc)
	require.NoError(t, err)
	prev := hostWriteRecord
	hostWriteRecord = func(digest string) (hostsign.Record, bool) {
		if digest == accDigest {
			return acc, true
		}
		return prev(digest)
	}
	t.Cleanup(func() { hostWriteRecord = prev })
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", acc, "e"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	return e, d, acc
}

func TestTheResolutionOfAnUncertainDeleteIsReadBackOnlyWholeAndCountsOnlyWhenAccepted(t *testing.T) {
	_, d, _ := resolvedDelete(t)
	wf := controlledWriteFiles
	doc, files, err := wf.loadDeleteResolution(d.approvalDigest)
	require.NoError(t, err)
	require.NotNil(t, doc)
	assert.Equal(t, "EFFECTED", doc.Outcome)
	assert.Contains(t, files, "resolution_evidence.json")
	att, _, err := wf.loadDeleteAttempt(d.approvalDigest)
	require.NoError(t, err)
	got, _, ok := wf.acceptedDelete(att)
	assert.True(t, ok)
	assert.Equal(t, doc.Outcome, got.Outcome)

	// nothing to read: no directory, a digest that is none, a delete never resolved
	none, nf, err := (*writeFiles)(nil).loadDeleteResolution(d.approvalDigest)
	assert.NoError(t, err)
	assert.Nil(t, none)
	assert.Nil(t, nf)
	none, _, err = wf.loadDeleteResolution("not a digest")
	assert.NoError(t, err)
	assert.Nil(t, none)
	none, _, err = wf.loadDeleteResolution("sha256:" + strings.Repeat("a", 64))
	assert.NoError(t, err)
	assert.Nil(t, none, "a delete that was never resolved has no record")

	dir := filepath.Join(wf.packageDir, deleteResolutionPrefix+strings.TrimPrefix(d.approvalDigest, "sha256:"))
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
	patch(func(m map[string]any) { m["kind"] = "another" })
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	assert.Error(t, err)
	_, _, ok = wf.acceptedDelete(att)
	assert.False(t, ok, "a record that is not one is no acceptance")
	patch(func(m map[string]any) { m["approval_digest"] = "sha256:" + strings.Repeat("a", 64) })
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	assert.Error(t, err)
	patch(func(m map[string]any) { m["outcome"] = "NOT_EFFECTED" })
	_, _, ok = wf.acceptedDelete(att)
	assert.False(t, ok, "a resolution that says the delete was refused is no acceptance")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "resolution.json"), []byte("nope"), 0o600))
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	assert.Error(t, err)
	restore()
	f := filepath.Join(dir, "resolution_evidence.json")
	good, err := os.ReadFile(f)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f, append(good, ' '), 0o600))
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	assert.ErrorContains(t, err, "not what the record digests")
	_, _, ok = wf.acceptedDelete(att)
	assert.False(t, ok)
	require.NoError(t, os.Remove(f))
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(f, good, 0o600))
	_, _, err = wf.loadDeleteResolution(d.approvalDigest)
	require.NoError(t, err)

	// an attempt that was neither requested nor uncertain is accepted by nothing
	other := *att
	other.State = "COMPLETED"
	_, _, ok = wf.acceptedDelete(&other)
	assert.False(t, ok)
	req := *att
	req.State = "REQUESTED"
	_, _, ok = wf.acceptedDelete(&req)
	assert.True(t, ok, "the provider's own answer")
}

// The package of a closed, resolved delete rests on the resolution's own evidence and on the host's record: each of them changed or gone gives a
// report that says so, and no package.
func TestThePackageOfAResolvedDeleteRestsOnWhatTheHostKept(t *testing.T) {
	e, d, _ := resolvedDelete(t)
	wf := controlledWriteFiles
	e.d.list = vcnListing("TERMINATED")
	code, o := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o)
	evB64 := o["evidence_base64"].(string)
	ev := decodeB64(t, evB64)
	att, files, err := wf.loadDeleteAttempt(d.approvalDigest)
	require.NoError(t, err)
	res, resFiles, ok := wf.acceptedDelete(att)
	require.True(t, ok)
	require.NotNil(t, res)
	in := e.closing(t, d, ev, evB64, nil)
	closeIn := controlledwrite.CloseInput{DecisionRaw: in["decision"].(json.RawMessage), ApprovalRaw: in["approval"].(json.RawMessage), DeleteDecisionRaw: files["decision.json"], Evidence: ev}

	report := func(r *deleteResolutionDoc, rf map[string][]byte) string {
		p := wf.writeDeletePackage(att, files, r, rf, closeIn, ev)
		require.NotNil(t, p)
		return p.Error
	}
	assert.Nil(t, (*writeFiles)(nil).writeDeletePackage(att, files, res, resFiles, closeIn, ev))
	assert.Nil(t, (&writeFiles{packageDir: wf.packageDir}).writeDeletePackage(att, files, res, resFiles, closeIn, ev), "no policy, no package")
	badAt := *att
	badAt.AuthorizedAt = "yesterday"
	p := wf.writeDeletePackage(&badAt, files, res, resFiles, closeIn, ev)
	require.NotNil(t, p)
	assert.Contains(t, p.Error, "no authorization time")
	foreign := map[string][]byte{}
	for k, v := range resFiles {
		foreign[k] = v
	}
	foreign["resolution_evidence.json"] = []byte(`{"kind":"nothing"}`)
	assert.Contains(t, report(res, foreign), "not in the host's log", "evidence that is not the resolution's")
	badRes := *res
	badRes.RequestDigest = "sha256:" + strings.Repeat("9", 64)
	assert.Contains(t, report(&badRes, resFiles), "not in the host's log", "a request digest the evidence does not carry")
	badTime := *res
	badTime.ResolvedAt = "yesterday"
	assert.Contains(t, report(&badTime, resFiles), "no time")
	assert.Contains(t, report(res, resFiles), "DELETE_NOT_RELEASED", "whole records, but the ledger has not released the delete: no package")
	again := wf.writeDeletePackage(att, files, nil, nil, closeIn, []byte("not evidence"))
	require.NotNil(t, again)
	assert.NotEmpty(t, again.Error, "evidence that is none")
}
