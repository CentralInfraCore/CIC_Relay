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
	"centralrelay/pkg/controlledwrite/synthetic"
)

// The helpers of the delete routes, tested directly over what the relay's own routes wrote.

// requestedDelete makes a create and a delete the provider accepted, and returns the Approval digest of the delete.
func requestedDelete(t *testing.T) (*engineFlow, deleteDocs) {
	t.Helper()
	e := newHermeticDeleteFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	return e, d
}

// The delete target document is the operator's: without the judge's document, with a read other than the judge's, with an adopted table, with
// a member nobody knows or no JSON at all it is not loaded; a complete one is.
func TestTheDeleteTargetDocumentIsLoadedOnlyWhenItIsCompleteAndConsistent(t *testing.T) {
	dir := t.TempDir()
	write := func(m map[string]any) string {
		p := filepath.Join(dir, "d.json")
		require.NoError(t, os.WriteFile(p, synthetic.Bytes(t, m), 0o600))
		return p
	}
	src := func(p string) kindSource {
		return kindSource{name: "k", vals: map[string]string{controlledWriteDeleteTargetEnv: p}}
	}
	jd := &judgeDoc{ReadOperation: "list_vcns"}

	cfg, err := loadDeleteConfig(src(""), jd, nil)
	require.NoError(t, err)
	assert.Nil(t, cfg, "nothing named, no delete")
	_, err = loadDeleteConfig(src(write(deleteTargetDocument())), nil, nil)
	assert.ErrorContains(t, err, controlledWriteJudgeEnv)
	_, err = loadDeleteConfig(src(filepath.Join(dir, "missing.json")), jd, nil)
	assert.Error(t, err)
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("not json"), 0o600))
	_, err = loadDeleteConfig(src(bad), jd, nil)
	assert.Error(t, err)

	other := deleteTargetDocument()
	other["absence_operation"] = "list_something_else"
	_, err = loadDeleteConfig(src(write(other)), jd, nil)
	assert.ErrorContains(t, err, "not the pinned list read")
	adopted := deleteTargetDocument()
	adopted["adopted"] = map[string]string{"ocid1.vcn.oc1..x": "sha256:00"}
	_, err = loadDeleteConfig(src(write(adopted)), jd, nil)
	assert.ErrorContains(t, err, "adopted must be empty")
	unknown := deleteTargetDocument()
	unknown["nobody_knows"] = 1
	_, err = loadDeleteConfig(src(write(unknown)), jd, nil)
	assert.Error(t, err)

	cfg, err = loadDeleteConfig(src(write(deleteTargetDocument())), jd, []string{vcnCompartment})
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "DELETE", cfg.target.Method)
	assert.Equal(t, deleteTargetDocument()["operation"], cfg.op)
}

// The host's record of a write is found by the digest, the Approval and the position: from what it kept, and, without a retention directory,
// from the engine's own log; what it did not make is not found.
func TestTheHostsRecordOfAWriteIsFoundFromWhatItKeptAndFromTheEnginesLog(t *testing.T) {
	e, d := requestedDelete(t)
	recs := engineRecords(t)
	require.Len(t, recs, 2)

	kept, ok := hostRequestOf(d.approvalDigest)
	require.True(t, ok)
	assert.True(t, knownHostWrite(kept))
	seq, ok := hostSeqOf(kept)
	require.True(t, ok)
	assert.Equal(t, recs[1].Seq, seq)
	assert.False(t, knownHostWrite("sha256:"+strings.Repeat("0", 64)))
	_, ok = hostSeqOf("sha256:" + strings.Repeat("0", 64))
	assert.False(t, ok)
	_, ok = hostRequestOf("sha256:" + strings.Repeat("0", 64))
	assert.False(t, ok)

	// without a retention directory the engine's log in memory answers the same
	saved := controlledWriteFiles
	t.Cleanup(func() { controlledWriteFiles = saved })
	controlledWriteFiles = nil
	mem, ok := hostRequestOf(d.approvalDigest)
	require.True(t, ok)
	assert.Equal(t, kept, mem)
	assert.True(t, knownHostWrite(mem))
	mseq, ok := hostSeqOf(mem)
	require.True(t, ok)
	assert.Equal(t, seq, mseq)
	assert.False(t, knownHostWrite("sha256:"+strings.Repeat("0", 64)))
	_, ok = hostSeqOf("sha256:" + strings.Repeat("0", 64))
	assert.False(t, ok)
	_, ok = hostRequestOf("sha256:" + strings.Repeat("0", 64))
	assert.False(t, ok)
	// no engine: nothing is known
	obs := controlledWriteObserver
	t.Cleanup(func() { controlledWriteObserver = obs })
	controlledWriteObserver = nil
	_, ok = hostRequestOf(d.approvalDigest)
	assert.False(t, ok)
	assert.False(t, knownHostWrite(mem))
	_, ok = hostSeqOf(mem)
	assert.False(t, ok)
	_ = e
}

// The attempt record of a delete is read back only whole: no directory, no digest, no record, a record of another kind or another Approval, a
// file missing and a file that is not what the record digests are each refused.
func TestTheAttemptRecordOfADeleteIsReadBackOnlyWhole(t *testing.T) {
	_, d := requestedDelete(t)
	wf := controlledWriteFiles
	att, files, err := wf.loadDeleteAttempt(d.approvalDigest)
	require.NoError(t, err)
	assert.Equal(t, "REQUESTED", att.State)
	assert.Contains(t, files, "decision.json")
	_, _, accepted := wf.acceptedDelete(att)
	assert.True(t, accepted)

	_, _, err = (*writeFiles)(nil).loadDeleteAttempt(d.approvalDigest)
	assert.Error(t, err)
	_, _, err = (&writeFiles{}).loadDeleteAttempt(d.approvalDigest)
	assert.Error(t, err)
	_, _, err = wf.loadDeleteAttempt("not a digest")
	assert.ErrorContains(t, err, "not a digest")
	_, _, err = wf.loadDeleteAttempt("sha256:" + strings.Repeat("0", 64))
	assert.ErrorContains(t, err, "no attempt record")

	dir := filepath.Join(wf.packageDir, deleteAttemptPrefix+strings.TrimPrefix(d.approvalDigest, "sha256:"))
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
	patch(func(m map[string]any) { m["kind"] = "something-else" })
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.ErrorContains(t, err, "is not a")
	patch(func(m map[string]any) { m["approval_digest"] = "sha256:" + strings.Repeat("1", 64) })
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.ErrorContains(t, err, "another Approval")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), []byte("not json"), 0o600))
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.Error(t, err)
	restore()
	decision := filepath.Join(dir, "decision.json")
	good, err := os.ReadFile(decision)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(decision, append(good, ' '), 0o600))
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.ErrorContains(t, err, "not what the record digests")
	require.NoError(t, os.Remove(decision))
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(decision, good, 0o600))
	_, _, err = wf.loadDeleteAttempt(d.approvalDigest)
	assert.NoError(t, err)

	// keeping an attempt: no directory keeps nothing; an outcome that is not complete is said so
	assert.Nil(t, (*writeFiles)(nil).writeDeleteAttempt(nil, controlledwrite.DeleteInput{}, nil))
	assert.Nil(t, (&writeFiles{}).writeDeleteAttempt(nil, controlledwrite.DeleteInput{}, nil))
	rep := wf.writeDeleteAttempt(nil, controlledwrite.DeleteInput{}, nil)
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "not complete")
}
