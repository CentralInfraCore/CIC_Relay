package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/hostsign"
)

// The host's record of an interaction is its own only when it is a member of the authenticated log, kept whole with the authorization it was
// made under; what is missing, changed or made under another authority is not the host's, and a record is kept once, in the one form.

func TestAHostRecordIsHeldOnlyWhenItIsWholeAndMadeUnderItsAuthority(t *testing.T) {
	e, d := requestedDelete(t)
	wf := controlledWriteFiles
	digest, ok := wf.writeRecordOf(d.approvalDigest)
	require.True(t, ok)
	rec, ok := wf.heldHostWrite(digest)
	require.True(t, ok)
	assert.True(t, wf.heldRecord2(t, digest, cabinet.EffectExternalWrite))
	assert.False(t, wf.heldRecord2(t, digest, cabinet.EffectExternalRead), "a write is not held as a read")
	assert.False(t, wf.heldHostRead(digest))
	assert.False(t, wf.heldRecord2(t, "sha256:"+strings.Repeat("0", 64), cabinet.EffectExternalWrite), "a record that is not a member of the log")

	// the index of the writes: no log, not a digest, no index, an index that names another record, a record of another Approval
	_, ok = (*writeFiles)(nil).writeRecordOf(d.approvalDigest)
	assert.False(t, ok)
	_, ok = wf.writeRecordOf("not a digest")
	assert.False(t, ok)
	_, ok = wf.writeRecordOf("sha256:" + strings.Repeat("1", 64))
	assert.False(t, ok)
	idx := writeIndexFile(wf.packageDir, d.approvalDigest)
	require.NoError(t, os.WriteFile(idx, []byte("sha256:"+strings.Repeat("2", 64)), 0o600))
	_, ok = wf.writeRecordOf(d.approvalDigest)
	assert.False(t, ok, "an index that names a record the host does not hold")
	require.NoError(t, os.WriteFile(idx, []byte(digest), 0o600))
	other := "sha256:" + strings.Repeat("3", 64)
	require.NoError(t, os.WriteFile(writeIndexFile(wf.packageDir, other), []byte(digest), 0o600))
	_, ok = wf.writeRecordOf(other)
	assert.False(t, ok, "a record that carries another Approval")

	// the files of the record changed under the host
	recPath, azPath := recordFile(wf.packageDir, digest), authzFile(wf.packageDir, digest)
	origRec, err := os.ReadFile(recPath)
	require.NoError(t, err)
	origAz, err := os.ReadFile(azPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.WriteFile(recPath, origRec, 0o600); _ = os.WriteFile(azPath, origAz, 0o600) })
	held := func() bool { _, ok := wf.heldHostWrite(digest); return ok }
	for name, body := range map[string]string{"not JSON": "nope", "another record": `{"seq":9}`} {
		require.NoError(t, os.WriteFile(recPath, []byte(body), 0o600))
		assert.False(t, held(), name)
	}
	require.NoError(t, os.Remove(recPath))
	assert.False(t, held(), "a record that is gone")
	require.NoError(t, os.WriteFile(recPath, origRec, 0o600))
	require.True(t, held())
	var g cabinet.OperationGrant
	require.NoError(t, json.Unmarshal(origAz, &g))
	for name, mut := range map[string]func(g *cabinet.OperationGrant){
		"another effect":    func(g *cabinet.OperationGrant) { g.Effect = cabinet.EffectExternalRead },
		"no operation":      func(g *cabinet.OperationGrant) { g.Operation = "" },
		"another operation": func(g *cabinet.OperationGrant) { g.Operation = "something_else" },
	} {
		g2 := g
		mut(&g2)
		b, err := json.Marshal(g2)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(azPath, b, 0o600))
		assert.False(t, held(), name+" (and a grant the log entry does not digest)")
	}
	require.NoError(t, os.WriteFile(azPath, []byte("nope"), 0o600))
	assert.False(t, held(), "an authorization that is not JSON")
	require.NoError(t, os.Remove(azPath))
	assert.False(t, held(), "an authorization that is gone")
	require.NoError(t, os.WriteFile(azPath, origAz, 0o600))
	assert.True(t, held())
	_ = rec
	_ = e
}

// heldRecord2 is heldRecord's answer as a yes or no.
func (wf *writeFiles) heldRecord2(t *testing.T, digest, effect string) bool {
	t.Helper()
	_, ok := wf.heldRecord(digest, effect)
	return ok
}

// A record is kept with the authorization it was made under, once, and the same bytes again are no change; another record for a digest that is
// kept is refused. Without a log or without an authorization nothing is kept.
func TestARecordIsKeptOnceWithItsAuthorizationOrNotAtAll(t *testing.T) {
	_, d := requestedDelete(t)
	wf := controlledWriteFiles
	digest, ok := wf.writeRecordOf(d.approvalDigest)
	require.True(t, ok)
	rec, _ := wf.heldHostWrite(digest)
	grant := &cabinet.OperationGrant{ModuleID: cwModule, Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}

	assert.Error(t, (*writeFiles)(nil).keepRecord(rec, digest, grant))
	assert.Error(t, (&writeFiles{}).keepRecord(rec, digest, grant), "no log")
	assert.ErrorContains(t, wf.keepRecord(rec, digest, nil), "authorization")
	assert.ErrorContains(t, wf.keepRecord(rec, "sha256:"+strings.Repeat("0", 64), grant), "not the one the digest names")
	// the same record again, with the grant it was kept under, is no change; with another grant it is refused
	var kept cabinet.OperationGrant
	az, err := os.ReadFile(authzFile(wf.packageDir, digest))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(az, &kept))
	assert.NoError(t, wf.keepRecord(rec, digest, &kept))
	assert.Error(t, wf.keepRecord(rec, digest, grant), "other bytes for a kept record")

	// the sender's Keep: no write link, a link that is no digest, and the record again
	ctx := withWriteGrant(context.Background(), &kept)
	assert.NoError(t, keepWrite(ctx, rec))
	noLink := rec
	noLink.Intent.ApprovalDigest = nil
	assert.Error(t, keepWrite(ctx, noLink), "a record of a write with no link is not kept")
	bad := "not a digest"
	noLink.Intent.ApprovalDigest = &bad
	assert.Error(t, keepWrite(ctx, noLink), "a record whose write link is no digest cannot even be digested")
	saved := controlledWriteFiles
	t.Cleanup(func() { controlledWriteFiles = saved })
	controlledWriteFiles = nil
	assert.NoError(t, keepWrite(ctx, rec), "no retention configured: nothing is promised")
	controlledWriteFiles = saved

	// the durable file: the same bytes again are no change, other bytes are refused, a directory that is not there is an error
	p := filepath.Join(t.TempDir(), "f")
	require.NoError(t, writeFileDurably(p, []byte("a")))
	assert.NoError(t, writeFileDurably(p, []byte("a")))
	assert.ErrorContains(t, writeFileDurably(p, []byte("b")), "other content")
	assert.Error(t, writeFileDurably(filepath.Join(t.TempDir(), "no", "such", "f"), []byte("a")))

	// the position the next interaction takes continues above every record kept
	assert.Equal(t, 0, durableNextSeq(""))
	assert.Equal(t, 0, durableNextSeq(t.TempDir()))
	assert.Positive(t, durableNextSeq(wf.packageDir))
	var _ hostsign.Record = rec
}
