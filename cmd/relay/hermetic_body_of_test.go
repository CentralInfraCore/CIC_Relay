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
)

// The digest of the body a write sent is taken from the host's kept attempt only when the kept bytes are the ones the record digests: a missing
// record, another Approval's, and bytes that were changed give nothing.
func TestTheBodyAWriteSentIsTakenOnlyFromAWholeKeptAttempt(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	wf := controlledWriteFiles
	other := "sha256:" + strings.Repeat("e", 64)

	d, ok := updateBodyOf(ad)
	assert.True(t, ok)
	assert.NotEmpty(t, d)
	_, ok = updateBodyOf(other)
	assert.False(t, ok)
	_, ok = createBodyOf(other)
	assert.False(t, ok)
	saved := wf.packageDir
	wf.packageDir = ""
	_, ok = createBodyOf(ad)
	assert.False(t, ok, "no directory, no attempt")
	wf.packageDir = saved

	// a create attempt of this Approval: a record of another kind, another Approval's digest, an empty body and changed bytes are each refused
	dir := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(other, "sha256:"))
	require.NoError(t, os.MkdirAll(dir, 0o700))
	put := func(m map[string]any) {
		b, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), b, 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sent_body.bin"), []byte("body"), 0o600))
	for name, m := range map[string]map[string]any{
		"another kind":     {"kind": "x", "approval_digest": other, "request_body_sha256": fileDigest([]byte("body"))},
		"another approval": {"kind": attemptKind, "approval_digest": ad, "request_body_sha256": fileDigest([]byte("body"))},
		"no body digest":   {"kind": attemptKind, "approval_digest": other},
		"changed bytes":    {"kind": attemptKind, "approval_digest": other, "request_body_sha256": fileDigest([]byte("another"))},
	} {
		put(m)
		_, ok := createBodyOf(other)
		assert.False(t, ok, name)
	}
	put(map[string]any{"kind": attemptKind, "approval_digest": other, "request_body_sha256": fileDigest([]byte("body"))})
	got, ok := createBodyOf(other)
	assert.True(t, ok)
	assert.Equal(t, fileDigest([]byte("body")), got)
	require.NoError(t, os.Remove(filepath.Join(dir, "sent_body.bin")))
	_, ok = createBodyOf(other)
	assert.False(t, ok, "no kept bytes")
	require.NoError(t, os.RemoveAll(dir))
}
