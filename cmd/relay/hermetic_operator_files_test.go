package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The operator's own files are read strictly: a key file that is not an object of base64 keys, an unreadable path, and evidence that is named
// by anything but a closed-form digest give nothing a decision could rest on.

func TestTheApproverKeyFileIsReadOnlyWhenEveryEntryIsAKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	_, err := loadApproverVerifier(filepath.Join(dir, "missing.json"))
	assert.Error(t, err)
	for name, body := range map[string]string{
		"not-an-object.json": `["a"]`,
		"empty.json":         `{}`,
		"not-b64.json":       `{"id":"%%%"}`,
		"empty-key.json":     `{"id":""}`,
		"not-strings.json":   `{"id":1}`,
		"duplicate.json":     `{"id":"AA==","id":"AA=="}`,
	} {
		_, err := loadApproverVerifier(write(name, body))
		assert.Error(t, err, name)
	}
	v, err := loadApproverVerifier(write("good.json", `{"id":"AQID"}`))
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3}, v.SPKI["id"])
}

func TestEvidenceIsServedOnlyForAClosedFormDigestInTheOperatorsDirectory(t *testing.T) {
	assert.Nil(t, evidenceDirSource(""))
	dir := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	require.NoError(t, os.WriteFile(filepath.Join(dir, strings.Repeat("a", 64)+".json"), []byte(`{"x":1}`), 0o600))
	src := evidenceDirSource(dir)
	b, ok := src(digest)
	assert.True(t, ok)
	assert.Equal(t, `{"x":1}`, string(b))
	for _, bad := range []string{"", "../etc/passwd", "sha256:../" + strings.Repeat("a", 60), "sha256:" + strings.Repeat("b", 64), strings.Repeat("a", 64)} {
		_, ok := src(bad)
		assert.False(t, ok, bad)
	}
}
