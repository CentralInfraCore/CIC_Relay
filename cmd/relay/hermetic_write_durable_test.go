package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A durable write is whole or it is not there: into a directory that is not one it fails, and over a name that is a directory it fails and
// leaves no temporary file; a good one is readable by the mode only the owner has.
func TestADurableWriteIsWholeOrNotThereAtAll(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, writeDurable(dir, "a.json", []byte("one")))
	b, err := os.ReadFile(filepath.Join(dir, "a.json"))
	require.NoError(t, err)
	assert.Equal(t, "one", string(b))
	st, err := os.Stat(filepath.Join(dir, "a.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	assert.Error(t, writeDurable(filepath.Join(dir, "missing"), "a.json", []byte("x")), "no such directory")

	require.NoError(t, os.Mkdir(filepath.Join(dir, "taken"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "taken", "keep"), []byte("k"), 0o600))
	assert.Error(t, writeDurable(dir, "taken", []byte("x")), "a directory is not replaced by a file")
	left, err := filepath.Glob(filepath.Join(dir, ".v2-*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary file is left behind")
}
