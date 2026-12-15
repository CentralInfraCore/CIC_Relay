package schemapipeline

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComputeTreeDigest_BindsPathsAndSymlinkTargets(t *testing.T) {
	one := t.TempDir()
	two := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(one, "a"), []byte("ab"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(one, "b"), []byte("c"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(two, "a"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(two, "b"), []byte("bc"), 0o644))
	d1, err := computeTreeDigest(one)
	require.NoError(t, err)
	d2, err := computeTreeDigest(two)
	require.NoError(t, err)
	assert.NotEqual(t, d1, d2, "path and file boundaries must be committed")

	target := filepath.Join(one, "link")
	require.NoError(t, os.Symlink("outside-A", target))
	d3, err := computeTreeDigest(one)
	require.NoError(t, err)
	require.NoError(t, os.Remove(target))
	require.NoError(t, os.Symlink("outside-B", target))
	d4, err := computeTreeDigest(one)
	require.NoError(t, err)
	assert.NotEqual(t, d3, d4, "symlink target bytes must be committed without dereferencing")

	require.NoError(t, os.Remove(target))
	require.NoError(t, os.Symlink("../outside", target))
	_, err = computeTreeDigest(one)
	require.ErrorContains(t, err, "escapes build directory")

	require.NoError(t, os.Remove(target))
	require.NoError(t, os.Symlink(filepath.Join(string(filepath.Separator), "outside"), target))
	_, err = computeTreeDigest(one)
	require.ErrorContains(t, err, "absolute source-tree symlink")

	require.NoError(t, os.Remove(target))
	fifo := filepath.Join(one, "pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	_, err = computeTreeDigest(one)
	require.ErrorContains(t, err, "unsupported source-tree object")
}
