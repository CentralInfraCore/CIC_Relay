//go:build linux

package enginecli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staged writes an executable, stages it through a client pinned to its bytes and returns the sealed object and the source path.
func staged(t *testing.T, content []byte, selfContainedOnly bool) (*os.File, string, *Error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "engine")
	require.NoError(t, os.WriteFile(p, content, 0o755))
	c := &Client{cfg: Config{Path: p, PinnedSHA256: pinOf(content), RequireSelfContained: selfContainedOnly}}
	f, dir, serr := c.stage()
	if serr == nil {
		t.Cleanup(func() { _ = f.Close(); _ = os.RemoveAll(dir) })
	}
	return f, p, serr
}

// runSealed executes the sealed object the way Evaluate does.
func runSealed(t *testing.T, f *os.File) string {
	t.Helper()
	cmd := exec.Command(sealedPath)
	cmd.ExtraFiles = []*os.File{f}
	out, err := cmd.Output()
	require.NoError(t, err)
	return string(out)
}

func TestTheExecutedBytesCannotBeChangedAfterTheDigest(t *testing.T) {
	f, source, serr := staged(t, []byte("#!/bin/sh\necho original\n"), false)
	require.Nil(t, serr)

	// the file the bytes came from is rewritten in place and then replaced
	require.NoError(t, os.WriteFile(source, []byte("#!/bin/sh\necho swapped\n"), 0o755))
	assert.Equal(t, "original\n", runSealed(t, f))

	// the object itself refuses writing, truncating and growing, also through a second descriptor
	_, err := f.WriteAt([]byte("x"), 0)
	assert.Error(t, err)
	assert.Error(t, f.Truncate(0))
	assert.Error(t, f.Truncate(4096))
	if other, oerr := os.OpenFile(filepath.Join("/proc/self/fd", strconv.Itoa(int(f.Fd()))), os.O_RDWR, 0); oerr == nil {
		_, werr := other.WriteAt([]byte("x"), 0)
		assert.Error(t, werr)
		// while a writable descriptor is open the kernel refuses to execute the object at all: closed before the next run
		require.NoError(t, other.Close())
	}
	assert.Equal(t, "original\n", runSealed(t, f))
}

func TestASelfContainedExecutableIsRequiredWhenAsked(t *testing.T) {
	_, _, serr := staged(t, []byte("#!/bin/sh\nexit 0\n"), true)
	require.NotNil(t, serr)
	assert.Equal(t, CodeNotSelfContained, serr.Code)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"static\") }\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module static\n\ngo 1.22\n"), 0o600))
	build := exec.Command("go", "build", "-o", "static", ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-buildvcs=false", "GOWORK=off")
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))
	content, err := os.ReadFile(filepath.Join(dir, "static"))
	require.NoError(t, err)

	f, _, serr := staged(t, content, true)
	require.Nil(t, serr)
	assert.Equal(t, "static\n", runSealed(t, f))
}
