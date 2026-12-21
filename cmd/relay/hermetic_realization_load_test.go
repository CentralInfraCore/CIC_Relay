package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realization"
)

// The operator's realization context is admitted whole or the relay does not start: unset is none, a path without a pin authenticates nothing,
// and a file that is gone, a pin that is not the file's and an object that is no context are each an error that leaves no context behind.

func TestTheRealizationContextIsAdmittedOnlyWithItsPin(t *testing.T) {
	saved := admittedRealization
	t.Cleanup(func() { admittedRealization = saved })
	admittedRealization = nil
	dir := t.TempDir()
	raw := synthetic.Bytes(t, map[string]any{"kind": "CICRealizationContext", "version": 1, "context_id": "ctx-1", "provider": "oci", "region": "eu-frankfurt-1",
		"host": cwHost, "base_path": "/20160918", "scope_id": vcnCompartment})
	path := filepath.Join(dir, "context.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	t.Setenv(realizationContextEnv, "")
	t.Setenv(realizationContextPinEnv, "")
	require.NoError(t, loadRealizationContext())
	assert.Nil(t, admittedRealization)
	assert.Equal(t, cabinet.None, realizationDigest(), "no context is none")

	t.Setenv(realizationContextEnv, path)
	assert.ErrorContains(t, loadRealizationContext(), realizationContextPinEnv, "a path without a pin")
	t.Setenv(realizationContextPinEnv, realization.Digest(raw))
	t.Setenv(realizationContextEnv, filepath.Join(dir, "gone.json"))
	assert.Error(t, loadRealizationContext(), "a file that is not there")
	t.Setenv(realizationContextEnv, path)
	t.Setenv(realizationContextPinEnv, "sha256:"+strings.Repeat("0", 64))
	assert.Error(t, loadRealizationContext(), "a pin that is not the file's")
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("not a context"), 0o600))
	t.Setenv(realizationContextEnv, bad)
	t.Setenv(realizationContextPinEnv, realization.Digest([]byte("not a context")))
	assert.Error(t, loadRealizationContext(), "an object that is no context")
	assert.Nil(t, admittedRealization, "none of the failures left a context behind")

	t.Setenv(realizationContextEnv, path)
	t.Setenv(realizationContextPinEnv, realization.Digest(raw))
	require.NoError(t, loadRealizationContext())
	require.NotNil(t, admittedRealization)
	assert.Equal(t, realization.Digest(raw), realizationDigest())
}
