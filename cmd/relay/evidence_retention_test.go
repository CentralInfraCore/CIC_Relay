package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/evidencestore"
)

// ORIGIN-1 without an evaluator: a step that only collected evidence has it persisted with the run; one that collected
// nothing leaves no store.
func TestEvidenceOfAStepWithoutAnEvaluationIsPersisted(t *testing.T) {
	run, _, _ := runSendE2E(t, sendHost)
	_, err := os.Stat(filepath.Join(run.dir, evidenceObjectsDir))
	assert.True(t, os.IsNotExist(err), "nothing was retained")

	ids := newIdentityRegistry()
	src := newTraceSource(ids, "prod", nil)
	step := run.art.Steps[0]
	kept := []byte(`{"id":"x"}`)
	src.objects[step.References.HostInteractions.Digest] = [][]byte{kept}
	dir := t.TempDir()
	require.NoError(t, src.storeEvidence(dir, run.art))
	store, err := evidencestore.Open(filepath.Join(dir, evidenceObjectsDir))
	require.NoError(t, err)
	got, err := store.Get(evidencestore.Digest(kept))
	require.NoError(t, err)
	assert.Equal(t, kept, got)

	t.Run("evidence that cannot be written fails the persistence", func(t *testing.T) {
		blocked := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(blocked, evidenceObjectsDir), nil, 0o600))
		assert.Error(t, src.storeEvidence(blocked, run.art))
	})
}
