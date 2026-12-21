package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
)

// What a create's closing rests on is the attempt as the host kept it, with the time it was authorized and the record of how the body was
// derived: an attempt that lacks either gives nothing to close on.
func TestWhatACreateIsClosedOnIsTheKeptAttemptWithItsTimeAndDerivation(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 400)
	ev := e.keptEvidence(t, ad)
	raw, err := json.Marshal(e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a")["decision"])
	require.NoError(t, err)
	rd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	wf := controlledWriteFiles

	k, err := wf.keptCreate(rd)
	require.NoError(t, err)
	assert.NotEmpty(t, k.serializerID)
	assert.False(t, k.authorizedAt.IsZero())

	dir := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(ad, "sha256:"))
	orig, err := os.ReadFile(filepath.Join(dir, "attempt.json"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), orig, 0o600)) })
	patch := func(key string, v any) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(orig, &m))
		m[key] = v
		b, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), b, 0o600))
	}
	for _, key := range []string{"serializer_id", "expected_prr_digest", "actual_prr_digest"} {
		patch(key, "")
		_, err = wf.keptCreate(rd)
		assert.ErrorContains(t, err, "no record of the body derivation", key)
	}
	patch("authorized_at", "yesterday")
	_, err = wf.keptCreate(rd)
	assert.Error(t, err)
	require.NoError(t, os.Remove(filepath.Join(dir, "attempt.json")))
	_, err = wf.keptCreate(rd)
	assert.Error(t, err)
}
