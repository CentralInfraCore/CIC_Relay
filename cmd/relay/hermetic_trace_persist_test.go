package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A write of the recorder is durable or it is an error: a directory that is not there, a name that cannot be renamed into place, and each of the
// files of an artifact failing in turn. A failed persistence is recorded as such and is never attested.

func TestADurableWriteFailsWhenTheFileCannotBePlaced(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, writeDurable(dir, "a.json", []byte("x")))
	got, err := os.ReadFile(filepath.Join(dir, "a.json"))
	require.NoError(t, err)
	assert.Equal(t, "x", string(got))
	require.NoError(t, writeDurable(dir, "a.json", []byte("y")), "a second write replaces the first")
	got, _ = os.ReadFile(filepath.Join(dir, "a.json"))
	assert.Equal(t, "y", string(got))
	assert.Error(t, writeDurable(filepath.Join(dir, "no-such-dir"), "a.json", []byte("x")), "no directory")
	assert.Error(t, writeDurable(dir, filepath.Join("no-such-sub", "a.json"), []byte("x")), "no directory to rename into")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "occupied", "child"), 0o700))
	assert.Error(t, writeDurable(dir, "occupied", []byte("x")), "a non-empty directory is not replaced by a file")
	left, err := filepath.Glob(filepath.Join(dir, ".v2-*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary file is left behind")
}

// Each file of the artifact failing in turn fails the persistence, leaves no attestation, and (with a key) records persisted=false.
func TestAPersistenceThatFailsInAnyFileIsRecordedAndNeverAttested(t *testing.T) {
	art, _ := productionArtifact(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	rk := &recorderKey{priv: priv, spki: spki, id: sha256Of(spki)}
	name := strings.TrimPrefix(art.ChainHash, "sha256:")
	for _, blocked := range []string{".decisions.json", ".contexts.json", ".json", ".interactions.json"} {
		src := newTraceSource(newIdentityRegistry(), "prod", nil)
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name+blocked, "child"), 0o700), blocked)
		_, err := src.persist(dir, art)
		assert.Error(t, err, blocked)
		assert.Error(t, src.traceSink(dir, rk, logrus.New())(context.Background(), art), blocked)
		_, err = os.Stat(filepath.Join(dir, name+".attestation.json"))
		assert.True(t, os.IsNotExist(err), "no attestation when %s could not be written", blocked)
		pj, err := os.ReadFile(filepath.Join(dir, name+".persistence.json"))
		require.NoError(t, err, blocked)
		var p map[string]any
		require.NoError(t, json.Unmarshal(pj, &p))
		assert.Equal(t, false, p["persisted"], blocked)
		assert.Equal(t, "PERSIST_FAILED", p["error_code"], blocked)
		// without a key the failure is an error and nothing more
		dir2 := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir2, name+blocked, "child"), 0o700))
		assert.Error(t, src.traceSink(dir2, nil, logrus.New())(context.Background(), art), blocked)
		_, err = os.Stat(filepath.Join(dir2, name+".persistence.json"))
		assert.True(t, os.IsNotExist(err), "no key, no persistence object")
	}
	// the attestation material or the persistence object failing after a good persistence is an error too
	for _, blocked := range []string{".attestation.json", ".persistence.json"} {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name+blocked, "child"), 0o700))
		assert.Error(t, newTraceSource(newIdentityRegistry(), "prod", nil).traceSink(dir, rk, logrus.New())(context.Background(), art), blocked)
	}
}
