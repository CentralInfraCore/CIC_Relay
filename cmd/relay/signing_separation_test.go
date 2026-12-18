package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/nexus/recorder"
	"centralrelay/core/nexus/types"
)

// transitKey behaves as a Vault Transit ECDSA key without "prehashed": it hashes what it is given, then signs or
// verifies. It keeps what it was asked to sign.
type transitKey struct {
	key    *ecdsa.PrivateKey
	signed [][]byte
}

func (k *transitKey) Sign(_ context.Context, data []byte) (string, error) {
	k.signed = append(k.signed, append([]byte(nil), data...))
	h := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, h[:])
	return base64.StdEncoding.EncodeToString(sig), err
}

func (k *transitKey) Verify(_ context.Context, data []byte, signature string) (bool, error) {
	raw, err := base64.StdEncoding.DecodeString(signature)
	h := sha256.Sum256(data)
	return err == nil && ecdsa.VerifyASN1(&k.key.PublicKey, h[:], raw), nil
}

func (k *transitKey) Decrypt(_ context.Context, b []byte) ([]byte, error) { return b, nil }
func (k *transitKey) HealthCheck(context.Context) error                   { return nil }

// The audit recorder and the signing component share a key. The recorder signs the 32-byte digest of its manifest; the
// component can at best be made to sign the text "sha256:<hex of that digest>". That signature does not verify as a record.
func TestSigningComponentSignatureIsNotARecordSignature(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key := &transitKey{key: priv}
	repo := t.TempDir()
	rec, err := recorder.NewGitStateRecorder(repo, key)
	require.NoError(t, err)
	_, err = rec.RecordState(ctx, types.ExpectedState{}, map[string]any{"k": "v"})
	require.NoError(t, err)
	require.NoError(t, rec.VerifyChain(ctx), "control: the record as written verifies")
	require.Len(t, key.signed, 1)
	digest := key.signed[0]
	require.Len(t, digest, 32, "the recorder signs a bare digest")

	// The closest a caller of cic.artifact.sign can come: raw_artifact equal to the manifest, so the hex is this digest.
	forged, err := key.Sign(ctx, []byte("sha256:"+hex.EncodeToString(digest)))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(repo, "signature.meta"), []byte(`{"signature":"`+forged+`"}`), 0o600))
	for _, args := range [][]string{{"add", "signature.meta"}, {"commit", "--amend", "--no-edit", "--no-verify"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	err = rec.VerifyChain(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signature verification failed")
}
