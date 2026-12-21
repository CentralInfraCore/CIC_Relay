package m5evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeTo writes the package and its policy file to dir the way an operator would hold them.
func writeTo(t *testing.T, b *built, dir string) (policyPath string) {
	for name, data := range b.files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, data, 0o600))
	}
	pol := jb(t, map[string]any{"pinned_current_bundle_digest": b.pol.PinnedCurrentBundleDigest, "writer_key_id": b.pol.WriterKeyID,
		"pinned_contract_digests": b.pol.PinnedContractDigests, "record_signed_at": b.pol.RecordSignedAt})
	policyPath = filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(policyPath, pol, 0o600))
	return policyPath
}

// TestVerifyDirReadsTheDiskAndPolicyFile verifies a package written to disk with the policy parsed from its file; with
// M5_DUMP_PACKAGE set it also leaves a copy there for the command-line smoke test.
func TestVerifyDirReadsTheDiskAndPolicyFile(t *testing.T) {
	b := build(t, newSpec())
	dir := t.TempDir()
	pp := writeTo(t, b, dir)
	raw, err := os.ReadFile(pp)
	require.NoError(t, err)
	pol, err := ParsePolicy(raw)
	require.NoError(t, err)
	accept(t, VerifyDir(dir, pol))
	require.NoError(t, os.Remove(filepath.Join(dir, "observe1.json")))
	need(t, VerifyDir(dir, pol), ReasonProducerClaimOnly)
	if d := os.Getenv("M5_DUMP_PACKAGE"); d != "" {
		writeTo(t, b, d)
	}
}
