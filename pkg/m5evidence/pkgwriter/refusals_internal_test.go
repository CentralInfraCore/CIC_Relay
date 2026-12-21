package pkgwriter

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
)

// A package is published only when it verifies, only beside a directory that does not exist, and a refused one leaves nothing behind.
func TestAPackageIsPublishedOnlyWhenItVerifiesAndARefusedOneLeavesNothing(t *testing.T) {
	files := map[string][]byte{"a.json": []byte("{}"), "sub/b.json": []byte("[]")}
	root := t.TempDir()

	dir := filepath.Join(root, "ok")
	var seen []string
	require.NoError(t, publish(dir, files, func(fsys fs.FS) m5evidence.Result {
		for name := range files {
			if _, err := fsys.Open(name); err == nil {
				seen = append(seen, name)
			}
		}
		return m5evidence.Result{Accepted: true}
	}))
	require.Len(t, seen, 2, "the verifier sees the files before the package is in place")
	b, err := os.ReadFile(filepath.Join(dir, "sub", "b.json"))
	require.NoError(t, err)
	require.Equal(t, "[]", string(b))

	require.ErrorIs(t, publish(dir, files, nil), ErrExists, "an existing directory is never written over")

	refused := filepath.Join(root, "refused")
	err = publish(refused, files, func(fs.FS) m5evidence.Result {
		return m5evidence.Result{Accepted: false, Code: "SOME_CODE", Detail: "the detail"}
	})
	require.ErrorIs(t, err, ErrNotVerified)
	require.Contains(t, err.Error(), "SOME_CODE")
	require.Contains(t, err.Error(), "the detail")
	_, statErr := os.Lstat(refused)
	require.True(t, os.IsNotExist(statErr), "a package that does not verify is not published")
	left, err := os.ReadDir(root)
	require.NoError(t, err)
	for _, e := range left {
		require.False(t, strings.HasPrefix(e.Name(), ".pkg-"), "the working directory of a refused package is removed: %s", e.Name())
	}

	// without a verifier the package is published as it is
	require.NoError(t, publish(filepath.Join(root, "unchecked"), files, nil))

	// a parent that is a file cannot hold a package
	blocker := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	require.Error(t, publish(filepath.Join(blocker, "pkg"), files, nil))
}

// The trust material of a package is the ledger and its high-water mark; without either, nothing is written.
func TestTheTrustMaterialNeedsTheLedgerAndItsHighWaterMark(t *testing.T) {
	m := Material{LedgerDir: t.TempDir(), History: []Bundle{{Version: 7, Digest: "sha256:d", Bytes: []byte("{}")}}, Keys: map[string][]byte{"k": {1, 2, 3}}}
	require.Error(t, common(map[string][]byte{}, m), "no ledger")
	require.NoError(t, os.WriteFile(filepath.Join(m.LedgerDir, "approvals.ledger"), []byte("L"), 0o600))
	require.Error(t, common(map[string][]byte{}, m), "no high-water mark")
	require.NoError(t, os.WriteFile(filepath.Join(m.LedgerDir, "approvals.highwater"), []byte("H"), 0o600))
	files := map[string][]byte{}
	require.NoError(t, common(files, m))
	require.Equal(t, "L", string(files["ledger.log"]))
	require.Equal(t, "H", string(files["ledger.highwater"]))
	require.Equal(t, "{}", string(files["bundles/7.json"]))
	require.Contains(t, string(files["history.json"]), `"version":7`)
	require.Contains(t, string(files["keys.json"]), `"k":"AQID"`)
	cur, err := current(m)
	require.NoError(t, err)
	require.Equal(t, uint64(7), cur.Version)
	_, err = current(Material{})
	require.Error(t, err, "a package without a trust bundle history has no bundle in force")
}

// The revocation list is digested in sorted order, so the same set is always the same digest, and a different set is a different one.
func TestTheRevocationListIsDigestedInSortedOrder(t *testing.T) {
	a, err := revokesDigest([]string{"b", "a"})
	require.NoError(t, err)
	b, err := revokesDigest([]string{"a", "b"})
	require.NoError(t, err)
	c, err := revokesDigest([]string{"a"})
	require.NoError(t, err)
	e, err := revokesDigest(nil)
	require.NoError(t, err)
	require.Equal(t, a, b)
	require.NotEqual(t, a, c)
	require.NotEqual(t, c, e)
	require.Equal(t, hexSum([]byte("[]")), e)
}

// A package of an update, a create or a delete is written only from the outcome of its own kind, with the record of the send and the bytes
// that were sent.
func TestAnUpdateCreateOrDeletePackageNeedsTheOutcomeOfItsOwnKind(t *testing.T) {
	dir := func() string { return filepath.Join(t.TempDir(), "p") }
	done := &controlledwrite.Outcome{State: controlledwrite.StateCompleted}
	uncertain := &controlledwrite.Outcome{State: controlledwrite.StateUncertain}
	noRecord := &controlledwrite.Outcome{State: controlledwrite.StateCompleted}
	noRecord.Record.InteractionDigest = ""
	withRecord := &controlledwrite.Outcome{State: controlledwrite.StateCompleted}
	withRecord.Record.InteractionDigest = "sha256:i"
	withRecord.Record.RequestBodySHA256 = hexSum([]byte("sent"))

	for name, err := range map[string]error{
		"update, no outcome":       WriteUpdate(dir(), nil, Update{}, Material{}, nil),
		"update, uncertain":        WriteUpdate(dir(), uncertain, Update{}, Material{}, nil),
		"create, no outcome":       WriteCreate(dir(), nil, Create{}, Material{}, nil),
		"create, no create info":   WriteCreate(dir(), done, Create{}, Material{}, nil),
		"create, uncertain":        WriteCreate(dir(), uncertain, Create{Info: &controlledwrite.CreateInfo{}}, Material{}, nil),
		"delete, no outcome":       WriteDelete(dir(), nil, Delete{}, Material{}, nil),
		"delete, completed":        WriteDelete(dir(), done, Delete{}, Material{}, nil),
		"resolved delete, planned": WriteDelete(dir(), done, Delete{Resolution: &DeleteResolution{}}, Material{}, nil),
	} {
		require.Error(t, err, name)
		require.True(t, errors.Is(err, ErrNotCompleted) || errors.Is(err, ErrNotRequested), "%s: %v", name, err)
	}
	require.ErrorIs(t, WriteUpdate(dir(), noRecord, Update{}, Material{}, nil), ErrNoInteraction)
	require.ErrorIs(t, WriteCreate(dir(), noRecord, Create{Info: &controlledwrite.CreateInfo{}}, Material{}, nil), ErrNoInteraction)
	require.ErrorIs(t, WriteUpdate(dir(), withRecord, Update{Sent: []byte("other")}, Material{}, nil), ErrBodyMismatch)
	require.ErrorIs(t, WriteCreate(dir(), withRecord, Create{Info: &controlledwrite.CreateInfo{}, Sent: []byte("other")}, Material{}, nil), ErrBodyMismatch)
}
