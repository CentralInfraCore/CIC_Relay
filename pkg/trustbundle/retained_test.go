package trustbundle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRetainedStore: the exact bytes come back for the version, a missing or ambiguous version is unavailable, and a Put of
// bytes that are not the admitted bundle is refused.
func TestRetainedStore(t *testing.T) {
	raw := mk(7, auth([2]string{k1, RoleChangeApprove}), nil)
	adm, err := admit(t, raw, State{})
	require.NoError(t, err)

	st, err := NewRetainedStore(filepath.Join(t.TempDir(), "retained"))
	require.NoError(t, err)

	// positive control: Put then Lookup returns the very bytes
	require.NoError(t, st.Put(adm, []byte(raw)))
	got, ok := st.Lookup(7)
	require.True(t, ok)
	assert.Equal(t, raw, string(got))
	// idempotent
	require.NoError(t, st.Put(adm, []byte(raw)))

	// refusals
	_, ok = st.Lookup(8)
	assert.False(t, ok, "a version never retained is unavailable")
	other := mk(7, auth([2]string{k2, RoleChangeApprove}), nil)
	assert.Error(t, st.Put(adm, []byte(other)), "bytes that do not hash to the admitted digest are refused")
	assert.Error(t, st.Put(nil, []byte(raw)))
	_, err = NewRetainedStore("")
	assert.Error(t, err)

	// two files claiming one version are ambiguous, hence unavailable
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(mustName(t, st, 7)), "v7-"+hx("e")[7:]+".json"), []byte("{}"), 0o600))
	_, ok = st.Lookup(7)
	assert.False(t, ok)
}

// mustName returns the path of the single retained file of a version.
func mustName(t *testing.T, st *RetainedStore, version uint64) string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(st.dir, "v"+itoa(int(version))+"-*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, names)
	return names[0]
}

// TestRetainedStoreFeedsHistoricalAuthenticity: bytes from the store satisfy AdmitHistorical for the recorded digest, and a
// file altered on disk does not.
func TestRetainedStoreFeedsHistoricalAuthenticity(t *testing.T) {
	raw := mk(6, auth([2]string{k1, RoleChangeApprove}), nil)
	adm, err := admit(t, raw, State{})
	require.NoError(t, err)
	st, err := NewRetainedStore(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, st.Put(adm, []byte(raw)))

	b, ok := st.Lookup(6)
	require.True(t, ok)
	_, err = AdmitHistorical(b, 6, adm.Digest)
	assert.NoError(t, err)

	require.NoError(t, os.WriteFile(mustName(t, st, 6), []byte(mk(6, auth([2]string{k2, RoleChangeApprove}), nil)), 0o600))
	b, ok = st.Lookup(6)
	require.True(t, ok)
	_, err = AdmitHistorical(b, 6, adm.Digest)
	assert.Equal(t, CodeNotPinned, CodeOf(err), "an altered retained file is not the recorded bundle")
}
