package m5evidence_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// fixturePackage reads a package of the verifier's fixtures as files, and the policy that goes with it.
func fixturePackage(t *testing.T, set, name string) (map[string][]byte, m5evidence.Policy, []byte) {
	t.Helper()
	root := filepath.Join("..", "o1verify", "testdata", set)
	raw, err := os.ReadFile(filepath.Join(root, "policy.json"))
	require.NoError(t, err)
	pol, err := m5evidence.ParsePolicy(raw)
	require.NoError(t, err)
	files := map[string][]byte{}
	require.NoError(t, fs.WalkDir(os.DirFS(filepath.Join(root, name)), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(filepath.Join(root, name, p))
		files[p] = b
		return err
	}))
	return files, pol, raw
}

func withFile(files map[string][]byte, name string, f func([]byte) []byte) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range files {
		out[k] = append([]byte(nil), v...)
	}
	if f == nil {
		delete(out, name)
	} else {
		out[name] = f(out[name])
	}
	return out
}

// setMember changes one member of a JSON file; a nil value removes it.
func setMember(t *testing.T, member string, value any) func([]byte) []byte {
	return func(b []byte) []byte {
		var m map[string]any
		require.NoError(t, json.Unmarshal(b, &m))
		if value == nil {
			delete(m, member)
		} else {
			m[member] = value
		}
		out, err := json.Marshal(m)
		require.NoError(t, err)
		return out
	}
}

// A recorded package verifies as it was recorded, and no single change to it does: each file is needed, each member of the record is
// bound, and the proof chain, the evidence and the pinned bundle are held to what the verifier recomputes.
func TestTheRecordedPackagesVerifyAndNoSingleChangeToThemDoes(t *testing.T) {
	for _, c := range []struct {
		name, set, dir string
		verify         func(fs.FS, m5evidence.Policy) m5evidence.Result
		record         string
		evidence       string
		members        map[string]any
		kind           string
	}{
		{"binding", "e3-bind", "binding", m5evidence.VerifyBinding, "record.json", "bind_evidence.bin",
			map[string]any{"resource_id": "ocid1.other", "scope_id": "other", "logical_target": "other", "operation": "other", "binding_digest": "sha256:" + string(bytes.Repeat([]byte("1"), 64)),
				"evidence_digest": "sha256:" + string(bytes.Repeat([]byte("2"), 64)), "read_interaction_digest": "sha256:" + string(bytes.Repeat([]byte("3"), 64)),
				"read_authz_digest": "sha256:" + string(bytes.Repeat([]byte("4"), 64)), "approval_digest": "sha256:" + string(bytes.Repeat([]byte("5"), 64)),
				"decision_digest": "sha256:" + string(bytes.Repeat([]byte("6"), 64)), "bundle_digest": "sha256:" + string(bytes.Repeat([]byte("7"), 64)),
				"revokes_digest": "sha256:" + string(bytes.Repeat([]byte("8"), 64)), "bundle_version": 99, "authorized_at": "2020-01-01T00:00:00Z",
				"kind": "CICM5Other", "unknown": "member"}, "CICM5BindingRecordV0"},
		{"adoption", "e5-adopt", "adoption", m5evidence.VerifyAdoption, "record.json", "adopt_evidence.bin",
			map[string]any{"resource_id": "ocid1.other", "scope_id": "other", "logical_target": "other", "operation": "other", "binding_digest": "sha256:" + string(bytes.Repeat([]byte("1"), 64)),
				"evidence_digest": "sha256:" + string(bytes.Repeat([]byte("2"), 64)), "read_interaction_digest": "sha256:" + string(bytes.Repeat([]byte("3"), 64)),
				"read_authz_digest": "sha256:" + string(bytes.Repeat([]byte("4"), 64)), "approval_digest": "sha256:" + string(bytes.Repeat([]byte("5"), 64)),
				"decision_digest": "sha256:" + string(bytes.Repeat([]byte("6"), 64)), "bundle_digest": "sha256:" + string(bytes.Repeat([]byte("7"), 64)),
				"bundle_version": 99, "kind": "CICM5Other", "unknown": "member"}, "CICM5AdoptionRecordV0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files, pol, raw := fixturePackage(t, c.set, c.dir)
			ok := c.verify(fstest.MapFS(toMapFS(files)), pol)
			require.True(t, ok.Accepted, "the recorded package: %s %s", ok.Code, ok.Detail)

			// every file of the package is needed
			var names []string
			for n := range files {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				r := c.verify(fstest.MapFS(toMapFS(withFile(files, n, nil))), pol)
				assert.False(t, r.Accepted, "without %s", n)
				assert.NotEmpty(t, r.Code, "without %s", n)
			}
			// no file is the same bytes changed
			for _, n := range names {
				r := c.verify(fstest.MapFS(toMapFS(withFile(files, n, func(b []byte) []byte { return append(append([]byte(nil), b...), ' ', 'x') }))), pol)
				assert.False(t, r.Accepted, "%s with a byte added", n)
			}
			// every member of the record is bound to what the verifier recomputes, and an unknown or missing one is refused
			for member, other := range c.members {
				r := c.verify(fstest.MapFS(toMapFS(withFile(files, c.record, setMember(t, member, other)))), pol)
				assert.False(t, r.Accepted, "record member %s changed", member)
				if member == "unknown" {
					continue // an unknown member is refused when added; removing what was never there changes nothing
				}
				r = c.verify(fstest.MapFS(toMapFS(withFile(files, c.record, setMember(t, member, nil)))), pol)
				assert.False(t, r.Accepted, "record member %s removed", member)
			}
			assert.False(t, c.verify(fstest.MapFS(toMapFS(withFile(files, c.record, setMember(t, "kind", 1)))), pol).Accepted, "a kind that is no string")
			assert.False(t, c.verify(fstest.MapFS(toMapFS(withFile(files, c.record, func([]byte) []byte { return []byte(`[]`) }))), pol).Accepted, "a record that is no object")
			assert.False(t, c.verify(fstest.MapFS(toMapFS(withFile(files, c.evidence, func(b []byte) []byte { return b[:len(b)/2] }))), pol).Accepted, "evidence cut in half")
			assert.False(t, c.verify(fstest.MapFS(toMapFS(files)), m5evidence.Policy{}).Accepted, "no pinned bundle in the policy")

			// the pinned bundle is the one the package was made under, and no other
			var pm map[string]any
			require.NoError(t, json.Unmarshal(raw, &pm))
			pm["pinned_current_bundle_digest"] = "sha256:" + string(bytes.Repeat([]byte("a"), 64))
			other, err := json.Marshal(pm)
			require.NoError(t, err)
			otherPol, err := m5evidence.ParsePolicy(other)
			require.NoError(t, err)
			assert.False(t, c.verify(fstest.MapFS(toMapFS(files)), otherPol).Accepted, "another pinned bundle")
		})
	}
}

func toMapFS(files map[string][]byte) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: v}
	}
	return m
}

// The bindings of a ledger are read from the ledger alone: the adopted object with its origin and state, as far as the entry asked for; a
// ledger that is corrupt or asked past its end is never read.
func TestTheBindingsOfARecordedLedgerAreReadWholeOrNotAtAll(t *testing.T) {
	adopted, _, _ := fixturePackage(t, "e5-adopt", "adoption")
	bs, head, err := m5evidence.LedgerBindings(adopted["ledger.log"], 0)
	require.NoError(t, err)
	require.NotEmpty(t, head)
	require.NotEmpty(t, bs)
	require.Equal(t, m5evidence.BindingAdopted, bs[0].Origin)
	require.NotEmpty(t, bs[0].Object)
	require.NotEmpty(t, bs[0].Logical)

	// asking through the last entry is asking for the whole; asking for none of the binding shows none
	n := uint64(bytes.Count(adopted["ledger.log"], []byte("\n")))
	whole, head2, err := m5evidence.LedgerBindings(adopted["ledger.log"], n)
	require.NoError(t, err)
	require.Equal(t, bs, whole)
	require.Equal(t, head, head2)
	_, _, err = m5evidence.LedgerBindings(adopted["ledger.log"], n+1)
	require.Error(t, err, "an entry the ledger does not hold")
	first, _, err := m5evidence.LedgerBindings(adopted["ledger.log"], 1)
	require.NoError(t, err)
	require.LessOrEqual(t, len(first), len(bs))

	// a ledger that is not whole is refused, never read
	_, _, err = m5evidence.LedgerBindings([]byte(`{"seq":1`), 0)
	require.Error(t, err)
	_, _, err = m5evidence.LedgerBindings(bytes.Replace(adopted["ledger.log"], []byte(`"seq":1`), []byte(`"seq":2`), 1), 0)
	require.Error(t, err, "a gap in the sequence")
	_, _, err = m5evidence.LedgerBindings(append(append([]byte(nil), adopted["ledger.log"]...), []byte("x\n")...), 0)
	require.Error(t, err, "a line that is no entry")

	// the create package's ledger holds the create's binding
	created, _, _ := fixturePackage(t, "e3-bind", "binding")
	cb, _, err := m5evidence.LedgerBindings(created["ledger.log"], 0)
	require.NoError(t, err)
	require.NotEmpty(t, cb)

	// the directory forms read what the memory forms do
	dir := filepath.Join("..", "o1verify", "testdata", "e3-bind", "binding")
	_, pol, _ := fixturePackage(t, "e3-bind", "binding")
	require.True(t, m5evidence.VerifyBindingDir(dir, pol).Accepted)
	require.NotEmpty(t, m5evidence.BindingProof())
	for _, s := range m5evidence.BindingProof() {
		require.Contains(t, created, s[1], "every proven file is in the package")
	}
}
