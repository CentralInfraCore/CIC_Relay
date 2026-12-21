package m5evidence_test

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
)

// A resolution that carries its attempt (format 1) is verified from the retained bytes of the original write; the package of the same create
// without the attempt is the format of the digests alone.
func TestAResolutionOfFormatOneVerifiesAndNoSingleChangeToItDoes(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ev := observation(`[{"id":"ocid1.thing.a","display-name":"` + e2eName + `"}]`)
	_, in := x.resolve(out, "EFFECTED", ev)
	grant := js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": "list-things", "HostBoundary": "sign+send", "Effect": "external-read"})
	a := &pkgwriter.Attempt{Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Absence: x.absence, Sent: x.body, AuthorizedAt: x.w.Now,
		Reason: "connection reset", Method: "POST", Path: "/synthetic/things", Module: js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
			"Operation": "create-synthetic", "HostBoundary": "sign+send", "Effect": "external-write"}), ReadAuthz: grant}
	dir := filepath.Join(t.TempDir(), "r1")
	require.NoError(t, pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in, Attempt: a}, x.material(), nil))
	files := packageFilesOf(t, dir)

	verify := func(f map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
		return m5evidence.VerifyResolution(fstest.MapFS(toMapFS(f)), pol)
	}
	pol := x.policy()
	r := verify(files, pol)
	require.True(t, r.Accepted, "%s %s", r.Code, r.Detail)
	for _, step := range []string{"original-attempt", "read-origin", "record-claims", "ledger", "proof-chain"} {
		require.Contains(t, r.Checks, step)
	}
	require.True(t, m5evidence.VerifyResolutionDir(dir, pol).Accepted, "the same package from its directory")

	// the same create without the attempt is the format of the digests alone: it has none of the attempt's files
	plain := filepath.Join(t.TempDir(), "plain")
	require.NoError(t, pkgwriter.WriteResolution(plain, pkgwriter.Resolution{Input: in}, x.material(), nil))
	pf := packageFilesOf(t, plain)
	require.NotContains(t, pf, "attempt.json")
	require.True(t, verify(pf, pol).Accepted)

	// every file is needed and no file is the same bytes changed
	for name := range files {
		r := verify(withFile(files, name, nil), pol)
		require.False(t, r.Accepted, "without %s", name)
		require.NotEmpty(t, r.Code, "without %s", name)
		r = verify(withFile(files, name, func(b []byte) []byte { return append(append([]byte(nil), b...), ' ', 'x') }), pol)
		require.False(t, r.Accepted, "%s with a byte added", name)
	}

	// the attempt names the write the resolution closes: each member is bound, and an unknown one is refused
	for member, other := range map[string]any{
		"approval_digest": hexOf([]byte("another")), "decision_digest": hexOf([]byte("another")), "reason": "another reason", "method": "PUT",
		"path": "/other", "request_body_sha256": hexOf([]byte("another")), "scope_id": "other", "logical_target": "other", "module": "not a grant",
		"kind": "CICM5Other", "surprise": 1,
	} {
		r := verify(withFile(files, "attempt.json", setMember(t, member, other)), pol)
		require.False(t, r.Accepted, "attempt member %s changed", member)
		if member != "surprise" {
			r = verify(withFile(files, "attempt.json", setMember(t, member, nil)), pol)
			require.False(t, r.Accepted, "attempt member %s removed", member)
		}
	}
	// the record names the attempt, the read and the authority of the read
	for member, other := range map[string]any{"attempt_digest": hexOf([]byte("another")), "read_authz_digest": hexOf([]byte("another")),
		"read_interaction_digest": hexOf([]byte("another")), "approval_digest": hexOf([]byte("another")), "kind": "CICM5Other"} {
		require.False(t, verify(withFile(files, "record.json", setMember(t, member, other)), pol).Accepted, "record member %s changed", member)
		require.False(t, verify(withFile(files, "record.json", setMember(t, member, nil)), pol).Accepted, "record member %s removed", member)
	}
	// the authority of the read is a grant of the read, and of nothing else
	for name, grant := range map[string]map[string]any{
		"a write grant": {"Effect": "external-write"}, "another boundary": {"HostBoundary": "sign"}, "an empty member": {"ModuleID": ""},
		"an unknown member": {"Surprise": "x"},
	} {
		changed := withFile(files, "read_authz.json", func(b []byte) []byte {
			var m map[string]any
			require.NoError(t, json.Unmarshal(b, &m))
			for k, v := range grant {
				m[k] = v
			}
			out, err := json.Marshal(m)
			require.NoError(t, err)
			return out
		})
		require.False(t, verify(changed, pol).Accepted, name)
	}
	require.False(t, verify(files, m5evidence.Policy{}).Accepted, "no pinned bundle")
}
