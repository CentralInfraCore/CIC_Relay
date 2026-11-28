package releaseadmission

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A3: the applicability of the three PoC schemas. The payloads are the real candidates and the releases they replace; the keys are
// test keys. A status chain says the old release is not applicable (finding REG-2026-001) and names its replacement.

var a3Schemas = []string{"network-space", "subnet", "network-interface"}

func a3Payload(t *testing.T, group, schema string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "a3", group, schema+".yaml"))
	require.NoError(t, err)
	return string(b)
}

// a3Record is a ReleaseStatus record for a payload.
func a3Record(t *testing.T, schema, payload string, seq int, status string, supersedes any, replacement string) any {
	t.Helper()
	cd, err := ContentDigest(payload)
	require.NoError(t, err, "the real payload must have a determinable content identity under CICYAMLv1")
	s := fmt.Sprintf(`{"kind":"ReleaseStatus","subject":{"content":{"schema":%q,"content_version":"x","content_digest":%q},"artifact":{"file":%q,"artifact_digest":%q,"build_hash":"x"}},"status":%q,"effective_from":"2026-12-01T00:00:00Z","sequence":%d,"supersedes":null,"issuer":{"key":"k-status"}`,
		schema, cd, schema+".yaml", sha(payload), status, seq)
	if status != "applicable" {
		s += `,"reason":{"class":"security-finding","id":"REG-2026-001","summary":"wider than intended"}`
	}
	if replacement != "" {
		rd, err := ContentDigest(replacement)
		require.NoError(t, err)
		s += fmt.Sprintf(`,"replacement":{"content_version":"y","content_digest":%q,"artifact_digest":%q}`, rd, sha(replacement))
	}
	rec := mustDecode(t, s+`}`)
	if supersedes != nil {
		rec.(doc)["supersedes"] = supersedes
	}
	return rec
}

// a3Input signs payload with test keys and assembles an admission against the given chain.
func a3Input(t *testing.T, schema, payload string, records []any, withHead bool) Input {
	t.Helper()
	author, counter := edKey(t), edKey(t)
	raw := `{"kind":"TrustBundle","version":5,"anchors":["root-CIC"],"authorities":[{"key_id":"` + author.id + `","roles":["artifact:sign"]},{"key_id":"` + counter.id + `","roles":["artifact:countersign"]},{"key_id":"k-status","roles":["release-status:issue"]}],"required_roles":["artifact:sign","artifact:countersign"],"initial_checkpoint":{"min_head_sequence":5}}`
	b, err := ParseBundle(mustDecode(t, raw))
	require.NoError(t, err)
	pin, err := b.Digest()
	require.NoError(t, err)
	root, err := RootDigest(records)
	require.NoError(t, err)
	var head any
	if withHead {
		head = mustDecode(t, fmt.Sprintf(`{"kind":"ReleaseStatusHead","sequence":9,"root_digest":%q,"record_count":%d,"issued_at":"2026-12-05T06:00:00Z","valid_until":"2026-12-07T12:00:00Z"}`, root, len(records)))
	}
	art := sha(payload)
	return Input{
		Artifact: Artifact{Payload: payload, Signatures: []Signature{author.signature("artifact:sign", art), counter.signature("artifact:countersign", art)}},
		Verifier: CryptoVerifier{}, Schema: schema, Records: records, Head: head, Bundle: b,
		Operator: Operator{PinnedBundleDigest: pin, MinimumBundleVersion: 4}, Policy: Policy{MaxAge: 168 * time.Hour}, Now: ts(t, "2026-12-05T12:00:00Z"),
	}
}

func TestEveryCandidateAndEveryReplacedReleaseHasADeterminableIdentity(t *testing.T) {
	seen := map[string]string{}
	for _, s := range a3Schemas {
		for _, g := range []string{"old", "candidate"} {
			d, err := ContentDigest(a3Payload(t, g, s))
			require.NoError(t, err, g+"/"+s)
			assert.NotEqual(t, "", d)
			if prev, dup := seen[d]; dup {
				t.Errorf("%s/%s has the content identity of %s", g, s, prev)
			}
			seen[d] = g + "/" + s
		}
	}
	assert.Len(t, seen, 6, "old and new content differ for every schema")
}

func TestTheReplacedReleaseIsRefusedAndTheCandidateIsAdmitted(t *testing.T) {
	for _, s := range a3Schemas {
		oldP, newP := a3Payload(t, "old", s), a3Payload(t, "candidate", s)
		chain := []any{a3Record(t, s, oldP, 1, "not-applicable", nil, newP)}

		// the replaced release: signed correctly, authentic, fresh, and still refused because the chain says so
		res := Admit(a3Input(t, s, oldP, chain, true))
		assert.False(t, res.Admitted, s)
		assert.Equal(t, "REFUSE:not-applicable", res.Code, s)
		assert.Equal(t, "OK", res.Claims["authenticity"], s+": the signature is fine, the applicability is what refuses")

		// the candidate: no restriction on its content
		res = Admit(a3Input(t, s, newP, chain, true))
		assert.True(t, res.Admitted, "%s %v", s, res.Claims)
		assert.NotEqual(t, a3Digest(t, oldP), res.ContentDigest, s)

		// the same OLD content, re-signed with other bytes (a comment appended): the decision follows the content
		resigned := oldP + "\n# re-signed\n"
		res = Admit(a3Input(t, s, resigned, chain, true))
		assert.Equal(t, "REFUSE:not-applicable", res.Code, s+": a re-signed file of replaced content stays refused")
		assert.Equal(t, a3Digest(t, oldP), res.ContentDigest, s)
		assert.NotEqual(t, sha(oldP), res.ArtifactDigest, s)
	}
}

func a3Digest(t *testing.T, payload string) string {
	t.Helper()
	d, err := ContentDigest(payload)
	require.NoError(t, err)
	return d
}

func TestTheCandidatesOwnRecordDecidesAndTheChainIsEnforced(t *testing.T) {
	for _, s := range a3Schemas {
		oldP, newP := a3Payload(t, "old", s), a3Payload(t, "candidate", s)
		base := a3Record(t, s, oldP, 1, "not-applicable", nil, newP)

		// an explicit applicable record for the candidate: admitted
		app := a3Record(t, s, newP, 1, "applicable", nil, "")
		assert.True(t, Admit(a3Input(t, s, newP, []any{base, app}, true)).Admitted, s)

		// a restricted record for the candidate: refused
		restricted := a3Record(t, s, newP, 1, "restricted", nil, "")
		assert.Equal(t, "REFUSE:restricted", Admit(a3Input(t, s, newP, []any{base, restricted}, true)).Code, s)

		// a later record supersedes an earlier one of the same content: restricted, then applicable again
		rd, err := CanonicalDigest(restricted)
		require.NoError(t, err)
		again := a3Record(t, s, newP, 2, "applicable", rd, "")
		assert.True(t, Admit(a3Input(t, s, newP, []any{base, restricted, again}, true)).Admitted, s)

		// a record chain with a gap is broken, and everything fails closed
		gap := a3Record(t, s, newP, 3, "applicable", rd, "")
		res := Admit(a3Input(t, s, newP, []any{base, restricted, gap}, true))
		assert.False(t, res.Admitted, s)
		assert.Equal(t, "BAD_CHAIN", res.Code, s)

		// no head: nothing can be admitted, not even the candidate
		res = Admit(a3Input(t, s, newP, []any{base}, false))
		assert.False(t, res.Admitted, s)
		assert.Equal(t, "UNEVALUABLE", res.Claims["applicability"], s)

		// the candidate signed by only one role is not authentic, whatever the chain says
		in := a3Input(t, s, newP, []any{base}, true)
		in.Artifact.Signatures = in.Artifact.Signatures[:1]
		assert.Equal(t, "SIGNATURE_MISSING", Admit(in).Code, s)
	}
}

// The model is a NEGATIVE registry: no record under a valid, complete head means no restriction. A positive policy (admit only with an
// explicit applicable record) is a different rule and is not what is implemented; this test pins the implemented one.
func TestAbsenceOfARecordIsNotARefusal(t *testing.T) {
	s := "subnet"
	res := Admit(a3Input(t, s, a3Payload(t, "candidate", s), nil, true))
	assert.True(t, res.Admitted, "%v", res.Claims)
}
