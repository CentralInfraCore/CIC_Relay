package o1verify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const execA, execB = "0b1c2d3e-4f50-4a61-9b72-8c93a4b5c6d7", "1b1c2d3e-4f50-4a61-9b72-8c93a4b5c6d7"

func v3Record(id string) map[string]any {
	return map[string]any{"workflow_id": "wf", "trust_mode": "prod", "principal": "none", "realization_context_digest": "none", "execution_id": id}
}

// refOf is the digest a step references a context record by.
func refOf(t *testing.T, rec map[string]any) string {
	t.Helper()
	d, _, _, ok := contextDigest(rec)
	require.True(t, ok)
	return d
}

func stepWith(ref string) any {
	return map[string]any{"references": map[string]any{"execution_context": map[string]any{"digest": ref}}}
}

// identityProblems applies the identity check to steps referencing the given contexts.
func identityProblems(contexts map[string]map[string]any, refs ...string) (string, []string) {
	var steps []any
	for _, r := range refs {
		steps = append(steps, stepWith(r))
	}
	var problems []string
	res := &Result{}
	checkExecutionIdentity(steps, Options{ExecutionContexts: contexts}, res, func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) })
	return strings.Join(problems, " | "), res.UnresolvedReferences
}

func TestTheVersion3ContextTextIsFixed(t *testing.T) {
	want := sha([]byte("CICEXECCTXv3\nworkflow_id=wf\ntrust_mode=prod\nprincipal=none\nrealization_context_digest=none\nexecution_id=" + execA + "\n"))
	assert.Equal(t, want, refOf(t, v3Record(execA)))
}

func TestOneExecutionIdentityPerArtifact(t *testing.T) {
	a, b := v3Record(execA), v3Record(execB)
	old := v3Record(execA)
	delete(old, "execution_id")
	ra, rb, ro := refOf(t, a), refOf(t, b), refOf(t, old)
	require.NotEqual(t, ra, rb, "the identity is bound by the context digest")
	all := map[string]map[string]any{ra: a, rb: b, ro: old}

	for name, c := range map[string]struct {
		refs []string
		want string
	}{
		"one identity":                  {[]string{ra, ra}, ""},
		"version 2 only":                {[]string{ro, ro}, ""},
		"two identities":                {[]string{ra, rb}, "EXECUTION_ID_INCONSISTENT"},
		"a step without identity":       {[]string{ra, ro}, "EXECUTION_CONTEXT_VERSION_MIXED"},
		"a step without identity first": {[]string{ro, ra}, "EXECUTION_CONTEXT_VERSION_MIXED"},
	} {
		got, unresolved := identityProblems(all, c.refs...)
		assert.Empty(t, unresolved, name)
		if c.want == "" {
			assert.Empty(t, got, name)
		} else {
			assert.Contains(t, got, c.want, name)
		}
	}

	// a missing record next to an identity is unresolved, not ignored; among version 2 records it stays as before
	got, unresolved := identityProblems(all, ra, "sha256:gone")
	assert.Empty(t, got)
	assert.Equal(t, []string{"execution_context:sha256:gone"}, unresolved)
	_, unresolved = identityProblems(all, ro, "sha256:gone")
	assert.Empty(t, unresolved)
}

func TestABadVersion3RecordIsRefused(t *testing.T) {
	good := v3Record(execA)
	ref := refOf(t, good)

	swapped := v3Record(execB)
	got, _ := identityProblems(map[string]map[string]any{ref: swapped}, ref)
	assert.Contains(t, got, "EXECUTION_CONTEXT_DIGEST_MISMATCH", "another execution's context under this reference")

	extra := v3Record(execA)
	extra["note"] = "unbound"
	got, _ = identityProblems(map[string]map[string]any{ref: extra}, ref)
	assert.Contains(t, got, "EXECUTION_CONTEXT_RECORD_INCOMPLETE")

	missing := v3Record(execA)
	delete(missing, "principal")
	missing["note"] = "same count"
	got, _ = identityProblems(map[string]map[string]any{ref: missing}, ref)
	assert.Contains(t, got, "EXECUTION_CONTEXT_RECORD_INCOMPLETE")

	for _, id := range []string{"unavailable", "", strings.ToUpper(execA), strings.Replace(execA, "-4a61", "-1a61", 1)} {
		rec := v3Record(id)
		r := refOf(t, rec)
		got, _ = identityProblems(map[string]map[string]any{r: rec}, r)
		assert.Contains(t, got, "EXECUTION_ID_INVALID", "%q", id)
	}
}

func TestAClaimIsReadAndReuseAcrossChainsIsRefused(t *testing.T) {
	rec := v3Record(execA)
	ref := refOf(t, rec)
	doc := func(chain, ref string) []byte {
		b, err := json.Marshal(map[string]any{"chain_hash": chain, "steps": []any{stepWith(ref)}})
		require.NoError(t, err)
		return b
	}
	contexts := map[string]map[string]any{ref: rec}
	claim, ok := ClaimOf(doc("sha256:one", ref), contexts)
	require.True(t, ok)
	assert.Equal(t, ExecutionClaim{ExecutionID: execA, ChainHash: "sha256:one"}, claim)
	for _, d := range [][]byte{doc("c", "sha256:gone"), []byte("{"), []byte(`{"chain_hash":"c","steps":[]}`)} {
		_, ok := ClaimOf(d, contexts)
		assert.False(t, ok, "%s", d)
	}

	other := ExecutionClaim{ExecutionID: execB, ChainHash: "sha256:two"}
	assert.NoError(t, CheckExecutionClaims(nil))
	assert.NoError(t, CheckExecutionClaims([]ExecutionClaim{claim, claim, other}))
	err := CheckExecutionClaims([]ExecutionClaim{claim, other, {ExecutionID: execA, ChainHash: "sha256:three"}})
	assert.ErrorIs(t, err, ErrExecutionIDReused)
}
