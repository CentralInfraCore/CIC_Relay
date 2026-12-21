package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// TestRunUsageAndPolicyErrors pins the exit code 2 cases: nothing is verified without a package and a readable policy.
func TestRunUsageAndPolicyErrors(t *testing.T) {
	var out, errb bytes.Buffer
	require.Equal(t, 2, run(nil, &out, &errb))
	require.Equal(t, 2, run([]string{"--bogus"}, &out, &errb))
	require.Equal(t, 2, run([]string{"--package", t.TempDir(), "--policy", filepath.Join(t.TempDir(), "absent.json")}, &out, &errb))
	bad := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"unknown":1}`), 0o600))
	require.Equal(t, 2, run([]string{"--package", t.TempDir(), "--policy", bad}, &out, &errb))
	require.Empty(t, out.String(), "no verdict is printed for an input error")
}

// TestRunRefusesAnEmptyPackage checks exit code 1 and the JSON verdict for a directory that holds no package.
func TestRunRefusesAnEmptyPackage(t *testing.T) {
	pol := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(pol, []byte(`{"pinned_current_bundle_digest":"sha256:`+string(bytes.Repeat([]byte("a"), 64))+`"}`), 0o600))
	var out, errb bytes.Buffer
	require.Equal(t, 1, run([]string{"--package", t.TempDir(), "--policy", pol}, &out, &errb))
	var res m5evidence.Result
	require.NoError(t, json.Unmarshal(out.Bytes(), &res))
	require.False(t, res.Accepted)
	require.Equal(t, m5evidence.ReasonEvidenceNotRetained, res.Code)
}

// TestRunReadsThePackageOfTheKindItIsAsked pins that --kind selects the verifier: a manifest of the create format is a create
// package only for --kind create, and an unknown kind is an input error.
func TestRunReadsThePackageOfTheKindItIsAsked(t *testing.T) {
	pol := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(pol, []byte(`{"pinned_current_bundle_digest":"sha256:`+string(bytes.Repeat([]byte("a"), 64))+`"}`), 0o600))
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"format":"`+m5evidence.CreateFormatID+`"}`), 0o600))
	code := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		rc := run(append([]string{"--package", dir, "--policy", pol}, args...), &out, &errb)
		var res m5evidence.Result
		if out.Len() > 0 {
			require.NoError(t, json.Unmarshal(out.Bytes(), &res))
		}
		return rc, res.Code
	}
	rc, c := code()
	require.Equal(t, 1, rc)
	require.Equal(t, m5evidence.ReasonFormatUnsupported, c, "the default kind is the update package")
	rc, c = code("--kind", "create")
	require.Equal(t, 1, rc)
	require.Equal(t, m5evidence.ReasonEvidenceNotRetained, c, "the manifest passed, the files are missing")
	rc, c = code("--kind", "resolution")
	require.Equal(t, 1, rc)
	require.Equal(t, m5evidence.ReasonFormatUnsupported, c)
	rc, c = code("--kind", "adoption")
	require.Equal(t, 1, rc)
	require.Equal(t, m5evidence.ReasonFormatUnsupported, c, "a create manifest is not an adoption package")
	rc, _ = code("--kind", "other")
	require.Equal(t, 2, rc)
}

// With --facts an accepted package also prints what it established: the approval, the target and the roles the signer expected. A refused
// package prints no facts.
func TestRunPrintsTheFactsOfAnAcceptedPackageOnly(t *testing.T) {
	fixtures := filepath.Join("..", "..", "pkg", "o1verify", "testdata", "e3-bind")
	var out, errb bytes.Buffer
	rc := run([]string{"--kind", "create", "--facts", "--package", filepath.Join(fixtures, "create"), "--policy", filepath.Join(fixtures, "policy.json")}, &out, &errb)
	require.Equal(t, 0, rc, "%s %s", out.String(), errb.String())
	dec := json.NewDecoder(&out)
	var res m5evidence.Result
	require.NoError(t, dec.Decode(&res))
	require.True(t, res.Accepted)
	var facts struct {
		Approval string           `json:"approval"`
		Target   string           `json:"target"`
		Roles    []map[string]any `json:"roles"`
	}
	require.NoError(t, dec.Decode(&facts))
	require.NotEmpty(t, facts.Approval)
	require.NotEmpty(t, facts.Target)
	require.Nil(t, facts.Roles, "a create that refers to no parent states no role: null, never an empty list")
	out.Reset()
	rc = run([]string{"--kind", "adoption", "--facts", "--package", filepath.Join(fixtures, "create"), "--policy", filepath.Join(fixtures, "policy.json")}, &out, &errb)
	require.Equal(t, 1, rc)
	require.NotContains(t, out.String(), `"approval"`)
}

// Every package kind has its own verifier, and each refuses a directory that holds no package of its kind with exit code 1 and a verdict
// that names the refusal; a package of another kind is not read as this one.
func TestRunKnowsEveryKindAndRefusesAnEmptyDirectoryOfEach(t *testing.T) {
	pol := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(pol, []byte(`{"pinned_current_bundle_digest":"sha256:`+string(bytes.Repeat([]byte("a"), 64))+`"}`), 0o600))
	for _, kind := range []string{"update", "create", "resolution", "delete", "write-resolution", "adoption", "binding"} {
		var out, errb bytes.Buffer
		rc := run([]string{"--kind", kind, "--package", t.TempDir(), "--policy", pol}, &out, &errb)
		require.Equal(t, 1, rc, "%s: %s %s", kind, out.String(), errb.String())
		var res m5evidence.Result
		require.NoError(t, json.Unmarshal(out.Bytes(), &res), kind)
		require.False(t, res.Accepted, kind)
		require.NotEmpty(t, res.Code, kind)
		require.Empty(t, errb.String(), kind)
	}
	var out, errb bytes.Buffer
	require.Equal(t, 2, run([]string{"--kind", "nonsense", "--package", t.TempDir(), "--policy", pol}, &out, &errb))
	require.Contains(t, errb.String(), `unknown --kind "nonsense"`)
	require.Empty(t, out.String())
}
