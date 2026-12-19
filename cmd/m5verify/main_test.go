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
