package m5evidence_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// The fixture is a package the engine wrote for a delete that rested on the host's own dependents read, with the policy that pins the read
// (the o1verify tests tie the same package to the artifact's records).
const depFixture = "../o1verify/testdata/f04-dependents"

// depStepFiles maps the steps of the proof chain of such a package to the files they digest.
var depStepFiles = map[string]string{"observe1": "observe1.json", "dependents": "dependents.bin", "dependents_authz": "dependents_authz.json", "decision": "decision.json",
	"approval": "approval.json", "request_record": "request_record.json", "record": "record.json", "execute": "execute_result.json", "absence": "absence.bin",
	"read_authz": "read_authz.json", "close_decision": "close_decision.json", "close_approval": "close_approval.json"}

// depPackage reads the fixture package into memory.
func depPackage(t *testing.T) map[string][]byte {
	t.Helper()
	root := filepath.Join(depFixture, "delete")
	files := map[string][]byte{}
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		files[filepath.ToSlash(rel)] = b
		return err
	}))
	return files
}

// depPolicy reads the fixture's policy, after mut changed its document.
func depPolicy(t *testing.T, mut func(map[string]any)) (m5evidence.Policy, error) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(depFixture, "policy.json"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	if mut != nil {
		mut(doc)
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return m5evidence.ParsePolicy(out)
}

// reproved rebuilds the proof chain over the files, as one who can edit the package and recompute the chain would.
func reproved(t *testing.T, files map[string][]byte) map[string][]byte {
	t.Helper()
	var old struct {
		Steps []struct{ Step string }
	}
	require.NoError(t, json.Unmarshal(files["proof.json"], &old))
	var steps [][2]string
	for _, s := range old.Steps {
		steps = append(steps, [2]string{s.Step, depStepFiles[s.Step]})
	}
	out := map[string][]byte{}
	for k, v := range files {
		out[k] = v
	}
	out["proof.json"] = proof(t, out, steps)
	return out
}

func TestADeletePackageOfTheHostsDependentsReadIsVerifiedAndFactsNameTheRead(t *testing.T) {
	pol, err := depPolicy(t, nil)
	require.NoError(t, err)
	require.NotNil(t, pol.Delete.Dependents)
	files := depPackage(t)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, mapFS(files), pol)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Contains(t, res.Checks, "dependents")
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, facts.DependentsReadDigest)
	// the chain of an unchanged package, rebuilt, is the same chain
	assert.True(t, m5evidence.VerifyDelete(mapFS(reproved(t, files)), pol).Accepted)
}

func TestADeletePackageIsNotProvenWhereThePolicyPinsAnotherRead(t *testing.T) {
	files := depPackage(t)
	for name, mut := range map[string]func(map[string]any){
		"operation":                             func(d map[string]any) { d["operation"] = "list_other" },
		"path":                                  func(d map[string]any) { d["path"] = "/20160918/other" },
		"scope key":                             func(d map[string]any) { d["scope_query_key"] = "other" },
		"parent key":                            func(d map[string]any) { d["parent_query_key"] = "other" },
		"paging header":                         func(d map[string]any) { d["paging_header"] = "other" },
		"digest path":                           func(d map[string]any) { d["digest_path"] = "other" },
		"digest path that names another member": func(d map[string]any) { d["digest_path"] = "name" },
	} {
		pol, err := depPolicy(t, func(doc map[string]any) { mut(doc["delete_target"].(map[string]any)["dependents"].(map[string]any)) })
		require.NoError(t, err, name)
		r := m5evidence.VerifyDelete(mapFS(files), pol)
		refused(t, r, m5evidence.ReasonDependentsNotProven)
	}
	// the member the policy pins for a list of the caller's exists in the observed state and is not an empty list: refused as dependents
	pol, err := depPolicy(t, func(doc map[string]any) {
		doc["delete_target"].(map[string]any)["dependents_path"] = "tags.cic_approval"
	})
	require.NoError(t, err)
	refused(t, m5evidence.VerifyDelete(mapFS(files), pol), m5evidence.ReasonDependentsPresent)
}

func TestAPolicyThatPinsTheDependentsReadHalfwayIsNotLoaded(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"not an object":  func(d map[string]any) { d["dependents"] = "x" },
		"unknown member": func(d map[string]any) { d["dependents"].(map[string]any)["extra"] = "x" },
		"no operation":   func(d map[string]any) { delete(d["dependents"].(map[string]any), "operation") },
		"relative path":  func(d map[string]any) { d["dependents"].(map[string]any)["path"] = "x" },
		"no parent key":  func(d map[string]any) { delete(d["dependents"].(map[string]any), "parent_query_key") },
		"same keys": func(d map[string]any) {
			x := d["dependents"].(map[string]any)
			x["parent_query_key"] = x["scope_query_key"]
		},
		"no paging header": func(d map[string]any) { delete(d["dependents"].(map[string]any), "paging_header") },
		"no id field":      func(d map[string]any) { delete(d["dependents"].(map[string]any), "id_field") },
		"no parent field":  func(d map[string]any) { delete(d["dependents"].(map[string]any), "parent_field") },
		"no digest path":   func(d map[string]any) { delete(d["dependents"].(map[string]any), "digest_path") },
	} {
		_, err := depPolicy(t, func(doc map[string]any) { mut(doc["delete_target"].(map[string]any)) })
		assert.Error(t, err, name)
	}
}

func TestADeletePackageWithMissingOrEditedDependentsFilesIsRefused(t *testing.T) {
	pol, err := depPolicy(t, nil)
	require.NoError(t, err)
	for _, f := range []string{"dependents.bin", "dependents_authz.json"} {
		files := depPackage(t)
		delete(files, f)
		r := m5evidence.VerifyDelete(mapFS(files), pol)
		assert.False(t, r.Accepted, f)
		files = depPackage(t)
		files[f] = append(files[f], ' ')
		assert.False(t, m5evidence.VerifyDelete(mapFS(files), pol).Accepted, f)
	}
}

// Whoever can edit the package and recompute its chain still cannot make the host's read something else: the authority and the evidence are
// compared with what the policy pins and the observed state binds.
func TestADeletePackageWhoseDependentsAuthorityOrEvidenceWasReplacedIsRefusedEvenRechained(t *testing.T) {
	pol, err := depPolicy(t, nil)
	require.NoError(t, err)
	grant := func(files map[string][]byte) (string, map[string]any) {
		var m map[string]map[string]any
		require.NoError(t, json.Unmarshal(files["dependents_authz.json"], &m))
		for k, g := range m {
			return k, g
		}
		t.Fatal("no grant")
		return "", nil
	}
	cases := map[string]struct {
		mut  func(files map[string][]byte)
		code string
	}{
		"a write grant": {func(f map[string][]byte) {
			k, g := grant(f)
			g["Effect"] = "external-write"
			f["dependents_authz.json"] = js(t, map[string]any{k: g})
		}, m5evidence.ReasonDependentsNotProven},
		"another operation": {func(f map[string][]byte) {
			k, g := grant(f)
			g["Operation"] = "list_vcns"
			f["dependents_authz.json"] = js(t, map[string]any{k: g})
		}, m5evidence.ReasonDependentsNotProven},
		"another boundary": {func(f map[string][]byte) {
			k, g := grant(f)
			g["HostBoundary"] = "sign"
			f["dependents_authz.json"] = js(t, map[string]any{k: g})
		}, m5evidence.ReasonDependentsNotProven},
		"a grant of another record": {func(f map[string][]byte) {
			_, g := grant(f)
			f["dependents_authz.json"] = js(t, map[string]any{"sha256:" + strings.Repeat("a", 64): g})
		}, m5evidence.ReasonEvidenceMalformed},
		"two grants": {func(f map[string][]byte) {
			k, g := grant(f)
			f["dependents_authz.json"] = js(t, map[string]any{k: g, "sha256:" + strings.Repeat("a", 64): g})
		}, m5evidence.ReasonEvidenceMalformed},
		"a grant that is not one": {func(f map[string][]byte) {
			k, _ := grant(f)
			f["dependents_authz.json"] = js(t, map[string]any{k: "x"})
		}, m5evidence.ReasonEvidenceMalformed},
		"no authority object":               {func(f map[string][]byte) { f["dependents_authz.json"] = []byte(`[]`) }, m5evidence.ReasonEvidenceMalformed},
		"the absence evidence in its place": {func(f map[string][]byte) { f["dependents.bin"] = f["absence.bin"] }, m5evidence.ReasonDependentsNotProven},
		"another document":                  {func(f map[string][]byte) { f["dependents.bin"] = []byte(`{}`) }, m5evidence.ReasonDependentsNotProven},
	}
	for name, c := range cases {
		files := depPackage(t)
		c.mut(files)
		r := m5evidence.VerifyDelete(mapFS(reproved(t, files)), pol)
		require.False(t, r.Accepted, name)
		assert.Equal(t, c.code, r.Code, "%s: %s", name, r.Detail)
	}
}

func TestAPolicyBuiltWithAnIncompleteDependentsReadRefusesTheDelete(t *testing.T) {
	pol, err := depPolicy(t, nil)
	require.NoError(t, err)
	dl := *pol.Delete
	dl.Dependents = &m5evidence.DependentsPins{Operation: "x"}
	pol.Delete = &dl
	refused(t, m5evidence.VerifyDelete(mapFS(depPackage(t)), pol), m5evidence.ReasonPolicyIncomplete)
}

func TestAPolicyMayPinADependentsReadWithoutAScopeKey(t *testing.T) {
	pol, err := depPolicy(t, func(doc map[string]any) {
		doc["delete_target"].(map[string]any)["dependents"].(map[string]any)["scope_query_key"] = ""
	})
	require.NoError(t, err)
	assert.Equal(t, "", pol.Delete.Dependents.ScopeQueryKey)
	// the package's read carried the scope: a policy that pins a parent-only read does not prove it
	refused(t, m5evidence.VerifyDelete(mapFS(depPackage(t)), pol), m5evidence.ReasonDependentsNotProven)
	same, err := depPolicy(t, func(doc map[string]any) {
		d := doc["delete_target"].(map[string]any)["dependents"].(map[string]any)
		d["scope_query_key"] = d["parent_query_key"]
	})
	assert.Error(t, err, "the scope and the parent are different query keys: %v", same)
}
