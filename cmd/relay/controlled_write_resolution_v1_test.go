package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// resolvedPackage runs an uncertain create to its resolution through the routes and returns the resolution package directory.
func resolvedPackage(t *testing.T) (*cwCreate, string, string) {
	x := newCWCreate(t, true)
	x.snd.fail = true
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	ours := listing(`[{"display-name":"vcn-main","options":{"marker":"` + ad + `"}}]`)
	x.holdRead(ours)
	code, out := x.resolve(body, "EFFECTED", ours)
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	return x, pkg["path"].(string), ad
}

func digestOf(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// copyPackage copies a package directory to a new one and returns the new path.
func copyPackage(t *testing.T, src string) string {
	dst := filepath.Join(t.TempDir(), "p")
	require.NoError(t, filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	}))
	return dst
}

// retie rewrites the digests of the record and the proof chain so that a changed file is not caught by the proof or the record's own
// digests: whatever then refuses the package is the check on the content itself.
func retie(t *testing.T, dir string, fixClaims bool) {
	rd := func(n string) []byte { b, err := os.ReadFile(filepath.Join(dir, n)); require.NoError(t, err); return b }
	var rec map[string]any
	require.NoError(t, json.Unmarshal(rd("record.json"), &rec))
	if _, ok := rec["attempt_digest"]; ok && fixClaims {
		rec["attempt_digest"], rec["read_authz_digest"] = digestOf(rd("attempt.json")), digestOf(rd("read_authz.json"))
	}
	b, _ := json.Marshal(rec)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "record.json"), b, 0o600))
	var pr map[string]any
	require.NoError(t, json.Unmarshal(rd("proof.json"), &pr))
	link := "CICM5PROOFv0"
	for _, s := range pr["steps"].([]any) {
		m := s.(map[string]any)
		file := map[string]string{"attempt": "attempt.json", "original_decision": "original_decision.json", "original_approval": "original_approval.json",
			"evidence": "evidence.bin", "read_authz": "read_authz.json", "decision": "decision.json", "approval": "approval.json", "record": "record.json"}[m["step"].(string)]
		m["digest"] = digestOf(rd(file))
		link = digestOf([]byte(link + "\n" + m["step"].(string) + "\n" + m["digest"].(string)))
	}
	pr["head"] = link
	b, _ = json.Marshal(pr)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "proof.json"), b, 0o600))
}

func TestAResolutionPackageOfFormatOneTiesTheResolutionToItsAttempt(t *testing.T) {
	x, dir, ad := resolvedPackage(t)
	pol := *controlledWriteFiles.policy
	res, facts := m5evidence.VerifyFacts(m5evidence.KindResolution, os.DirFS(dir), pol)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	man, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	assert.Contains(t, string(man), m5evidence.ResolutionFormatIDv1)
	assert.Equal(t, ad, facts.ResolvesApproval)
	att, _ := os.ReadFile(filepath.Join(dir, "attempt.json"))
	assert.Equal(t, digestOf(att), facts.AttemptDigest)
	assert.NotEmpty(t, facts.ReadInteractionDigest)

	// the verification needs no key of the host's log and no file outside the package
	require.NoError(t, os.RemoveAll(filepath.Join(x.dir, hostLogDir)))
	assert.True(t, m5evidence.VerifyResolution(os.DirFS(dir), pol).Accepted)

	// the tying itself changes nothing: a package tied again with no change is accepted, so what refuses a changed one is the change
	same := copyPackage(t, dir)
	retie(t, same, true)
	require.True(t, m5evidence.VerifyResolution(os.DirFS(same), pol).Accepted)

	edit := func(file string, f func(m map[string]any)) func(string) {
		return func(d string) {
			var m map[string]any
			b, err := os.ReadFile(filepath.Join(d, file))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, &m))
			f(m)
			b, _ = json.Marshal(m)
			require.NoError(t, os.WriteFile(filepath.Join(d, file), b, 0o600))
		}
	}
	replace := func(file string, b []byte) func(string) {
		return func(d string) { require.NoError(t, os.WriteFile(filepath.Join(d, file), b, 0o600)) }
	}
	other, _ := os.ReadFile(filepath.Join(dir, "decision.json")) // a Decision of another kind and another write
	for name, tamper := range map[string]func(string){
		"the attempt claims another body":        edit("attempt.json", func(m map[string]any) { m["request_body_sha256"] = digestOf([]byte("x")) }),
		"the attempt claims another approval":    edit("attempt.json", func(m map[string]any) { m["approval_digest"] = digestOf([]byte("x")) }),
		"the attempt claims another decision":    edit("attempt.json", func(m map[string]any) { m["decision_digest"] = digestOf([]byte("x")) }),
		"the attempt claims another path":        edit("attempt.json", func(m map[string]any) { m["path"] = "/other" }),
		"the attempt claims another method":      edit("attempt.json", func(m map[string]any) { m["method"] = "PUT" }),
		"the attempt claims another scope":       edit("attempt.json", func(m map[string]any) { m["scope_id"] = "other" }),
		"the attempt claims another target":      edit("attempt.json", func(m map[string]any) { m["logical_target"] = "other" }),
		"the attempt has an unknown member":      edit("attempt.json", func(m map[string]any) { m["extra"] = 1 }),
		"the attempt lacks a member":             edit("attempt.json", func(m map[string]any) { delete(m, "reason") }),
		"the attempt has no time":                edit("attempt.json", func(m map[string]any) { m["authorized_at"] = "yesterday" }),
		"the attempt module is a read":           edit("attempt.json", func(m map[string]any) { m["module"].(map[string]any)["Effect"] = "external-read" }),
		"the attempt module is another op":       edit("attempt.json", func(m map[string]any) { m["module"].(map[string]any)["Operation"] = "other_op" }),
		"the attempt module is not sign+send":    edit("attempt.json", func(m map[string]any) { m["module"].(map[string]any)["HostBoundary"] = "none" }),
		"the attempt module has an empty member": edit("attempt.json", func(m map[string]any) { m["module"].(map[string]any)["ProfileID"] = "" }),
		"the attempt module has an extra member": edit("attempt.json", func(m map[string]any) { m["module"].(map[string]any)["X"] = "y" }),
		"the desired state is another":           edit("scs.json", func(m map[string]any) { m["zz"] = 1 }),
		"the contract is another":                edit("contract.json", func(m map[string]any) { m["zz"] = 1 }),
		"the absence evidence is another":        edit("absence.json", func(m map[string]any) { m["logical_target"] = "other" }),
		"the sent bytes and the attempt's claim are another": func(d string) {
			replace("sent_body.bin", []byte(`{"x":1}`))(d)
			edit("attempt.json", func(m map[string]any) { m["request_body_sha256"] = digestOf([]byte(`{"x":1}`)) })(d)
		},
		"the sent bytes are another":               replace("sent_body.bin", []byte(`{"x":1}`)),
		"the original decision is another":         replace("original_decision.json", other),
		"the original approval is another":         replace("original_approval.json", []byte(`{}`)),
		"the observation was a write":              edit("read_authz.json", func(m map[string]any) { m["Effect"] = "external-write" }),
		"the observation was another operation":    edit("read_authz.json", func(m map[string]any) { m["Operation"] = "other_op" }),
		"the observation was not sign+send":        edit("read_authz.json", func(m map[string]any) { m["HostBoundary"] = "none" }),
		"the observation authority is not a grant": replace("read_authz.json", []byte(`{"Effect":"external-read"}`)),
		"the evidence is another observation": func(d string) {
			b, _ := os.ReadFile(filepath.Join(d, "evidence.bin"))
			replace("evidence.bin", append(b, ' '))(d)
		},
	} {
		cp := copyPackage(t, dir)
		tamper(cp)
		retie(t, cp, true)
		res := m5evidence.VerifyResolution(os.DirFS(cp), pol)
		assert.False(t, res.Accepted, "%s: the package was accepted", name)
	}
	// another, valid create's Decision and Approval in place of the original ones, with the attempt's claims following them: the
	// pair verifies on its own, but it is not the write the resolution closes
	_, otherDir, _ := resolvedPackage(t)
	cp := copyPackage(t, dir)
	for _, f := range []string{"original_decision.json", "original_approval.json"} {
		b, err := os.ReadFile(filepath.Join(otherDir, f))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(cp, f), b, 0o600))
	}
	oa, err := os.ReadFile(filepath.Join(otherDir, "attempt.json"))
	require.NoError(t, err)
	var om map[string]any
	require.NoError(t, json.Unmarshal(oa, &om))
	edit("attempt.json", func(m map[string]any) {
		m["approval_digest"], m["decision_digest"] = om["approval_digest"], om["decision_digest"]
	})(cp)
	retie(t, cp, true)
	assert.False(t, m5evidence.VerifyResolution(os.DirFS(cp), pol).Accepted, "another create's pair")

	// the record's own claims, with the proof chain tied again but the claims left as they are
	for _, k := range []string{"attempt_digest", "read_interaction_digest", "read_authz_digest"} {
		cp := copyPackage(t, dir)
		edit("record.json", func(m map[string]any) { m[k] = digestOf([]byte("x")) })(cp)
		retie(t, cp, false)
		assert.False(t, m5evidence.VerifyResolution(os.DirFS(cp), pol).Accepted, "record %s", k)
	}
	// a file that is missing, or only referenced, is not evidence
	for _, f := range []string{"attempt.json", "original_decision.json", "original_approval.json", "scs.json", "contract.json", "absence.json", "sent_body.bin", "read_authz.json"} {
		cp := copyPackage(t, dir)
		require.NoError(t, os.Remove(filepath.Join(cp, f)))
		assert.False(t, m5evidence.VerifyResolution(os.DirFS(cp), pol).Accepted, "without %s", f)
	}
}

func TestAResolutionRecordOfFormatOneNeedsItsThreeDigests(t *testing.T) {
	_, dir, _ := resolvedPackage(t)
	pol := *controlledWriteFiles.policy
	for _, k := range []string{"attempt_digest", "read_interaction_digest", "read_authz_digest"} {
		cp := copyPackage(t, dir)
		var rec map[string]any
		b, _ := os.ReadFile(filepath.Join(cp, "record.json"))
		require.NoError(t, json.Unmarshal(b, &rec))
		delete(rec, k)
		b, _ = json.Marshal(rec)
		require.NoError(t, os.WriteFile(filepath.Join(cp, "record.json"), b, 0o600))
		retie(t, cp, false)
		res := m5evidence.VerifyResolution(os.DirFS(cp), pol)
		assert.False(t, res.Accepted, k)
		assert.Equal(t, m5evidence.ReasonEvidenceMalformed, res.Code, "%s: %s", k, res.Detail)
	}
	// format 0 never carries them
	cp := copyPackage(t, dir)
	var man map[string]any
	b, _ := os.ReadFile(filepath.Join(cp, "manifest.json"))
	require.NoError(t, json.Unmarshal(b, &man))
	man["format"] = m5evidence.ResolutionFormatID
	b, _ = json.Marshal(man)
	require.NoError(t, os.WriteFile(filepath.Join(cp, "manifest.json"), b, 0o600))
	assert.False(t, m5evidence.VerifyResolution(os.DirFS(cp), pol).Accepted, "format 0 with the format 1 members")
}
