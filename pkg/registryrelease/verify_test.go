package registryrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vector is one case of testdata/vectors.json, written by testdata/make_release_vectors.py independently of this package.
type vector struct {
	Name, File, Policy, Now, Mode string
	Codes                         map[string]string
}

func vectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var d struct{ Vectors []vector }
	require.NoError(t, json.Unmarshal(raw, &d))
	require.GreaterOrEqual(t, len(d.Vectors), 26)
	return d.Vectors
}

func pin(b string) string { s := sha256.Sum256([]byte(b)); return "sha256:" + hex.EncodeToString(s[:]) }

func (v vector) run(t *testing.T) Result {
	t.Helper()
	p, err := AdmitPolicy([]byte(v.Policy), pin(v.Policy))
	require.NoError(t, err, v.Name)
	now, err := time.Parse(time.RFC3339, v.Now)
	require.NoError(t, err)
	mode := Current
	if v.Mode == "historical" {
		mode = Historical
	}
	return Verify([]byte(v.File), p, mode, now)
}

func TestReferenceVectors(t *testing.T) {
	for _, v := range vectors(t) {
		res := v.run(t)
		got := map[string]string{}
		require.Len(t, res.Checks, len(checks), v.Name)
		for _, c := range res.Checks {
			if c.Code != "" {
				got[c.ID] = c.Code
			}
		}
		assert.Equal(t, v.Codes, got, v.Name)
		assert.Equal(t, len(v.Codes) == 0, res.Admitted, v.Name)
		if !res.Admitted {
			assert.Nil(t, res.Content, v.Name)
			assert.Nil(t, res.Release, v.Name)
			assert.Nil(t, res.Countersign, v.Name)
		}
	}
}

func TestAnAdmittedReleaseHandsOutOnlyTheSignedBytes(t *testing.T) {
	v := vectors(t)[0]
	require.Equal(t, "accepted", v.Name)
	res := v.run(t)
	require.True(t, res.Admitted)
	content, _, found := strings.Cut(v.File, "release:\n")
	require.True(t, found)
	assert.Equal(t, content, string(res.Content))
	assert.Equal(t, pin(content), res.ContentDigest)
	assert.Equal(t, pin(v.Policy), res.PolicyDigest)
	assert.Equal(t, "CN=Synthetic Author,O=Synthetic,C=HU", res.Release.Subject)
	assert.Equal(t, "CN=Synthetic Source CA,O=Synthetic,C=HU", res.Countersign.Subject)
	assert.Equal(t, "", res.Code(CheckContent))
	assert.Equal(t, CodeNotEvaluated, res.Code("unknown"))
}

func TestUnreadableInput(t *testing.T) {
	v := vectors(t)[0]
	p, err := AdmitPolicy([]byte(v.Policy), pin(v.Policy))
	require.NoError(t, err)
	now, _ := time.Parse(time.RFC3339, v.Now)
	blocksAt := strings.Index(v.File, "release:\n")
	for name, c := range map[string]struct{ file, code string }{
		"too large":                   {strings.Repeat("#", MaxBytes+1), CodeMalformed},
		"at the limit":                {strings.Repeat("#", MaxBytes), CodeNotSigned},
		"not a mapping":               {"- a\n" + v.File[blocksAt:], CodeMalformed},
		"only the blocks":             {v.File[blocksAt:], CodeMalformed},
		"broken yaml":                 {"a: [\n" + v.File[blocksAt:], CodeMalformed},
		"no countersignature":         {v.File[:strings.Index(v.File, "cic_countersign:")], CodeUncovered},
		"the blocks named in content": {"cic_countersign: {}\n" + v.File[:strings.Index(v.File, "cic_countersign:")], CodeUncovered},
		"a block that is no mapping":  {v.File[:blocksAt] + "release: x\ncic_countersign: y\n", CodeUncovered},
	} {
		res := Verify([]byte(c.file), p, Current, now)
		assert.False(t, res.Admitted, name)
		assert.Equal(t, c.code, res.Code(CheckContent), name)
	}
}

func TestUnreadableSignatureAndCertificate(t *testing.T) {
	v := vectors(t)[0]
	for name, c := range map[string]struct {
		old, new, check, code string
	}{
		"no key version":    {"sign: vault:v1:", "sign: v1:", CheckReleaseSignature, CodeSignature},
		"not base64":        {"sign: vault:v1:", "sign: vault:v1:!", CheckReleaseSignature, CodeSignature},
		"not a certificate": {"-----BEGIN CERTIFICATE-----", "-----BEGIN SOMETHING-----", CheckReleaseSignature, CodeCertificate},
		"no carried root":   {"root_certificate:", "root_certificate: none\n    x_unused:", CheckContent, CodeUncovered},
	} {
		changed := v
		changed.File = strings.Replace(v.File, c.old, c.new, 1)
		require.NotEqual(t, v.File, changed.File, name)
		res := changed.run(t)
		assert.False(t, res.Admitted, name)
		assert.Equal(t, c.code, res.Code(c.check), name)
	}
}

func TestOnlyThePinnedPolicyIsAdmittedAndOnlyAsWritten(t *testing.T) {
	good := vectors(t)[0].Policy
	_, err := AdmitPolicy([]byte(good), pin(good+" "))
	assert.ErrorContains(t, err, "the operator pinned")
	var d map[string]any
	require.NoError(t, json.Unmarshal([]byte(good), &d))
	with := func(key string, value any) string {
		c := map[string]any{}
		for k, v := range d {
			c[k] = v
		}
		c[key] = value
		b, err := json.Marshal(c)
		require.NoError(t, err)
		return string(b)
	}
	signer := d["signers"].([]any)[0].(map[string]any)
	other := func(key string, value any) []any {
		c := map[string]any{}
		for k, v := range signer {
			c[k] = v
		}
		c[key] = value
		return []any{c}
	}
	spki := signer["spki_sha256"]
	revocation := func(kind, at, key any) []any {
		return []any{map[string]any{"kind": kind, "effective": at, "spki_sha256": key}}
	}
	anchor := d["anchors"].([]any)[0].(map[string]any)["certificate"].(string)
	for name, text := range map[string]string{
		"unknown member":      with("extra", 1),
		"another kind":        with("kind", "Other"),
		"another version":     with("version", 2),
		"no anchor":           with("anchors", []any{}),
		"no signer":           with("signers", []any{}),
		"anchor state":        with("anchors", []any{map[string]any{"certificate": anchor, "state": "maybe"}}),
		"anchor certificate":  with("anchors", []any{map[string]any{"certificate": "x", "state": "current"}}),
		"two certificates":    with("anchors", []any{map[string]any{"certificate": anchor + anchor, "state": "current"}}),
		"intermediate":        with("intermediates", []any{"x"}),
		"signer role":         with("signers", other("role", "any")),
		"signer subject":      with("signers", other("subject", "")),
		"signer key":          with("signers", other("spki_sha256", "sha256:12")),
		"signer start":        with("signers", other("not_before", "2026-01-01")),
		"signer end":          with("signers", other("not_after", "2026-13-01T00:00:00Z")),
		"signer empty window": with("signers", other("not_after", signer["not_before"])),
		"revocation kind":     with("revocations", revocation("paused", "2026-01-01T00:00:00Z", spki)),
		"revocation time":     with("revocations", revocation(RevokedCompromise, "soon", spki)),
		"revocation key":      with("revocations", revocation(RevokedCompromise, "2026-01-01T00:00:00Z", "all")),
		"repeated key":        strings.Replace(good, "{", `{"version": 1,`, 1),
		"data after":          good + "{}",
		"not json":            "x",
	} {
		_, err := AdmitPolicy([]byte(text), pin(text))
		assert.Error(t, err, name)
	}
}
