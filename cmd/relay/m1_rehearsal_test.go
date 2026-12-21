// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	vault "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

// The M1 rehearsal: the real Oracle module signs its read through the relay's production key resolver against a Vault
// Transit key, under an observation-only send policy. The provider is a stub, so nothing leaves the process towards OCI.
// It runs when CIC_M1_REHEARSAL is set, with VAULT_ADDR, VAULT_TOKEN, CIC_OCI_SIGN_MOUNT, CIC_OCI_SIGN_KEY and
// CIC_ORACLE_MODULE.
func TestM1RehearsalTheReadIsSignedByVaultTransit(t *testing.T) {
	if os.Getenv("CIC_M1_REHEARSAL") == "" {
		t.Skip("SKIPPED: CIC_M1_REHEARSAL is not set")
	}
	keys := buildOCIKeyResolver()
	require.NotNil(t, keys, "CIC_OCI_SIGN_MOUNT and CIC_OCI_SIGN_KEY")
	run, doer, resp, err := observeOracleWith(t, sendRes, keys, true)
	require.NoError(t, err)
	require.NotNil(t, doer.gotReq, "the host sent the module's request")
	req := doer.gotReq
	assert.Equal(t, "GET", req.Method)
	reportWhereTheAnswerWent(t, run.dir, resp)

	authz := req.Header.Get("authorization")
	names := regexp.MustCompile(`headers="([^"]+)"`).FindStringSubmatch(authz)
	sig := regexp.MustCompile(`signature="([^"]+)"`).FindStringSubmatch(authz)
	require.Len(t, names, 2, authz)
	require.Len(t, sig, 2, authz)
	var lines []string
	for _, n := range strings.Fields(names[1]) {
		switch n {
		case "(request-target)":
			lines = append(lines, n+": "+strings.ToLower(req.Method)+" "+req.URL.RequestURI())
		case "host":
			lines = append(lines, "host: "+req.URL.Host)
		default:
			lines = append(lines, n+": "+req.Header.Get(n))
		}
	}
	signature, err := base64.StdEncoding.DecodeString(sig[1])
	require.NoError(t, err)

	client, err := vault.NewClient(vault.DefaultConfig())
	require.NoError(t, err)
	secret, err := client.Logical().Read(os.Getenv("CIC_OCI_SIGN_MOUNT") + "/keys/" + os.Getenv("CIC_OCI_SIGN_KEY"))
	require.NoError(t, err)
	published := secret.Data["keys"].(map[string]any)["1"].(map[string]any)["public_key"].(string)
	block, _ := pem.Decode([]byte(published))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)

	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	require.NoError(t, rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, sum[:], signature))
	other := sha256.Sum256([]byte(strings.Join(lines, "\n") + "x"))
	assert.Error(t, rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, other[:], signature), "control: other bytes")
	t.Logf("signed lines:\n%s", strings.Join(lines, "\n"))
}

// reportWhereTheAnswerWent lists the outputs of the run that hold the display name of the provider's answer, in clear or
// inside a base64 string: every one of them has to be on the protected store.
func reportWhereTheAnswerWent(t *testing.T, dir string, resp *cabinet.SetResponse) {
	t.Helper()
	const canary = "prod-vcn"
	inBase64 := regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	holds := func(b []byte) string {
		if strings.Contains(string(b), canary) {
			return "clear"
		}
		for _, m := range inBase64.FindAll(b, -1) {
			if d, err := base64.StdEncoding.DecodeString(string(m)); err == nil && strings.Contains(string(d), canary) {
				return "base64"
			}
		}
		return "no"
	}
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		t.Logf("OUTPUT %s mode=%v answer=%s", rel, info.Mode().Perm(), holds(b))
		return nil
	}))
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	t.Logf("OUTPUT api-response answer=%s", holds(raw))
}
