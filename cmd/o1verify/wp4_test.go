// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/trustbundle"
)

// The command over the recorded run of the real binding module: the evidence directory, the policy list of the pinned
// bundle and the claims list decide.
func TestAnEvaluatedRunVerifiesFromTheCommandLine(t *testing.T) {
	fx := filepath.Join("..", "..", "pkg", "o1verify", "testdata", "wp4-v4")
	accepted, err := os.ReadFile(filepath.Join(fx, "accepted.txt"))
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	bundle := []byte(`{"kind":"CICTrustBundle","bundle_version":3,"issued_at":"2026-11-28T10:00:00Z","authorities":[` +
		`{"key_id":"` + d("a1") + `","roles":["recorder:attest"]}],"accepted_profiles":[],"accepted_evaluator_policies":["` + string(accepted) + `"]}`)
	args := []string{"--artifact", filepath.Join(fx, "artifact.json"), "--interactions", filepath.Join(fx, "interactions.json"),
		"--decisions", filepath.Join(fx, "decisions.json"), "--contexts", filepath.Join(fx, "contexts.json")}
	pinned := append(args, "--bundle", write("bundle.json", bundle), "--bundle-pin", trustbundle.Digest(bundle))
	full := append(pinned, "--evidence", filepath.Join(fx, "objects"))

	code, doc, stderr := exec(t, full...)
	require.Equal(t, 0, code, "%v %s", doc, stderr)
	claim := doc["execution_claim"].(map[string]any)
	require.NotEmpty(t, claim["execution_id"])

	claims := func(chain any) string {
		b, err := json.Marshal([]map[string]any{{"execution_id": claim["execution_id"], "chain_hash": chain}})
		require.NoError(t, err)
		return write("claims.json", b)
	}
	code, _, _ = exec(t, append(full, "--claims", claims(claim["chain_hash"]))...)
	assert.Equal(t, 0, code, "the same artifact again")
	code, doc, _ = exec(t, append(full, "--claims", claims(d("0f")))...)
	assert.Equal(t, 1, code)
	assert.Contains(t, doc["result"].(map[string]any)["problems"].([]any)[0], "EXECUTION_ID_REUSED")

	code, _, _ = exec(t, pinned...)
	assert.Equal(t, 1, code, "no evidence store")
	code, _, _ = exec(t, append(args, "--evidence", filepath.Join(fx, "objects"))...)
	assert.Equal(t, 1, code, "no bundle accepts the policy")

	for _, bad := range [][]string{{"--evidence", filepath.Join(dir, "absent")}, {"--evidence", write("file", nil)},
		{"--claims", write("bad.json", []byte("{"))}} {
		code, _, stderr = exec(t, append(pinned, bad...)...)
		assert.Equal(t, 2, code, "%v: %s", bad, stderr)
	}
	_, err = os.Stat(filepath.Join(dir, "absent"))
	assert.True(t, os.IsNotExist(err), "the verifier makes no store")
}
