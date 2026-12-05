// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const recordedOrigin = "../../pkg/o1verify/testdata/origin1/"

// verifyRecorded runs the command over the recorded run and returns its result.
func verifyRecorded(t *testing.T, extra ...string) map[string]any {
	t.Helper()
	pin, err := os.ReadFile(recordedOrigin + "bundle.pin")
	require.NoError(t, err)
	args := []string{"--bundle-pin", string(pin), "--require-persistence", "--policy-digest", d("cc")}
	for flag, file := range map[string]string{"--artifact": "artifact.json", "--interactions": "interactions.json", "--decisions": "decisions.json",
		"--contexts": "contexts.json", "--persistence": "persistence.json", "--attestation-material": "attestation.json", "--bundle": "bundle.json",
		"--evidence": "objects"} {
		args = append(args, flag, filepath.Join(recordedOrigin, file))
	}
	code, doc, errs := exec(t, append(args, extra...)...)
	require.Equal(t, 0, code, errs)
	result := resultOf(doc)
	assert.Equal(t, "ACCEPTED", result["acceptance"])
	assert.Equal(t, "NOT_ACCEPTED", result["full_acceptance"])
	assert.Equal(t, "7", result["verifier"].(map[string]any)["version"])
	return result
}

// claimNamed is the claim of a result.
func claimNamed(t *testing.T, result map[string]any, id string) map[string]any {
	t.Helper()
	for _, c := range result["claims"].([]any) {
		if claim := c.(map[string]any); claim["id"] == id {
			return claim
		}
	}
	t.Fatal("no claim " + id)
	return nil
}

// observationClaim is what the command says of the observation binding.
func observationClaim(t *testing.T, extra ...string) map[string]any {
	t.Helper()
	return claimNamed(t, verifyRecorded(t, extra...), "observation_response_binding")
}

func TestTheOperatorPinsBindTheRecordedObservation(t *testing.T) {
	raw, err := os.ReadFile(recordedOrigin + "pins.json")
	require.NoError(t, err)
	var pins struct {
		Send  []string `json:"send_policies"`
		Realm []string `json:"realization_contexts"`
	}
	require.NoError(t, json.Unmarshal(raw, &pins))
	other := d("00")
	bound := observationClaim(t, "--accept-send-policy", other+","+strings.Join(pins.Send, ","), "--accept-realization-context", strings.Join(pins.Realm, ","))
	assert.Equal(t, "ESTABLISHED", bound["status"], bound["reason"])
	assert.Equal(t, []any{"realization_context=" + pins.Realm[0], "send_policy=" + pins.Send[0]}, bound["basis"])

	assert.Equal(t, "SEND_POLICY_NOT_PINNED", observationClaim(t)["reason"])
	assert.Equal(t, "SEND_POLICY_NOT_PINNED", observationClaim(t, "--accept-send-policy", other, "--accept-realization-context", pins.Realm[0])["reason"])
	assert.Equal(t, "REALIZATION_NOT_PINNED", observationClaim(t, "--accept-send-policy", pins.Send[0])["reason"])
}

// releasePolicy writes the policy of the reference vectors and returns its path and digest.
func releasePolicy(t *testing.T) (path, digest string) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/registryrelease/testdata/vectors.json")
	require.NoError(t, err)
	var v struct{ Vectors []struct{ Policy string } }
	require.NoError(t, json.Unmarshal(raw, &v))
	path = filepath.Join(t.TempDir(), "release-policy.json")
	require.NoError(t, os.WriteFile(path, []byte(v.Vectors[0].Policy), 0o600))
	sum := sha256.Sum256([]byte(v.Vectors[0].Policy))
	return path, "sha256:" + hex.EncodeToString(sum[:])
}

func TestTheReleasePolicyIsTakenOnlyWithItsPin(t *testing.T) {
	path, digest := releasePolicy(t)
	result := verifyRecorded(t, "--release-policy", path, "--release-policy-digest", digest)
	claim := claimNamed(t, result, "schema_release_admission")
	// the recorded run was bound with an unsigned schema: under the pinned policy it is refused, and without one nothing is judged
	assert.Equal(t, "SCHEMA_RELEASE_REFUSED", claim["reason"])
	assert.NotEmpty(t, claim["checked_at"], "the time of the check is the command's own")
	assert.Equal(t, "NO_RELEASE_POLICY", claimNamed(t, verifyRecorded(t), "schema_release_admission")["reason"])

	artifact := recordedOrigin + "artifact.json"
	for _, args := range [][]string{{"--release-policy", path}, {"--release-policy", path, "--release-policy-digest", d("00")},
		{"--release-policy-digest", digest}, {"--release-policy", path + ".none", "--release-policy-digest", digest}} {
		code, _, errs := exec(t, append([]string{"--artifact", artifact}, args...)...)
		assert.Equal(t, 2, code, "%v", args)
		assert.Contains(t, errs, "o1verify:", "%v", args)
	}
}
