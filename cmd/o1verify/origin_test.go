// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const recordedOrigin = "../../pkg/o1verify/testdata/origin1/"

// observationClaim runs the command over the recorded run and returns what it says of the observation binding.
func observationClaim(t *testing.T, extra ...string) map[string]any {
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
	assert.Equal(t, "4", result["verifier"].(map[string]any)["version"])
	for _, c := range result["claims"].([]any) {
		if claim := c.(map[string]any); claim["id"] == "observation_response_binding" {
			return claim
		}
	}
	t.Fatal("no observation claim")
	return nil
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
