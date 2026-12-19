// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const recordedOrigin = "../../pkg/o1verify/testdata/origin2/"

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
	assert.Equal(t, "19", result["verifier"].(map[string]any)["version"])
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

// materialFiles writes the reference materialisation inputs and returns the flags that supply them.
func materialFiles(t *testing.T) (inputs, trust []string) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Binding      struct{ Manifest, Signature, Document string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	return []string{"--materialization-manifest", write("m.json", v.Binding.Manifest), "--materialization-signature", write("s.json", v.Binding.Signature),
			"--authored-document", write("d.yaml", v.Binding.Document)},
		[]string{"--materialization-trust", write("b.json", v.Bundle), "--materialization-trust-digest", v.BundleDigest}
}

func TestTheMaterialisationInputsAreTakenOnlyWholeAndTheTrustOnlyWithItsPin(t *testing.T) {
	inputs, trust := materialFiles(t)
	assert.Equal(t, "NO_MATERIALIZATION_TRUST", claimNamed(t, verifyRecorded(t, inputs...), "intent_origin")["reason"])
	assert.Equal(t, "NO_MATERIALIZATION_INPUTS", claimNamed(t, verifyRecorded(t, trust...), "intent_origin")["reason"])
	// the command reads the linked Forms implementation from its own build information: the manifest, which names the
	// go.sum pin, is admitted, and the recorded run (fabricated receipts, another schema) is refused step by step
	both := append(append([]string(nil), inputs...), trust...)
	result := verifyRecorded(t, both...)
	assert.Equal(t, "INTENT_NOT_NAMED", claimNamed(t, result, "intent_origin")["reason"])
	assert.Equal(t, "SCHEMA_NOT_EXPECTED", claimNamed(t, result, "forms_materialization")["reason"])

	artifact := recordedOrigin + "artifact.json"
	for _, args := range [][]string{inputs[:2], inputs[2:], trust[:2], trust[2:], {trust[0], trust[1], trust[2], d("00")},
		{trust[0], trust[1] + ".none", trust[2], trust[3]}} {
		code, _, errs := exec(t, append([]string{"--artifact", artifact}, args...)...)
		assert.Equal(t, 2, code, "%v", args)
		assert.Contains(t, errs, "o1verify:", "%v", args)
	}
}

// the run recorded under the earlier verdict contract is kept unchanged and is not accepted by this verifier
func TestARunOfTheEarlierVerdictContractIsNotAccepted(t *testing.T) {
	const earlier = "../../pkg/o1verify/testdata/origin1/"
	pin, err := os.ReadFile(earlier + "bundle.pin")
	require.NoError(t, err)
	args := []string{"--bundle-pin", string(pin), "--require-persistence", "--policy-digest", d("cc")}
	for flag, file := range map[string]string{"--artifact": "artifact.json", "--interactions": "interactions.json", "--decisions": "decisions.json",
		"--contexts": "contexts.json", "--persistence": "persistence.json", "--attestation-material": "attestation.json", "--bundle": "bundle.json",
		"--evidence": "objects"} {
		args = append(args, flag, filepath.Join(earlier, file))
	}
	code, doc, _ := exec(t, args...)
	assert.NotEqual(t, 0, code)
	assert.NotEqual(t, "ACCEPTED", resultOf(doc)["acceptance"])
	assert.Contains(t, fmt.Sprint(doc), "verdict_schema_version 4")
}

func TestTheEffectiveConfigClaimIsMandatoryOnlyWhenRequired(t *testing.T) {
	effective := func(extra ...string) map[string]any {
		return claimNamed(t, verifyRecorded(t, extra...), "observation_effective_config")
	}
	plain := effective()
	assert.Equal(t, "NO_CHECK_IMPLEMENTED", plain["reason"])
	assert.Equal(t, false, plain["mandatory"], "advisory unless the operator requires it")
	required := effective("--require-effective-config")
	assert.Equal(t, "NO_CHECK_IMPLEMENTED", required["reason"])
	assert.Equal(t, true, required["mandatory"], "required: NO_CHECK is then a mandatory claim that is open")
}

func TestTheWriteEvidenceClaimFollowsTheSuppliedPackages(t *testing.T) {
	claim := func(extra ...string) map[string]any {
		return claimNamed(t, verifyRecorded(t, extra...), "write_evidence_chain")
	}
	none := claim()
	assert.Equal(t, "NO_WRITE_EVIDENCE", none["reason"])
	assert.Equal(t, false, none["mandatory"])
	required := claim("--require-write-evidence")
	assert.Equal(t, true, required["mandatory"])
	// a package that is not one: refused, and named
	pol := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(pol, []byte(`{"pinned_current_bundle_digest":"sha256:`+strings.Repeat("a", 64)+`"}`), 0o600))
	refused := claim("--write-package", "create:"+t.TempDir()+":"+pol, "--require-write-evidence")
	assert.Equal(t, "NOT_ESTABLISHED", refused["status"])
	assert.Equal(t, "WRITE_EVIDENCE_REFUSED", refused["reason"])
	assert.Equal(t, true, refused["mandatory"])
	assert.Equal(t, []any{"kind=create", "refusal=EVIDENCE_NOT_RETAINED"}, refused["basis"])
	unknown := claim("--write-package", "frobnicate:"+t.TempDir()+":"+pol)
	assert.Equal(t, "WRITE_KIND_UNKNOWN", unknown["reason"])
	for _, kind := range []string{"delete", "write-resolution", "adoption"} {
		known := claim("--write-package", kind+":"+t.TempDir()+":"+pol)
		assert.Equal(t, "WRITE_EVIDENCE_REFUSED", known["reason"], kind+" is a kind of the chain; an empty directory is no package")
	}
}

func TestAMalformedWritePackageSpecIsAnInputError(t *testing.T) {
	code, _, errs := exec(t, "--write-package", "create-only")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, errs, "kind:directory:policyfile")
}
