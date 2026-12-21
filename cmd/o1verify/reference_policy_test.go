// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/o1verify"
)

// policyFile writes a reference policy and returns its path and the digest of its exact bytes.
func policyFile(t *testing.T, body string) (path, digest string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "reference-policy.json")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	sum := sha256.Sum256([]byte(body))
	return path, "sha256:" + hex.EncodeToString(sum[:])
}

const goodPolicy = `{"realization_digest":"sha256:` + "1111111111111111111111111111111111111111111111111111111111111111" + `","scope_id":"scope-1",` +
	`"parent_schemas":{"create_vcn":"cic:network:NetworkSpace"},` +
	`"relations":[{"observed_kind":"cic:compute:instance","member":"subnetId","parent_operation":"create_subnet"}]}`

// The reference policy is the operator's: it is taken only when its exact bytes are the pinned ones, and what it says is exactly what is
// recomputed from, nothing more and nothing less.
func TestTheReferencePolicyIsTakenOnlyWholeAndWithItsPin(t *testing.T) {
	path, digest := policyFile(t, goodPolicy)
	p, err := loadReferencePolicy(path, digest)
	require.NoError(t, err)
	assert.Equal(t, "scope-1", p.ScopeID)
	assert.Equal(t, "sha256:1111111111111111111111111111111111111111111111111111111111111111", p.Realization)
	assert.Equal(t, map[string]string{"create_vcn": "cic:network:NetworkSpace"}, p.ParentSchemas)
	assert.Equal(t, []o1verify.RelationPin{{ObservedKind: "cic:compute:instance", Member: "subnetId", ParentOperation: "create_subnet"}}, p.Relations)

	// a policy with no relation is a policy: the relation pins are optional
	bare, bareDigest := policyFile(t, `{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"create_vcn":"x"}}`)
	p, err = loadReferencePolicy(bare, bareDigest)
	require.NoError(t, err)
	assert.Empty(t, p.Relations)

	// the cases that are refused for the pin carry the pin they are given; every other case is given its own right pin, so it is the
	// policy itself that is refused
	for name, c := range map[string]struct{ body, pin string }{
		"no pin":            {goodPolicy, "-"},
		"another pin":       {goodPolicy, "sha256:" + "00"},
		"an unknown member": {`{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"a":"b"},"extra":1}`, ""},
		"not JSON":          {`x`, ""},
		"no realization":    {`{"scope_id":"s","parent_schemas":{"a":"b"}}`, ""},
		"no scope":          {`{"realization_digest":"sha256:a","parent_schemas":{"a":"b"}}`, ""},
		"no create schema":  {`{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{}}`, ""},
		"a relation without its kind": {`{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"a":"b"},` +
			`"relations":[{"member":"m","parent_operation":"o"}]}`, ""},
		"a relation without its member": {`{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"a":"b"},` +
			`"relations":[{"observed_kind":"k","parent_operation":"o"}]}`, ""},
		"a relation without its parent operation": {`{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"a":"b"},` +
			`"relations":[{"observed_kind":"k","member":"m"}]}`, ""},
	} {
		path, own := policyFile(t, c.body)
		pin := c.pin
		switch pin {
		case "":
			pin = own
		case "-":
			pin = ""
		}
		_, err := loadReferencePolicy(path, pin)
		assert.Error(t, err, name)
	}
	_, err = loadReferencePolicy(path+".none", digest)
	assert.Error(t, err, "a policy that is not there")
}

// On the command line a reference policy needs its pin and its pin needs the policy: either alone is an input error.
func TestTheReferencePolicyFlagsComeTogether(t *testing.T) {
	path, digest := policyFile(t, goodPolicy)
	artifact := recordedOrigin + "artifact.json"
	for _, args := range [][]string{{"--reference-policy", path}, {"--reference-policy-digest", digest},
		{"--reference-policy", path, "--reference-policy-digest", "sha256:" + "00"}} {
		code, _, errs := exec(t, append([]string{"--artifact", artifact}, args...)...)
		assert.Equal(t, 2, code, "%v", args)
		assert.Contains(t, errs, "the reference policy is not admitted", "%v", args)
	}
}
