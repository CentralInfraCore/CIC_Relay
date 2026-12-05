// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package materialization_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The schemas of the combined measurement are re-signed: what is signed is, byte for byte, the content the published
// release signed, and the published file's own build hash says so. Its signature is not judged here.
func TestTheAcceptanceSchemasHoldThePublishedContent(t *testing.T) {
	raw, err := os.ReadFile("testdata/acceptance_vectors.json")
	require.NoError(t, err)
	var v struct {
		Cases map[string]struct{ Schema string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	for name, file := range map[string]string{"general": "schema.yaml", "oracle": "oracle-cloud.schema.yaml"} {
		published, err := os.ReadFile("../boundrecord/testdata/network-space/" + file)
		require.NoError(t, err)
		content, tail, signed := bytes.Cut(published, []byte("\nrelease:"))
		require.True(t, signed)
		content = append(content, '\n')
		assert.True(t, bytes.HasPrefix([]byte(v.Cases[name].Schema), append(content, "release:"...)), name)
		assert.NotEqual(t, string(published), v.Cases[name].Schema, name)
		var blocks struct {
			Release struct {
				BuildHash string `yaml:"build_hash"`
			}
		}
		require.NoError(t, yaml.Unmarshal(append([]byte("release:"), tail...), &blocks))
		digest := sha256.Sum256(content)
		assert.Equal(t, base64.StdEncoding.EncodeToString(digest[:]), blocks.Release.BuildHash, name)
	}
}
