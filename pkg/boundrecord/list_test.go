// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"testing"

	"centralrelay/pkg/realization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A list of keys only has no element comparison at all: the request would be evaluated CONFORMANT whatever the provider
// holds. No version of the request carries a list yet, so every plan with one is refused, written or not.
func TestAPlanWithAListHasNoRequest(t *testing.T) {
	schema := []byte("spec:\n  config_surface:\n    nodes:\n" +
		"      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n" +
		"      - name: blocks\n        shape_type: collection\n        collection_variant: list\n" +
		"        item_fields:\n          - {name: cidr, role: key, shape_type: scalar, scalar_type: string}\n")
	for name, projection := range map[string]string{
		"written": `{"fields":[{"key":"blocks","value":[{"cidr":"10.1.0.0/16"}]},{"key":"displayName","value":"prod-vcn"}]}`,
		"empty":   `{"fields":[{"key":"blocks","value":[]},{"key":"displayName","value":"prod-vcn"}]}`,
		"absent":  `{"fields":[{"key":"blocks"},{"key":"displayName","value":"prod-vcn"}]}`,
	} {
		m := InputMaterial{SchemaYAML: schema, ObjectProjection: []byte(projection), Rules: rules(t), Scope: realization.Context{ScopeID: vcnScope},
			OracleResponse: answer(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","displayName":"prod-vcn"}`)}
		_, err := DeriveRequest(m, vcnKind, vcnID)
		require.Error(t, err, name)
		assert.Equal(t, CodeCoverage, code(t, err).Code, name)
	}
}

// A plan that compares nothing has no request: there would be nothing a verdict could be about.
func TestAPlanThatComparesNothingHasNoRequest(t *testing.T) {
	m := InputMaterial{SchemaYAML: []byte("spec:\n  config_surface:\n    nodes:\n      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n"),
		ObjectProjection: []byte(`{"fields":[]}`), Rules: rules(t), Scope: realization.Context{ScopeID: vcnScope},
		OracleResponse: answer(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","displayName":"prod-vcn"}`)}
	_, err := DeriveRequest(m, vcnKind, vcnID)
	require.Error(t, err)
	assert.Equal(t, CodeCoverage, code(t, err).Code)
}
