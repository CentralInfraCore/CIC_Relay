// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package realizationrel

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The projection is the inverse of the contract's mapping: scalar members to their covered path, map members key by key, undeclared body
// members dropped, absent members absent; what it makes is what Derive and the observe digest accept, and a value that changed at the
// provider changes the digest.
func TestObservedFromProviderIsTheInverseOfTheContractsMapping(t *testing.T) {
	a := admit(t, baseDoc())
	body := map[string]any{"labels": map[string]any{"env": "prod", "team": "net"}, "options": map[string]any{"a": 1}, "size": 10, "id": "ocid1.x", "state": "AVAILABLE"}
	got, err := ObservedFromProvider(a, body)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"tags.env": "prod", "tags.team": "net", "opts.a": int64(1), "capacity": int64(10)}, got, "undeclared body members (id, state) are not carried over")
	d1, err := ObservedDigest(got)
	require.NoError(t, err)
	body["labels"] = map[string]any{"env": "dev", "team": "net"}
	again, err := ObservedFromProvider(a, body)
	require.NoError(t, err)
	d2, err := ObservedDigest(again)
	require.NoError(t, err)
	assert.NotEqual(t, d1, d2, "a drifted tag is another observation")
	partial, err := ObservedFromProvider(a, map[string]any{"size": 10})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"capacity": int64(10)}, partial, "an absent member is absent")

	_, err = ObservedFromProvider(a, map[string]any{"labels": "not-a-map"})
	assert.Error(t, err)
	_, err = ObservedFromProvider(nil, body)
	assert.Error(t, err)
}
