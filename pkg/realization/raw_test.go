// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package realization

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnAdmittedContextKeepsACopyOfItsBytes(t *testing.T) {
	raw := []byte(`{"kind":"CICRealizationContext","version":1,"context_id":"a","provider":"oci","region":"r","host":"a.example.com","base_path":"/v1","scope_id":"s"}`)
	pin := Digest(raw)
	a, err := Admit(raw, pin)
	require.NoError(t, err)
	raw[0] = 'x'
	assert.Equal(t, pin, Digest(a.Raw))
}
