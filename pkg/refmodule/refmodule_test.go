// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package refmodule

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTheOneOperationIsAccepted(t *testing.T) {
	assert.Equal(t, `{"data":{"status":"accepted"},"error":null}`, string(Serve(Operation)))
}

func TestAnotherOperationIsRefused(t *testing.T) {
	for _, op := range []string{"", "bind", "Accept"} {
		assert.JSONEq(t, `{"data":null,"error":{"code":"REFERENCE_OPERATION_UNKNOWN","detail":"the module has the operation accept only"}}`, string(Serve(op)), op)
	}
}
