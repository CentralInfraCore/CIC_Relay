// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

func TestAClientBodyThatCouldBeReadTwoWaysIsRefused(t *testing.T) {
	var p cabinet.SetPayload
	require.NoError(t, decodeClientBody([]byte(`{"workflow_id":"w","payload":{"a":"x","A":"y"},"unknown":1}`), &p))
	assert.Equal(t, "w", p.WorkflowID)
	assert.Len(t, p.Payload, 2, "the members of the input keep their case")
	for name, body := range map[string]string{
		"not JSON":             `{`,
		"two values":           `{} {}`,
		"not an object":        `[]`,
		"repeated member":      `{"workflow_id":"a","workflow_id":"b"}`,
		"repeated deeper":      `{"payload":{"a":"x","a":"y"}}`,
		"other case":           `{"payload":{},"Payload":{"a":"x"}}`,
		"other case alone":     `{"WORKFLOW_ID":"w"}`,
		"unpaired surrogate":   `{"payload":{"a":"\ud800"}}`,
		"invalid UTF-8":        "{\"payload\":{\"a\":\"\xff\"}}",
		"wrong type of member": `{"payload":"x"}`,
	} {
		var v cabinet.SetPayload
		assert.Error(t, decodeClientBody([]byte(body), &v), name)
	}
}
