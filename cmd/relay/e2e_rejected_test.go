// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evalhost"
)

// A permitted request that can not be executed is a rejected step without an authorization decision, and the chain that
// says so verifies. Permission and executability are not one thing: no ALLOWED decision is issued for such a step.
func TestAPermittedButNotExecutableRequestVerifiesAsRejected(t *testing.T) {
	requestBody := [2]string{"cic:provider:describe-request", dg("ab")}
	for code, o := range map[string]bindingRun{
		cabinet.CodeRequestTooLarge:      {mutate: func(p map[string]any) { p["limits"].(map[string]any)["max_request_bytes"] = 1 }},
		cabinet.CodeSchemaUnavailable:    {prepare: func(string) { delete(profileOperator.Bodies, requestBody) }},
		cabinet.CodeRequestSchemaInvalid: {prepare: func(string) { profileOperator.Bodies[requestBody] = compileBody(`{"type":"string"}`) }},
	} {
		t.Run(code, func(t *testing.T) {
			runner := &scriptedRunner{}
			host, err := evalhost.New(map[string]evalhost.Evaluator{engineProcessContract: {BinarySHA256: d64("ee"), Runner: runner}})
			require.NoError(t, err)
			o.host, o.pin, o.granted, o.operation, o.payload = host, d64("ee"), true, "describe", map[string]any{"k": "v"}
			run, err := runBinding(t, o)
			require.ErrorContains(t, err, code)
			assert.Empty(t, runner.requests)
			step := run.art.Steps[0]
			assert.Equal(t, cabinet.ExecutionRejected, step.Outcome.Execution)
			assert.Equal(t, cabinet.AuthorizationNotEvaluated, step.Outcome.Authorization)
			assert.Nil(t, step.References.AuthorizationDecision)
			require.NotNil(t, step.Rejection)
			assert.Equal(t, code, step.Rejection.Code)
			res := run.load(t).verify()
			assert.Empty(t, res.Problems, problems(res))
		})
	}
}
