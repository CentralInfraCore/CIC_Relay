// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
)

// planRequestOf is the module's plan request of the update the tested flow makes.
func planRequestOf(t *testing.T, f *vcnFlow) json.RawMessage {
	t.Helper()
	desired := vcnPayload("cic:network:vcn-config", map[string]any{"displayName": vcnRenamed})
	observed := vcnPayload("cic:network:vcn-state", map[string]any{"displayName": vcnName})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": vcnID, "revision": vcnEtagBefore}
	raw, err := json.Marshal(map[string]any{"kind": "cic:network:vcn", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	return raw
}

// The plan route answers the module's own plan, byte for byte what the cabinet's local run answers, sends nothing, and refuses what the
// profile gate refuses: an unknown module, no input, a relay without the cabinet wired.
func TestThePlanRouteAnswersTheModulesOwnPlanAndSendsNothing(t *testing.T) {
	f := newVCNUpdateFlow(t)
	controlledWritePlanner = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.LocalResult, error) {
		return cabinet.RunLocalOperation(ctx, f.o.svc, moduleID, operation, input)
	}
	t.Cleanup(func() { controlledWritePlanner = nil })
	input := planRequestOf(t, f)

	want, err := cabinet.RunLocalOperation(context.Background(), f.o.svc, f.o.mod.ID(), "plan", input)
	require.NoError(t, err)
	code, out := f.post("/v1/controlled-write/plan", map[string]any{"module_id": f.o.mod.ID(), "input": input})
	require.Equal(t, http.StatusOK, code, "%v", out)
	got, err := json.Marshal(out["response"])
	require.NoError(t, err)
	assert.JSONEq(t, string(want.Response), string(got), "the route answers what the module's plan is")
	assert.Equal(t, "plan", out["operation"])
	assert.Equal(t, 0, f.snd.calls, "a plan sends nothing")

	code, out = f.post("/v1/controlled-write/plan", map[string]any{"module_id": "no-such-module@1.0.0", "input": input})
	assert.Equal(t, http.StatusForbidden, code, "%v", out)
	code, out = f.post("/v1/controlled-write/plan", map[string]any{"module_id": f.o.mod.ID()})
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	code, out = f.post("/v1/controlled-write/plan", map[string]any{"input": input})
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	code, out = f.post("/v1/controlled-write/plan", map[string]any{"module_id": f.o.mod.ID(), "input": json.RawMessage(`{"kind":"cic:network:vcn"}`)})
	assert.Equal(t, http.StatusForbidden, code, "an input the profile's request schema refuses is refused: %v", out)

	controlledWritePlanner = nil
	code, out = f.post("/v1/controlled-write/plan", map[string]any{"module_id": f.o.mod.ID(), "input": input})
	assert.Equal(t, http.StatusServiceUnavailable, code, "a relay without the cabinet plans nothing: %v", out)
}
