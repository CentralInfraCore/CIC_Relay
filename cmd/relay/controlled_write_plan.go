// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"context"
	"encoding/json"
	"net/http"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/controlledwrite"
)

// controlledWritePlanner runs an admitted module's local plan operation under the profile gate; nil until the relay wires the cabinet. The
// plan sends nothing and writes nothing: it is the module's own derivation of what a change would be, and the input of a write's proposal.
var controlledWritePlanner func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.LocalResult, error)

// controlledWritePlanOperation is the one local operation this route runs.
const controlledWritePlanOperation = "plan"

// controlledWritePlanRequest is the wire form of POST /v1/controlled-write/plan.
type controlledWritePlanRequest struct {
	// ModuleID is the admitted module that derives the plan.
	ModuleID string `json:"module_id"`
	// Input is the module's plan request, as its profile defines it.
	Input json.RawMessage `json:"input"`
}

// controlledWritePlanHandler handles POST /v1/controlled-write/plan: the module's plan for a change, so that a client that is not the relay
// can hand the module's own answer to the write that follows instead of building it. The route runs the local operation by the profile
// gate's rules (request schema, ceiling, response schema) and answers the module's response unchanged; it authorises nothing and records
// nothing: the Decision, the Approval and the controller still decide whether anything is written.
func (s *relayServer) controlledWritePlanHandler(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var req controlledWritePlanRequest
	if err := decodeClientBody(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON: "+err.Error())
		return
	}
	if req.ModuleID == "" || len(req.Input) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "PLAN_INPUT_REQUIRED",
			Detail: "the request names no module or carries no input"}})
		return
	}
	if controlledWritePlanner == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "MODULE_PLANNER_UNAVAILABLE",
			Detail: "the relay cannot run a module's local operation: nothing is planned"}})
		return
	}
	res, err := controlledWritePlanner(context.WithoutCancel(r.Context()), req.ModuleID, controlledWritePlanOperation, req.Input)
	if err != nil {
		code := "MODULE_PLAN_FAILED"
		if ge, isGate := err.(*cabinet.ProfileGateError); isGate {
			code = ge.Code
		}
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: code, Detail: err.Error()}})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"module_id": req.ModuleID, "operation": controlledWritePlanOperation, "response": json.RawMessage(res.Response)})
}
