package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/controlledwrite"
)

// The controlled write is not a way around the module admission. A request to write, or to observe for a resolution, names the module
// whose operation it is; the host asks the cabinet, by the rules of the profile gate, whether that module is admitted and
// authenticated, bound to an admitted ABI profile that declares the operation (and the manifest too), whether the operation is a
// sign+send operation with the effect the path needs, and whether the operator's effect policy allows it. The Decision and the
// Approval still decide WHAT may be written; the module's admission decides whether this module may be the one that writes. The
// Resolution itself is no provider write and runs no module; only the observation it rests on is subject to these rules.
//
// The profile's operation name is the name of the send policy's operation and of the Decision's operation (the engine requires the
// intent's operation to be the step's), so one name has to satisfy the profile's name pattern and the policy's: lower-case words
// joined by underscores.

// controlledWriteAuthorizer answers whether a module may perform an operation with an effect; nil until the relay wires the cabinet. A
// nil authorizer authorises nothing.
var controlledWriteAuthorizer func(moduleID, operation, effect string) (*cabinet.OperationGrant, error)

// controlledWriteUpdateOperation is the operation of the pinned update target.
var controlledWriteUpdateOperation string

// authorizeModule answers a refusal with its status and returns the grant when the module may do it.
func authorizeModule(w http.ResponseWriter, moduleID, operation, effect string) (*cabinet.OperationGrant, bool) {
	if moduleID == "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "MODULE_REQUIRED",
			Detail: "the request names no module: a write or an observation is the operation of an admitted module"}})
		return nil, false
	}
	if controlledWriteAuthorizer == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: "MODULE_AUTHORITY_UNAVAILABLE",
			Detail: "the relay has no module authority wired: nothing is authorised"}})
		return nil, false
	}
	g, err := controlledWriteAuthorizer(moduleID, operation, effect)
	if err != nil {
		code := "MODULE_NOT_AUTHORIZED"
		if ge, ok := err.(*cabinet.ProfileGateError); ok {
			code = ge.Code
		}
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: code, Detail: err.Error()}})
		return nil, false
	}
	return g, true
}

// controlledWriteProposer runs the module's write operation as a proposal and returns what the module built; nil until the relay
// wires the cabinet. The request of a create is never taken from the caller: it is what this returns.
var controlledWriteProposer func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error)

// pinnedProviderHost is the host the operator pinned for the provider: the host of the admitted realization context, the same one the
// send engine binds every request to. "" when none is admitted (nothing can then be sent either).
func pinnedProviderHost() string {
	if admittedRealization == nil {
		return ""
	}
	return admittedRealization.Context.Host
}

// proposeWrite obtains the module's proposal for a write (a create or an update) and turns it into the request the controller
// compares. A refusal is answered with its status; the controller never sees a request the module did not build. The host the module
// names is compared with the pinned one here: the sender uses the pinned host whatever the module says, so a module that aims at
// another host would otherwise go unnoticed.
func proposeWrite(w http.ResponseWriter, ctx context.Context, moduleID, operation string, input json.RawMessage) (*controlledwrite.ModuleRequest, bool) {
	refuse := func(status int, code, detail string) (*controlledwrite.ModuleRequest, bool) {
		writeJSONStatus(w, status, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageAuthorization, Code: code, Detail: detail}})
		return nil, false
	}
	if controlledWriteProposer == nil {
		return refuse(http.StatusServiceUnavailable, "MODULE_PROPOSER_UNAVAILABLE", "the relay cannot run a module's proposal: nothing is proposed")
	}
	if len(input) == 0 {
		return refuse(http.StatusBadRequest, "MODULE_INPUT_REQUIRED", "the request carries no module_input: the module builds the request of the write")
	}
	p, err := controlledWriteProposer(context.WithoutCancel(ctx), moduleID, operation, input)
	if err != nil {
		code := "MODULE_PROPOSAL_FAILED"
		if ge, ok := err.(*cabinet.ProfileGateError); ok {
			code = ge.Code
		}
		return refuse(http.StatusForbidden, code, err.Error())
	}
	var wire struct {
		Request struct {
			Method  string            `json:"method"`
			Host    string            `json:"host"`
			Path    string            `json:"path"`
			Headers map[string]string `json:"headers"`
			Body    *struct {
				Base64 string `json:"base64"`
			} `json:"body"`
		} `json:"request"`
	}
	if err := json.Unmarshal(p.Request.Raw, &wire); err != nil {
		return refuse(http.StatusBadGateway, "MODULE_PROPOSAL_MALFORMED", "the module's proposal is not a send request")
	}
	if pinned := pinnedProviderHost(); pinned == "" || wire.Request.Host != pinned {
		return refuse(http.StatusUnprocessableEntity, "PROPOSAL_HOST_MISMATCH", fmt.Sprintf("the module proposes host %q, the pinned provider host is %q: nothing is reserved or sent", wire.Request.Host, pinned))
	}
	var body []byte
	if wire.Request.Body != nil {
		if body, err = base64.StdEncoding.Strict().DecodeString(wire.Request.Body.Base64); err != nil {
			return refuse(http.StatusBadGateway, "MODULE_PROPOSAL_MALFORMED", "the module's proposed body is not standard base64")
		}
	}
	return &controlledwrite.ModuleRequest{Method: wire.Request.Method, Path: wire.Request.Path, Headers: wire.Request.Headers, Body: body}, true
}
