package main

import (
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
