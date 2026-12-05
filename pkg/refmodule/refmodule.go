// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package refmodule is the logic of the reference module: one operation, "accept", that answers a fixed document and
// reads, keeps and calls nothing. A workflow step running it reads the workflow input whole, so the host records that
// input's digest in the proof chain and a later composed step can be checked against it (IC-11).
//
// It does not authenticate where the caller's input came from, and its answer says nothing about the input: the binding
// is the host's record of the step, not the module's word. Capturing the original input by the host, bound to the
// execution context, without a module, is a later generalization.
package refmodule

import "encoding/json"

// Operation is the module's one operation.
const Operation = "accept"

// CodeOperation: the module was asked for another operation.
const CodeOperation = "REFERENCE_OPERATION_UNKNOWN"

// accepted is the answer to the one operation. It does not depend on the input.
const accepted = `{"data":{"status":"accepted"},"error":null}`

// Serve runs one call of the module and returns the guest result document.
func Serve(op string) []byte {
	if op == Operation {
		return []byte(accepted)
	}
	raw, err := json.Marshal(map[string]any{"data": nil, "error": map[string]string{"code": CodeOperation, "detail": "the module has the operation " + Operation + " only"}})
	if err != nil {
		panic(err) // the document holds strings only
	}
	return raw
}
