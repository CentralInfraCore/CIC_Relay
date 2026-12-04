// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build wasip1

// Command cic-bind-module is the WP4 binding module: a WASI reactor with the CIC guest ABI. Its one operation, "bind", is
// package bindmodule over the host function cic-eval.evaluate. It needs an ABI profile that asks for the reactor
// initialization (WP4-LIFE).
//
//	GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -buildmode=c-shared -o cic-bind-module.wasm ./cmd/cic-bind-module
package main

import (
	"encoding/json"
	"errors"
	"unsafe"

	"centralrelay/pkg/bindmodule"
)

// main is never run: the module is a reactor.
func main() {}

// answerLimit is the buffer offered for the host's answer.
const answerLimit = 8 << 20

// held keeps every buffer the host was given alive until it is deallocated.
var held = map[uint64][]byte{}

// hostEvaluate is the CIC host function cic-eval.evaluate.
//
//go:wasmimport cic-eval evaluate
func hostEvaluate(reqPtr, reqLen, outPtr, outLen uint32) int32

// address is the linear memory address of a buffer.
func address(b []byte) uint32 { return uint32(uintptr(unsafe.Pointer(unsafe.SliceData(b)))) }

// evaluate calls the host function.
func evaluate(call []byte) ([]byte, error) {
	out := make([]byte, answerLimit)
	n := hostEvaluate(address(call), uint32(len(call)), address(out), uint32(len(out)))
	if n < 0 || int(n) > len(out) {
		return nil, errors.New("the host gave no answer")
	}
	return out[:n], nil
}

// allocate gives the host a buffer of size bytes and returns its address.
//
//go:wasmexport allocate
func allocate(size uint64) uint64 {
	b := make([]byte, size, size+1) // one spare byte: an empty buffer, too, has its own address
	p := uint64(address(b))
	held[p] = b
	return p
}

// deallocate releases a buffer allocate gave.
//
//go:wasmexport deallocate
func deallocate(ptr, size uint64) { delete(held, ptr) }

// text reads a string the host wrote into an allocated buffer.
func text(ptr, size uint64) []byte {
	b, ok := held[ptr]
	if !ok || uint64(len(b)) != size {
		return nil
	}
	return b
}

// call is the guest ABI's Call: operation, authorization context and input in, the packed address and size of the result out.
//
//go:wasmexport Call
func call(opPtr, opLen, authPtr, authLen, inPtr, inLen uint64) uint64 {
	var result struct {
		Data  any `json:"data"`
		Error any `json:"error"`
	}
	fail := func(code, detail string) { result.Error = map[string]string{"code": code, "detail": detail} }
	if op := string(text(opPtr, opLen)); op != "bind" {
		fail(bindmodule.CodeInputInvalid, "the module has the operation bind only")
	} else if bound, err := bindmodule.Bind(text(inPtr, inLen), evaluate); err != nil {
		fail(err.Code, err.Detail)
	} else {
		result.Data = bound.Output
	}
	raw, err := json.Marshal(result)
	if err != nil {
		panic(err)
	}
	p := allocate(uint64(len(raw)))
	copy(held[p], raw)
	return uint64(len(raw))<<32 | p
}
