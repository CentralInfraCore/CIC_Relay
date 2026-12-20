// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build wasip1

// Command cic-bind-module is the WP4 binding module: a WASI reactor with the CIC guest ABI. Its one operation, "bind", is
// package bindmodule over the host functions cic-eval.evaluate and cic-eval.keep. It needs an ABI profile that asks for the reactor
// initialization (WP4-LIFE). This file is only the glue to the linear memory and the host; the logic is in the package.
//
//	GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -buildmode=c-shared -o cic-bind-module.wasm ./cmd/cic-bind-module
package main

import (
	"unsafe"

	"centralrelay/pkg/bindmodule"
)

// main is never run: the module is a reactor.
func main() {}

// buffers are the buffers shared with the host.
var buffers = bindmodule.NewBuffers(func(b []byte) uint64 { return uint64(address(b)) })

// hostEvaluate is the CIC host function cic-eval.evaluate.
//
//go:wasmimport cic-eval evaluate
func hostEvaluate(reqPtr, reqLen, outPtr, outLen uint32) int32

// hostKeep is the CIC host function cic-eval.keep.
//
//go:wasmimport cic-eval keep
func hostKeep(reqPtr, reqLen, outPtr, outLen uint32) int32

// hostReferences is the CIC host function cic-eval.references.
//
//go:wasmimport cic-eval references
func hostReferences(reqPtr, reqLen, outPtr, outLen uint32) int32

// address is the linear memory address of a buffer.
func address(b []byte) uint32 { return uint32(uintptr(unsafe.Pointer(unsafe.SliceData(b)))) }

// evaluate asks the host for the evaluation.
func evaluate(call []byte) ([]byte, error) { return ask(hostEvaluate, call, bindmodule.AnswerLimit) }

// references asks the host for the reference resolution of its ledger; the call carries nothing.
func references() ([]byte, error) { return ask(hostReferences, []byte("{}"), bindmodule.AnswerLimit) }

// keep hands the host one object of the evidence.
func keep(object []byte) ([]byte, error) { return ask(hostKeep, object, bindmodule.KeepAnswerLimit) }

// ask calls a host function with a request and a buffer of limit bytes for its answer.
func ask(fn func(uint32, uint32, uint32, uint32) int32, call []byte, limit int) ([]byte, error) {
	out := make([]byte, limit)
	return bindmodule.HostAnswer(fn(address(call), uint32(len(call)), address(out), uint32(len(out))), out)
}

// allocate gives the host a buffer of size bytes and returns its address.
//
//go:wasmexport allocate
func allocate(size uint64) uint64 { return buffers.Allocate(size) }

// deallocate releases a buffer allocate gave.
//
//go:wasmexport deallocate
func deallocate(ptr, size uint64) { buffers.Release(ptr) }

// call is the guest ABI's Call: operation, authorization context and input in, the packed address and size of the result out.
//
//go:wasmexport Call
func call(opPtr, opLen, authPtr, authLen, inPtr, inLen uint64) uint64 {
	return buffers.Give(bindmodule.Serve(string(buffers.Bytes(opPtr, opLen)), buffers.Bytes(inPtr, inLen), evaluate, keep, references))
}
