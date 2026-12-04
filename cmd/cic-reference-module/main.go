// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build wasip1

// Command cic-reference-module is the reference module: a WASI reactor with the CIC guest ABI and no host import of its
// own. Its one operation, "accept", is package refmodule. This file is only the glue to the linear memory.
//
//	GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -buildmode=c-shared -o cic-reference-module.wasm ./cmd/cic-reference-module
package main

import (
	"unsafe"

	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/refmodule"
)

// main is never run: the module is a reactor.
func main() {}

// buffers are the buffers shared with the host.
var buffers = bindmodule.NewBuffers(func(b []byte) uint64 { return uint64(uintptr(unsafe.Pointer(unsafe.SliceData(b)))) })

// allocate gives the host a buffer of size bytes and returns its address.
//
//go:wasmexport allocate
func allocate(size uint64) uint64 { return buffers.Allocate(size) }

// deallocate releases a buffer allocate gave.
//
//go:wasmexport deallocate
func deallocate(ptr, size uint64) { buffers.Release(ptr) }

// call is the guest ABI's Call. The input is not read: the host records its digest.
//
//go:wasmexport Call
func call(opPtr, opLen, authPtr, authLen, inPtr, inLen uint64) uint64 {
	return buffers.Give(refmodule.Serve(string(buffers.Bytes(opPtr, opLen))))
}
