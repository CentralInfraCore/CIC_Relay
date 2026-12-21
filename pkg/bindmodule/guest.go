// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package bindmodule

import (
	"encoding/json"
	"errors"
)

// The module's side of the CIC guest ABI, apart from the addresses themselves, so that it is tested where the tests run.

// Operation is the module's one operation.
const Operation = "bind"

// AnswerLimit is the buffer the module offers for the host's answer to an evaluation.
const AnswerLimit = 8 << 20

// KeepAnswerLimit is the buffer it offers for the answer of a keep call.
const KeepAnswerLimit = 512

// Buffers keeps every buffer the host was given alive until it is released.
type Buffers struct {
	address func([]byte) uint64
	held    map[uint64][]byte
}

// NewBuffers takes the function that gives a buffer's linear memory address.
func NewBuffers(address func([]byte) uint64) *Buffers {
	return &Buffers{address: address, held: map[uint64][]byte{}}
}

// Allocate makes a buffer of size bytes and returns its address.
func (b *Buffers) Allocate(size uint64) uint64 {
	buf := make([]byte, size, size+1) // one spare byte: an empty buffer, too, has an address of its own
	p := b.address(buf)
	b.held[p] = buf
	return p
}

// Release forgets a buffer.
func (b *Buffers) Release(ptr uint64) { delete(b.held, ptr) }

// Bytes is the allocated buffer at ptr, if it is size bytes long; nil otherwise.
func (b *Buffers) Bytes(ptr, size uint64) []byte {
	buf, ok := b.held[ptr]
	if !ok || uint64(len(buf)) != size {
		return nil
	}
	return buf
}

// Give copies out into a new buffer and returns the ABI's packed result: the size in the high half, the address in the low.
func (b *Buffers) Give(out []byte) uint64 {
	p := b.Allocate(uint64(len(out)))
	copy(b.held[p], out)
	return uint64(len(out))<<32 | p
}

// HostAnswer is what a host function wrote into out, given the count it returned.
func HostAnswer(n int32, out []byte) ([]byte, error) {
	if n < 0 || int(n) > len(out) {
		return nil, errors.New("the host gave no answer")
	}
	return out[:n], nil
}

// Serve runs one call of the module and returns the guest result document.
func Serve(op string, input []byte, evaluate Evaluate, keep Keep, references References) []byte {
	var result struct {
		Data  any `json:"data"`
		Error any `json:"error"`
	}
	fail := func(code, detail string) { result.Error = map[string]string{"code": code, "detail": detail} }
	if op != Operation {
		fail(CodeInputInvalid, "the module has the operation "+Operation+" only")
	} else if bound, err := Bind(input, evaluate, keep, references); err != nil {
		fail(err.Code, err.Detail)
	} else {
		result.Data = bound.Output
	}
	raw, err := json.Marshal(result)
	if err != nil {
		panic(err) // the document holds strings and numbers only
	}
	return raw
}
