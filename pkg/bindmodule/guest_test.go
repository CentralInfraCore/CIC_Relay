// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package bindmodule

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuffersAreFoundByAddressAndSizeUntilReleased(t *testing.T) {
	next := uint64(100)
	var spare []int
	b := NewBuffers(func(buf []byte) uint64 { spare = append(spare, cap(buf)-len(buf)); next += 16; return next })
	p := b.Allocate(3)
	empty := b.Allocate(0)
	assert.Equal(t, []int{1, 1}, spare)
	assert.Len(t, b.Bytes(p, 3), 3)
	assert.NotNil(t, b.Bytes(empty, 0))
	assert.Nil(t, b.Bytes(p, 2))
	assert.Nil(t, b.Bytes(999, 3))
	b.Release(p)
	assert.Nil(t, b.Bytes(p, 3))

	packed := b.Give([]byte("hello"))
	assert.Equal(t, uint64(5), packed>>32)
	assert.Equal(t, "hello", string(b.Bytes(packed&0xffffffff, 5)))
}

func TestAHostAnswerIsTheCountedPrefix(t *testing.T) {
	out := []byte("abc")
	for n, want := range map[int32]string{0: "", 2: "ab", 3: "abc"} {
		got, err := HostAnswer(n, out)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	}
	for _, n := range []int32{-1, 4} {
		_, err := HostAnswer(n, out)
		assert.Error(t, err, n)
	}
}

func TestServeRunsTheOneOperation(t *testing.T) {
	var calls []map[string]string
	var doc struct {
		Data  *Output
		Error map[string]string
	}
	require.NoError(t, json.Unmarshal(Serve(Operation, input(t, nil), honest(t, &calls, nil), holding(nil), nil), &doc))
	require.NotNil(t, doc.Data)
	assert.Nil(t, doc.Error)
	assert.Equal(t, "CONFORMANT", doc.Data.VerdictObject)

	for name, c := range map[string]struct{ op, input, code string }{
		"another operation": {"observe", string(input(t, nil)), CodeInputInvalid},
		"a bad input":       {Operation, "x", CodeInputInvalid},
	} {
		calls = nil
		doc.Data, doc.Error = nil, nil
		require.NoError(t, json.Unmarshal(Serve(c.op, []byte(c.input), honest(t, &calls, nil), holding(nil), nil), &doc), name)
		assert.Nil(t, doc.Data, name)
		assert.Equal(t, c.code, doc.Error["code"], name)
		assert.NotEmpty(t, doc.Error["detail"], name)
		assert.Empty(t, calls, name)
	}
}
