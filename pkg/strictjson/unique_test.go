// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package strictjson

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUniqueRefusesAKeyThatOccursTwiceAtAnyDepth(t *testing.T) {
	for _, ok := range []string{`1`, `"a"`, `{}`, `[]`, `{"a":1,"b":{"a":2}}`, `[{"a":1},{"a":1}]`, `{"a":1e999}`, `{"a":1,"A":2}`} {
		assert.NoError(t, Unique([]byte(ok)), ok)
	}
	for _, dup := range []string{`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"x":{"a":1,"a":1}}`, `[1,{"a":[],"a":[]}]`} {
		assert.ErrorIs(t, Unique([]byte(dup)), ErrDuplicate, dup)
	}
	for _, bad := range []string{``, `{`, `{"a":}`, `{"a":1`, `[1,`, `{} {}`, `{}x`} {
		err := Unique([]byte(bad))
		assert.Error(t, err, bad)
		assert.False(t, errors.Is(err, ErrDuplicate) || errors.Is(err, ErrDepth), bad)
	}
}

func TestUniqueStopsAtItsDepth(t *testing.T) {
	nested := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	assert.NoError(t, Unique(nested(MaxDepth)))
	assert.ErrorIs(t, Unique(nested(MaxDepth+1)), ErrDepth)
}
