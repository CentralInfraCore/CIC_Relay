// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package evidencestore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func codeOf(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Contains(t, e.Error(), e.Code)
	return e.Code
}

func TestAStoredObjectIsFoundByItsDigestAndOnlyByIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "objects")
	s, err := Open(dir)
	require.NoError(t, err)
	d, err := s.Put([]byte("one"))
	require.NoError(t, err)
	assert.Equal(t, Digest([]byte("one")), d)
	again, err := s.Put([]byte("one"))
	require.NoError(t, err)
	assert.Equal(t, d, again)
	got, err := s.Get(d)
	require.NoError(t, err)
	assert.Equal(t, "one", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "nothing is left aside")

	_, err = s.Get(Digest([]byte("two")))
	assert.Equal(t, CodeMissing, codeOf(t, err))
	for _, bad := range []string{"", "sha256:../x", strings.TrimPrefix(d, "sha256:"), d + "0"} {
		_, err = s.Get(bad)
		assert.Equal(t, CodeMissing, codeOf(t, err), bad)
	}

	// a changed object is refused on read and repaired by storing the right bytes again
	require.NoError(t, os.WriteFile(filepath.Join(dir, strings.TrimPrefix(d, "sha256:")), []byte("changed"), 0o600))
	_, err = s.Get(d)
	assert.Equal(t, CodeMismatch, codeOf(t, err))
	_, err = s.Put([]byte("one"))
	require.NoError(t, err)
	_, err = s.Get(d)
	assert.NoError(t, err)
}

func TestAStoreThatCanNotWriteSaysSo(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err := Open(filepath.Join(file, "x"))
	assert.Error(t, err)

	dir := t.TempDir()
	s, err := Open(dir)
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(dir))
	_, err = s.Put([]byte("x"))
	assert.Error(t, err)

	// the target name taken by a directory that is not empty: the rename fails
	s, err = Open(dir)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, strings.TrimPrefix(Digest([]byte("y")), "sha256:"), "z"), 0o700))
	_, err = s.Put([]byte("y"))
	assert.Error(t, err)
}

func TestABagKeepsDistinctObjectsWithinItsLimits(t *testing.T) {
	g := NewBag()
	b := []byte("a")
	d, err := g.Add(b)
	require.NoError(t, err)
	b[0] = 'z'
	_, err = g.Add([]byte("a"))
	require.NoError(t, err)
	require.Len(t, g.Objects(), 1)
	assert.Equal(t, d, Digest(g.Objects()[0]), "the bag holds a copy")

	_, err = g.Add(make([]byte, MaxObjectBytes))
	require.NoError(t, err)
	_, err = g.Add(make([]byte, MaxObjectBytes+1))
	assert.Equal(t, CodeLimit, codeOf(t, err))

	total := NewBag()
	for i := 0; i < MaxBytes/MaxObjectBytes; i++ {
		o := make([]byte, MaxObjectBytes)
		o[0] = byte(i + 1)
		_, err = total.Add(o)
		require.NoError(t, err, i)
	}
	_, err = total.Add([]byte("one more"))
	assert.Equal(t, CodeLimit, codeOf(t, err))

	many := NewBag()
	for i := 0; i < MaxObjects; i++ {
		_, err = many.Add([]byte{byte(i), byte(i >> 8)})
		require.NoError(t, err, i)
	}
	_, err = many.Add([]byte("over"))
	assert.Equal(t, CodeLimit, codeOf(t, err))
	objects := many.Objects()
	for i := 1; i < len(objects); i++ {
		assert.Less(t, Digest(objects[i-1]), Digest(objects[i]))
	}
}

func TestTheBagTravelsInTheContext(t *testing.T) {
	_, ok := BagFrom(context.Background())
	assert.False(t, ok)
	_, ok = BagFrom(WithBag(context.Background(), nil))
	assert.False(t, ok)
	g := NewBag()
	got, ok := BagFrom(WithBag(context.Background(), g))
	assert.True(t, ok)
	assert.Same(t, g, got)
}
