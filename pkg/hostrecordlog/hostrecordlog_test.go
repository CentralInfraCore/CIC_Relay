package hostrecordlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dg(s string) string { h := sha256.Sum256([]byte(s)); return "sha256:" + hex.EncodeToString(h[:]) }

var key = bytes.Repeat([]byte{7}, 32)

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	dir := t.TempDir()
	l, err := Open(dir, key)
	require.NoError(t, err)
	return l, dir
}

func TestAnAppendedRecordIsAMemberAndAnUnknownOneIsNot(t *testing.T) {
	l, _ := newLog(t)
	_, ok, err := l.Member(dg("a"))
	require.NoError(t, err)
	assert.False(t, ok, "an empty log holds nothing")
	for _, s := range []string{"a", "b", "c"} {
		e, err := l.Append(dg(s), dg("authz-"+s))
		require.NoError(t, err)
		assert.Equal(t, dg(s), e.Digest)
	}
	e, ok, err := l.Member(dg("b"))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, 1, e.Seq)
	assert.Equal(t, dg("authz-b"), e.Authz)
	_, ok, err = l.Member(dg("zzz"))
	require.NoError(t, err)
	assert.False(t, ok)
	// it survives a reopen under the same key
	again, err := Open(filepath.Dir(filepath.Join(l.dir, "x")), key)
	require.NoError(t, err)
	_, ok, err = again.Member(dg("c"))
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestTheLogRefusesWhatItCannotVouchFor(t *testing.T) {
	l, dir := newLog(t)
	_, err := l.Append("not a digest", dg("x"))
	assert.Error(t, err)
	_, err = l.Append(dg("a"), "sha256:ABC")
	assert.Error(t, err)
	_, err = Open(t.TempDir(), []byte("short"))
	assert.Error(t, err)

	for _, s := range []string{"a", "b", "c"} {
		_, err := l.Append(dg(s), dg("z"))
		require.NoError(t, err)
	}
	chain := filepath.Join(dir, chainFile)
	head := filepath.Join(dir, headFile)
	origChain, _ := os.ReadFile(chain)
	origHead, _ := os.ReadFile(head)
	restore := func() {
		require.NoError(t, os.WriteFile(chain, origChain, 0o600))
		require.NoError(t, os.WriteFile(head, origHead, 0o600))
	}
	lines := strings.Split(strings.TrimSuffix(string(origChain), "\n"), "\n")
	cases := map[string]func(){
		"the tail removed": func() { require.NoError(t, os.WriteFile(chain, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600)) },
		"an entry replaced": func() {
			require.NoError(t, os.WriteFile(chain, []byte(strings.Replace(string(origChain), dg("b"), dg("evil"), 1)), 0o600))
		},
		"entries swapped": func() {
			require.NoError(t, os.WriteFile(chain, []byte(strings.Join([]string{lines[0], lines[2], lines[1]}, "\n")+"\n"), 0o600))
		},
		"an entry from another key": func() {
			o, _ := Open(t.TempDir(), bytes.Repeat([]byte{9}, 32))
			e, _ := o.Append(dg("x"), dg("y"))
			_ = e
		},
		"the head removed": func() { require.NoError(t, os.Remove(head)) },
		"the head rewritten": func() {
			require.NoError(t, os.WriteFile(head, []byte(strings.Replace(string(origHead), `"seq":3`, `"seq":2`, 1)), 0o600))
		},
		"garbage appended": func() {
			require.NoError(t, os.WriteFile(chain, append(append([]byte{}, origChain...), []byte("{\"seq\":3}\n")...), 0o600))
		},
		"an unknown member in an entry": func() {
			require.NoError(t, os.WriteFile(chain, []byte(strings.Replace(string(origChain), `"seq":0`, `"seq":0,"x":1`, 1)), 0o600))
		},
	}
	for name, mutate := range cases {
		restore()
		mutate()
		_, _, err := l.Member(dg("a"))
		if name == "an entry from another key" {
			require.NoError(t, err, "a separate log under another key does not touch this one")
			continue
		}
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, ErrChain), name)
		_, err = l.Append(dg("d"), dg("z"))
		assert.Error(t, err, name+": nothing is appended to a chain that does not verify")
		_, err = Open(dir, key)
		assert.Error(t, err, name+": and it is not reopened")
	}
	// a log written under another key does not verify under this one
	restore()
	_, err = Open(dir, bytes.Repeat([]byte{9}, 32))
	assert.Error(t, err)
	// a forged entry with a correct chain but no key
	forged := string(origChain) + `{"seq":3,"prev":"x","digest":"` + dg("f") + `","authz":"` + dg("z") + `","mac":"00"}` + "\n"
	require.NoError(t, os.WriteFile(chain, []byte(forged), 0o600))
	_, _, err = l.Member(dg("f"))
	assert.Error(t, err)
}

// forge writes a chain and a head that agree with each other and with the log's own key for the given lines, so that only the
// check named by the test can still tell them from a log the host wrote.
func forge(t *testing.T, l *Log, lines []string, sealHead, sealEntries bool) {
	t.Helper()
	chain := ""
	prev := ""
	for _, ln := range lines {
		chain += ln + "\n"
		prev = lineHash([]byte(ln))
	}
	require.NoError(t, os.WriteFile(filepath.Join(l.dir, chainFile), []byte(chain), 0o600))
	h := head{Seq: len(lines), Hash: prev}
	h.MAC = l.mac("head", "x")
	if sealHead {
		h.MAC = l.mac("head", fmtInt(h.Seq), h.Hash)
	}
	hb, _ := jsonMarshal(h)
	require.NoError(t, os.WriteFile(filepath.Join(l.dir, headFile), hb, 0o600))
	_ = sealEntries
}

func fmtInt(i int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + itoa(i)) }

func itoa(i int) string {
	b, _ := jsonMarshal(i)
	return string(b)
}

func entryLine(l *Log, seq int, prev, digest, authz string, goodMAC bool, extra string) string {
	e := Entry{Seq: seq, Prev: prev, Digest: digest, Authz: authz}
	e.MAC = l.entryMAC(e)
	if !goodMAC {
		e.MAC = "00"
	}
	b, _ := jsonMarshal(e)
	s := string(b)
	if extra != "" {
		s = strings.Replace(s, `{`, `{`+extra+`,`, 1)
	}
	return s
}

func TestEachCheckOfTheChainStandsOnItsOwn(t *testing.T) {
	l, _ := newLog(t)
	first := entryLine(l, 0, genesis, dg("a"), dg("z"), true, "")
	firstHash := lineHash([]byte(first))
	good := func(lines []string) error { forge(t, l, lines, true, true); _, _, err := l.Member(dg("a")); return err }
	require.NoError(t, good([]string{first}))
	assert.Error(t, good([]string{entryLine(l, 0, genesis, dg("a"), dg("z"), false, "")}), "an entry whose MAC is not the key's")
	assert.Error(t, good([]string{first, entryLine(l, 1, "wrong", dg("b"), dg("z"), true, "")}), "an entry chained to something else")
	assert.Error(t, good([]string{first, entryLine(l, 5, firstHash, dg("b"), dg("z"), true, "")}), "an entry with a gap in its sequence")
	assert.Error(t, good([]string{entryLine(l, 0, genesis, dg("a"), dg("z"), true, `"x":1`)}), "an entry with a member that is not in the format")
	forge(t, l, []string{first}, false, true)
	_, _, err := l.Member(dg("a"))
	assert.Error(t, err, "a head whose MAC is not the key's")
	fresh, _ := newLog(t)
	_, err = fresh.Append(dg("a"), "sha256:"+strings.Repeat("A", 64))
	assert.Error(t, err, "digests are lower-case hex")
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
