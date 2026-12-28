package enginecli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fake engines are small shell scripts: the client treats them like any executable, pinned by the digest of their bytes.

func pinOf(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

const prelude = `req=$(cat); d=$(printf %s "$req" | sha256sum | cut -d' ' -f1); verdict='{"object":"CONFORMANT"}'
vd=$(printf %s "$verdict" | sha256sum | cut -d' ' -f1)
`

// goodBody is a compliant engine: the verdict bound to the request by digest.
const goodBody = prelude + `printf '{"protocol":1,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"request_digest":"sha256:%s","verdict":%s,"verdict_digest":"sha256:%s"}\n' "$d" "$verdict" "$vd"`

func script(t *testing.T, body string) (path, pin string) {
	t.Helper()
	b := []byte("#!/bin/sh\n" + body + "\n")
	p := filepath.Join(t.TempDir(), "engine")
	require.NoError(t, os.WriteFile(p, b, 0o755))
	return p, pinOf(b)
}

// hang is a shell line that waits like `sleep 30` - an engine that never answers in time - but ends as soon as the test
// does: it polls a file that the test removes in its cleanup (and t.TempDir removes it too). A mutant that breaks the
// kill of the engine's process group is still caught by the test's own assertions, within the same 30 s bound as
// before; what changes is that the engine's processes do not outlive the test - under the old `sleep 30` they did, by up
// to 30 s, and a mutation run that checks for leftover processes refused the whole package for it.
func hang(t *testing.T) string {
	t.Helper()
	alive := filepath.Join(t.TempDir(), "alive")
	require.NoError(t, os.WriteFile(alive, nil, 0o600))
	t.Cleanup(func() {
		_ = os.Remove(alive)
		time.Sleep(200 * time.Millisecond) // a polling loop sees the file gone within 50 ms and exits
	})
	return `i=0; while [ -e ` + alive + ` ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done`
}

func client(t *testing.T, body string, mut func(*Config)) *Client {
	t.Helper()
	p, pin := script(t, body)
	cfg := Config{Path: p, PinnedSHA256: pin, ExpectedName: "cic-primitive-eval", Protocol: ProtocolLegacy, AllowLegacy: true, Timeout: 5 * time.Second, MaxRequestBytes: 1 << 16, MaxResponseBytes: 1 << 16}
	if mut != nil {
		mut(&cfg)
	}
	c, err := New(cfg)
	require.NoError(t, err)
	return c
}

func code(t *testing.T, err error) (string, string) {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	return e.Code, e.EngineCode
}

func TestAnEngineThatBindsItsAnswerIsAccepted(t *testing.T) {
	req := []byte(`{"protocol":1}`)
	res, err := client(t, goodBody, nil).Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, `{"object":"CONFORMANT"}`, string(res.Verdict))
	assert.Equal(t, pinOf(req), res.RequestDigest)
	assert.Equal(t, pinOf(res.Verdict), res.VerdictDigest)
	assert.Equal(t, "cic-primitive-eval", res.Engine.Name)
}

func TestConfigurationIsNeverDefaulted(t *testing.T) {
	ok := Config{Path: "/x", PinnedSHA256: "sha256:" + strings.Repeat("a", 64), Protocol: ProtocolLegacy, AllowLegacy: true, Timeout: time.Second, MaxRequestBytes: 1, MaxResponseBytes: 1}
	_, err := New(ok)
	require.NoError(t, err)
	for name, mut := range map[string]func(*Config){
		"no path": func(c *Config) { c.Path = "" }, "no pin": func(c *Config) { c.PinnedSHA256 = "" },
		"short pin": func(c *Config) { c.PinnedSHA256 = "sha256:abc" }, "wrong prefix": func(c *Config) { c.PinnedSHA256 = "md5:" + strings.Repeat("a", 67-3) },
		"no timeout": func(c *Config) { c.Timeout = 0 }, "no request limit": func(c *Config) { c.MaxRequestBytes = 0 }, "no response limit": func(c *Config) { c.MaxResponseBytes = 0 },
	} {
		c := ok
		mut(&c)
		_, err := New(c)
		cd, _ := code(t, err)
		assert.Equal(t, CodeConfig, cd, name)
	}
}

func TestOnlyThePinnedBytesRun(t *testing.T) {
	c := client(t, goodBody, nil)
	// the file is replaced after the pin was taken: the swapped bytes must not run
	require.NoError(t, os.WriteFile(c.cfg.Path, []byte("#!/bin/sh\nexit 0\n"), 0o755))
	_, err := c.Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ := code(t, err)
	assert.Equal(t, CodeBinaryNotPinned, cd)
	c.cfg.Path = filepath.Join(t.TempDir(), "missing")
	_, err = c.Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ = code(t, err)
	assert.Equal(t, CodeBinaryNotPinned, cd)
}

func TestTheRequestIsBounded(t *testing.T) {
	req := `{"protocol":1}`
	c := client(t, goodBody, func(c *Config) { c.MaxRequestBytes = int64(len(req)) - 1 })
	_, err := c.Evaluate(context.Background(), []byte(req))
	cd, _ := code(t, err)
	assert.Equal(t, CodeRequestTooLarge, cd)
	c = client(t, goodBody, func(c *Config) { c.MaxRequestBytes = int64(len(req)) })
	_, err = c.Evaluate(context.Background(), []byte(req))
	assert.NoError(t, err, "exactly at the limit is allowed")
}

func TestATimeoutKillsTheWholeProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child-survived")
	// the engine starts a background child that would create the marker after the timeout, then hangs itself
	body := `(sleep 1.5; touch ` + marker + `) &
` + hang(t)
	c := client(t, body, func(c *Config) { c.Timeout = 300 * time.Millisecond })
	start := time.Now()
	_, err := c.Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ := code(t, err)
	assert.Equal(t, CodeTimeout, cd)
	assert.Less(t, time.Since(start), 5*time.Second)
	time.Sleep(2 * time.Second)
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "a descendant of the engine outlived the timeout")
}

func TestAnOversizedResponseIsCutOffAndRefused(t *testing.T) {
	c := client(t, `yes x | head -c 1000000; `+hang(t), func(c *Config) { c.MaxResponseBytes = 1000 })
	start := time.Now()
	_, err := c.Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ := code(t, err)
	assert.Equal(t, CodeResponseTooLarge, cd)
	assert.Less(t, time.Since(start), 5*time.Second, "the process must be killed, not waited for")
}

func TestExitCodesAndCrashes(t *testing.T) {
	header := `printf '{"protocol":1,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"request_digest":"sha256:00","error":{"code":"E_PLAN_INVALID","message":"bad plan"}}\n'`
	cases := map[string]struct {
		body string
		code string
		eng  string
	}{
		"rejected request carries the engine code": {header + "\nexit 3", CodeRejected, "E_PLAN_INVALID"},
		"usage exit":                {header + "\nexit 2", CodeProtocol, ""},
		"internal exit":             {header + "\nexit 4", CodeFailed, ""},
		"unknown exit":              {"exit 9", CodeFailed, ""},
		"killed by a signal":        {"kill -9 $$", CodeFailed, ""},
		"exit 0 with an error body": {header, CodeMalformed, ""},
		"exit 3 without an error":   {`printf '{"protocol":1,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"}}\n'` + "\nexit 3", CodeMalformed, ""},
		"silent exit 0":             {"exit 0", CodeMalformed, ""},
	}
	for name, c := range cases {
		_, err := client(t, c.body, nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
		cd, eng := code(t, err)
		assert.Equal(t, c.code, cd, name)
		assert.Equal(t, c.eng, eng, name)
	}
}

func TestEveryBindingOfTheAnswerIsChecked(t *testing.T) {
	mk := func(proto, name, reqDigest, verdictDigest string) string {
		return prelude + `printf '{"protocol":` + proto + `,"engine":{"name":"` + name + `","version":"0.1.0","source":"x"},"request_digest":"` + reqDigest + `","verdict":%s,"verdict_digest":"` + verdictDigest + `"}\n' "$verdict"`
	}
	cases := map[string]struct{ body, code string }{
		"another protocol":                 {mk("2", "cic-primitive-eval", "sha256:$d", "sha256:$vd"), CodeProtocol},
		"another engine name":              {mk("1", "something-else", "sha256:$d", "sha256:$vd"), CodeIdentity},
		"answer bound to another request":  {mk("1", "cic-primitive-eval", "sha256:"+strings.Repeat("0", 64), "sha256:$vd"), CodeDigestMismatch},
		"verdict digest does not cover it": {mk("1", "cic-primitive-eval", "sha256:$d", "sha256:"+strings.Repeat("0", 64)), CodeDigestMismatch},
	}
	for name, c := range cases {
		_, err := client(t, c.body, nil).Evaluate(context.Background(), []byte(`{"protocol":1,"q":1}`))
		cd, _ := code(t, err)
		assert.Equal(t, c.code, cd, name)
	}
}

func TestTheResponseIsReadStrictly(t *testing.T) {
	bodyOf := func(doc string) string { return "cat >/dev/null; printf '%s\\n' '" + doc + "'" }
	eng := `"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"}`
	for name, doc := range map[string]string{
		"not json":           `nope`,
		"unknown key":        `{"protocol":1,` + eng + `,"extra":1}`,
		"duplicate key":      `{"protocol":1,"protocol":1,` + eng + `}`,
		"engine without src": `{"protocol":1,"engine":{"name":"cic-primitive-eval","version":"0.1.0"}}`,
		"trailing document":  `{"protocol":1,` + eng + `}{"protocol":1}`,
		"missing engine":     `{"protocol":1}`,
	} {
		_, err := client(t, bodyOf(doc), nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
		cd, _ := code(t, err)
		assert.Equal(t, CodeMalformed, cd, name)
	}
}

func TestTheEngineGetsAnEmptyEnvironment(t *testing.T) {
	t.Setenv("CIC_SECRET_FOR_TEST", "leak")
	out := filepath.Join(t.TempDir(), "env.txt")
	body := `env > ` + out + "\n" + goodBody
	_, err := client(t, body, nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
	require.NoError(t, err)
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "CIC_SECRET_FOR_TEST")
	assert.NotContains(t, string(raw), "HOME=")
}

func TestTheStagedCopyIsRemoved(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	_, err := client(t, goodBody, nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
	require.NoError(t, err)
	left, err := filepath.Glob(filepath.Join(tmp, "cic-engine-*"))
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestErrorRendering(t *testing.T) {
	assert.Equal(t, "ENGINE_FAILED: x", (&Error{Code: CodeFailed, Detail: "x"}).Error())
	assert.Equal(t, "ENGINE_REJECTED_REQUEST (E_P): y", (&Error{Code: CodeRejected, EngineCode: "E_P", Detail: "y"}).Error())
	assert.Equal(t, 200+3, len(clip(strings.Repeat("a", 300))))
	assert.Equal(t, "short", clip("short"))
}

func TestLimitedBufferKeepsExactlyTheLimit(t *testing.T) {
	exceeded := 0
	l := &limitedBuffer{max: 5, onExceed: func() { exceeded++ }}
	n, err := l.Write([]byte("abc"))
	assert.Equal(t, 3, n)
	assert.NoError(t, err)
	l.Write([]byte("de")) // exactly full: not an overflow
	assert.Equal(t, 0, exceeded)
	assert.Equal(t, "abcde", l.buf.String())
	l.Write([]byte("f")) // the first byte over the limit
	assert.Equal(t, 1, exceeded)
	assert.Equal(t, "abcde", l.buf.String(), "nothing past the limit is kept")
	l.Write([]byte("gh"))
	assert.Equal(t, 1, exceeded, "the stop is requested once")
	p := &limitedBuffer{max: 4, onExceed: func() { exceeded++ }}
	n, _ = p.Write([]byte("abcdef")) // partially fits
	assert.Equal(t, 6, n, "the writer is told everything was taken: the process is being killed, not failed")
	assert.Equal(t, "abcd", p.buf.String())
}

func TestADescendantThatOutlivesAnExitedEngineIsKilled(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "orphan-survived")
	body := "(sleep 1.5; touch " + marker + ") >/dev/null 2>&1 &\n" + goodBody
	_, err := client(t, body, nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
	require.NoError(t, err)
	time.Sleep(2 * time.Second)
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "a background child outlived a normally exited engine")
}

func TestClipBoundary(t *testing.T) {
	assert.Equal(t, strings.Repeat("a", 200), clip(strings.Repeat("a", 200)))
	assert.Equal(t, strings.Repeat("a", 200)+"...", clip(strings.Repeat("a", 201)))
}
