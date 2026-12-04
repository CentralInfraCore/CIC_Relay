package enginecli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Cross-repository acceptance of the CONSUMER BOUNDARY of protocol 2: every answer below originates from the REAL evaluator binary; a
// test-only interceptor (a shell wrapper that exists only in a test's temporary directory) rewrites exactly one member of that real answer,
// and the client must refuse it. Nothing is injected into the Engine or into the client: the production code has no fault mechanism.
//
// The unchanged real answer is the positive control, the real answer of ANOTHER request is the replay control. Each mutation is also
// measured: the wrapper's output must differ from the real answer, otherwise the case would pass without testing anything.

func realEngineBin(t *testing.T) string {
	t.Helper()
	bin, fx := os.Getenv("CIC_ENGINE_BIN"), os.Getenv("CIC_ENGINE_ELEMID")
	if bin == "" || fx == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN and CIC_ENGINE_ELEMID are not set; run scripts/engine_cross_repo_v2.sh")
	}
	return bin
}

// runDirect runs an executable once with the request on its standard input, outside the client, and returns what it wrote.
func runDirect(t *testing.T, path string, request []byte) []byte {
	t.Helper()
	cmd := exec.Command(path)
	cmd.Stdin = bytes.NewReader(request)
	var out bytes.Buffer
	cmd.Stdout = &out
	// exit codes 0 and 3 are both legitimate engine answers; anything else is an infrastructure failure
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		require.ErrorAs(t, err, &ee)
		require.Equal(t, 3, ee.ExitCode())
	}
	return out.Bytes()
}

// clientFor builds a protocol 2 client for an arbitrary executable, pinned by the digest of its bytes.
func clientFor(t *testing.T, path string) *Client {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	c, err := New(Config{Path: path, PinnedSHA256: pinOf(raw), ExpectedName: "cic-primitive-eval", Protocol: ProtocolV2, Profile: ProfilePoC,
		Timeout: 20 * time.Second, MaxRequestBytes: 4 << 20, MaxResponseBytes: 4 << 20})
	require.NoError(t, err)
	return c
}

// interceptor writes a wrapper that runs the real engine and rewrites its answer with one sed expression (empty: pass it through).
func interceptor(t *testing.T, realBin, sedExpr string) string {
	t.Helper()
	body := "out=$('" + realBin + "'); rc=$?\n"
	if sedExpr == "" {
		body += `printf '%s\n' "$out"`
	} else {
		body += `printf '%s\n' "$out" | sed -E '` + sedExpr + `'`
	}
	body += "\nexit $rc"
	p, _ := script(t, body)
	return p
}

// replayer writes a wrapper that ignores the request and answers with a recorded real answer.
func replayer(t *testing.T, recorded []byte, exit int) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "recorded")
	require.NoError(t, os.WriteFile(f, recorded, 0o600))
	body := "cat >/dev/null\ncat '" + f + "'\nexit " + string(rune('0'+exit))
	p, _ := script(t, body)
	return p
}

func bindingRequest(env, owner string) []byte {
	l := []interface{}{map[string]interface{}{"key": "env", "value": env}, map[string]interface{}{"key": "owner", "value": owner}}
	p := pairV2{Keys: []keyDecl{{"key", "string"}}, Paths: []string{`$.tags[{key="env"}].value`, `$.tags[{key="owner"}].value`}}
	return v2Request(p, l, rev(l))
}

func TestRealEngineV2ResponseBinding(t *testing.T) {
	bin := realEngineBin(t)
	req := bindingRequest("prod", "net")
	genuine := runDirect(t, bin, req)
	require.Contains(t, string(genuine), `"object":"CONFORMANT"`, "the control request must be answered by a real CONFORMANT verdict")

	t.Run("positive control: the unchanged real answer is accepted", func(t *testing.T) {
		w := interceptor(t, bin, "")
		require.Equal(t, genuine, runDirect(t, w, req), "the pass-through wrapper must reproduce the real answer byte for byte")
		res, err := clientFor(t, w).Evaluate(context.Background(), req)
		require.NoError(t, err)
		assert.Equal(t, 2, res.Protocol)
		assert.Contains(t, string(res.Verdict), `"object":"CONFORMANT"`)
	})

	t.Run("replay control: the real answer of another request is refused", func(t *testing.T) {
		other := runDirect(t, bin, bindingRequest("stage", "net"))
		require.Contains(t, string(other), `"object":"CONFORMANT"`)
		require.NotEqual(t, genuine, other)
		_, err := clientFor(t, replayer(t, other, 0)).Evaluate(context.Background(), req)
		cd, _ := code(t, err)
		assert.Equal(t, CodeDigestMismatch, cd)
	})

	// what each case rewrites, and the refusal the client must give; sed -E with | as the delimiter
	cases := []struct{ name, sed, want string }{
		{"request_digest", `s|"request_digest":"sha256:[0-9a-f]+"|"request_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"|`, CodeDigestMismatch},
		{"verdict_digest", `s|"verdict_digest":"sha256:[0-9a-f]+"|"verdict_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"|`, CodeDigestMismatch},
		{"verdict content", `s|"object":"CONFORMANT"|"object":"DRIFT"|`, CodeDigestMismatch},
		{"verdict numeric profile (digest-covered member)", `s|"numeric_profile":"cic-poc-numeric/1"|"numeric_profile":"cic-poc-numeric/2"|`, CodeDigestMismatch},
		{"verdict identity scheme (digest-covered member)", `s|("identity_scheme":")cic-elemid/1(","numeric_profile")|\1engine-elemkey/0\2|`, CodeDigestMismatch},
		{"envelope path scheme", `s|"path_scheme":"cic-path/1"|"path_scheme":"engine-path/0"|`, CodeProtocol},
		{"envelope identity scheme", `s|"identity_scheme":"cic-elemid/1"|"identity_scheme":"engine-elemkey/0"|`, CodeProtocol},
		{"envelope numeric profile", `s|"profile":"cic-poc-numeric/1"|"profile":"cic-poc-numeric/2"|`, CodeProtocol},
		{"verdict path scheme", `s|("observation_digest":"sha256:[0-9a-f]+","path_scheme":")cic-path/1|\1engine-path/0|`, CodeProtocol},
		{"verdict schema version", `s|"verdict_schema_version":2|"verdict_schema_version":1|`, CodeProtocol},
	}
	for _, c := range cases {
		t.Run("refused: modified "+c.name, func(t *testing.T) {
			w := interceptor(t, bin, c.sed)
			assert.NotEqual(t, genuine, runDirect(t, w, req), "the interceptor changed nothing: the case would test nothing")
			_, err := clientFor(t, w).Evaluate(context.Background(), req)
			require.Error(t, err)
			cd, _ := code(t, err)
			assert.Equal(t, c.want, cd)
		})
	}

	t.Run("refused: protocol downgrade of the real answer", func(t *testing.T) {
		w := interceptor(t, bin, `s|^\{"protocol":2|{"protocol":1|`)
		assert.NotEqual(t, genuine, runDirect(t, w, req))
		_, err := clientFor(t, w).Evaluate(context.Background(), req)
		require.Error(t, err)
		cd, _ := code(t, err)
		// the answer is refused either as the wrong protocol or, because protocol 1 has another shape, as malformed: never as a verdict
		assert.Contains(t, []string{CodeProtocol, CodeMalformed}, cd)
	})
}
