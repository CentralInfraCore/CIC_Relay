package enginecli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Protocol admission: the client speaks exactly one protocol, never falls back and never accepts a downgrade.

const v2Verdict = `{"verdict_schema_version":4,"path_scheme":"cic-path/1","object":"CONFORMANT"}`

// v2Body is a compliant protocol 2 engine; mut rewrites the pieces a test wants to break.
func v2Body(proto, pathScheme, idScheme, profile, verdict string) string {
	return `req=$(cat); d=$(printf %s "$req" | sha256sum | cut -d' ' -f1); verdict='` + verdict + `'
vd=$(printf %s "$verdict" | sha256sum | cut -d' ' -f1)
printf '{"protocol":` + proto + `,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"request_digest":"sha256:%s","path_scheme":"` + pathScheme + `","identity_scheme":"` + idScheme + `","profile":"` + profile + `","verdict":%s,"verdict_digest":"sha256:%s"}\n' "$d" "$verdict" "$vd"`
}

func clientV2(t *testing.T, body string, mut func(*Config)) *Client {
	t.Helper()
	return client(t, body, func(c *Config) {
		c.Protocol, c.AllowLegacy, c.Profile = ProtocolV2, false, ProfilePoC
		if mut != nil {
			mut(c)
		}
	})
}

const v2Req = `{"protocol":2}`

func TestAProtocol2AnswerIsAccepted(t *testing.T) {
	res, err := clientV2(t, v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", v2Verdict), nil).Evaluate(context.Background(), []byte(v2Req))
	require.NoError(t, err)
	assert.Equal(t, 2, res.Protocol)
	assert.Equal(t, v2Verdict, string(res.Verdict))
}

func TestTheProtocolIsNamedAndTheLegacyIsNotThePoC(t *testing.T) {
	base := Config{Path: "/x", PinnedSHA256: "sha256:" + string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000", Timeout: time.Second, MaxRequestBytes: 1, MaxResponseBytes: 1}
	for name, mut := range map[string]func(*Config){
		"no protocol named":               func(c *Config) {},
		"protocol 3":                      func(c *Config) { c.Protocol = 3 },
		"legacy without AllowLegacy":      func(c *Config) { c.Protocol = ProtocolLegacy },
		"protocol 2 without the profile":  func(c *Config) { c.Protocol = ProtocolV2 },
		"protocol 2 with another profile": func(c *Config) { c.Protocol, c.Profile = ProtocolV2, "cic-poc-numeric/2" },
	} {
		c := base
		mut(&c)
		_, err := New(c)
		cd, _ := code(t, err)
		assert.Equal(t, CodeConfig, cd, name)
	}
	c := base
	c.Protocol, c.Profile = ProtocolV2, ProfilePoC
	_, err := New(c)
	assert.NoError(t, err)
}

func TestARequestOfAnotherProtocolNeverStartsTheEngine(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	body := "touch " + marker + "\n" + v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", v2Verdict)
	c := clientV2(t, body, nil)
	for _, req := range []string{`{"protocol":1}`, `{"protocol":3}`, `{}`, `nope`} {
		_, err := c.Evaluate(context.Background(), []byte(req))
		cd, _ := code(t, err)
		assert.Equal(t, CodeProtocol, cd, req)
	}
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "the engine was started for a request of another protocol")
}

func TestNoDowngradeAndNoUpgrade(t *testing.T) {
	// a protocol 2 client, an engine that answers in protocol 1
	_, err := clientV2(t, goodBody, nil).Evaluate(context.Background(), []byte(v2Req))
	cd, _ := code(t, err)
	assert.Equal(t, CodeProtocol, cd, "downgrade")
	// a protocol 1 client, an engine that answers in protocol 2
	_, err = client(t, v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", v2Verdict), nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ = code(t, err)
	assert.Contains(t, []string{CodeProtocol, CodeMalformed}, cd, "upgrade")
}

func TestAProtocol2AnswerMustEchoTheSchemesAndTheVerdictMustBeV2(t *testing.T) {
	cases := map[string]string{
		"legacy path scheme":          v2Body("2", "engine-path/0", "cic-elemid/1", "cic-poc-numeric/1", v2Verdict),
		"legacy identity scheme":      v2Body("2", "cic-path/1", "engine-elemkey/0", "cic-poc-numeric/1", v2Verdict),
		"another profile":             v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/2", v2Verdict),
		"a version 1 verdict":         v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", `{"verdict_schema_version":1,"object":"CONFORMANT"}`),
		"a superseded verdict":        v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", `{"verdict_schema_version":2,"path_scheme":"cic-path/1","object":"CONFORMANT"}`),
		"a later verdict":             v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", `{"verdict_schema_version":5,"path_scheme":"cic-path/1","object":"CONFORMANT"}`),
		"a verdict without scheme":    v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", `{"verdict_schema_version":4,"object":"CONFORMANT"}`),
		"a verdict of another scheme": v2Body("2", "cic-path/1", "cic-elemid/1", "cic-poc-numeric/1", `{"verdict_schema_version":4,"path_scheme":"engine-path/0","object":"CONFORMANT"}`),
	}
	for name, body := range cases {
		_, err := clientV2(t, body, nil).Evaluate(context.Background(), []byte(v2Req))
		cd, _ := code(t, err)
		assert.Equal(t, CodeProtocol, cd, name)
	}
}

func TestTheSideOfAnIdentityRefusalReachesTheCaller(t *testing.T) {
	body := `printf '{"protocol":2,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"request_digest":"sha256:00","path_scheme":"cic-path/1","identity_scheme":"cic-elemid/1","profile":"cic-poc-numeric/1","error":{"code":"PATH_DUPLICATE_IDENTITY","message":"two","side":"observed"}}\n'` + "\nexit 3"
	_, err := clientV2(t, body, nil).Evaluate(context.Background(), []byte(v2Req))
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, CodeRejected, e.Code)
	assert.Equal(t, "PATH_DUPLICATE_IDENTITY", e.EngineCode)
	assert.Equal(t, "observed", e.Side)
}

func TestAProtocol1AnswerMayNotCarryProtocol2Members(t *testing.T) {
	body := `printf '{"protocol":1,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"path_scheme":"cic-path/1"}\n'`
	_, err := client(t, body, nil).Evaluate(context.Background(), []byte(`{"protocol":1}`))
	cd, _ := code(t, err)
	assert.Equal(t, CodeMalformed, cd)
}

// v2Raw is a protocol 2 engine whose answer members the test spells out, so that any single binding of the answer can be broken alone;
// $d is the digest of the request actually received and $vd the digest of the verdict delivered, both expanded by the shell by name.
func v2Raw(member func(key string) string) string {
	return `req=$(cat); d=$(printf %s "$req" | sha256sum | cut -d' ' -f1); verdict='` + v2Verdict + `'
vd=$(printf %s "$verdict" | sha256sum | cut -d' ' -f1)
cat <<EOF
{` + member("protocol") + member("engine") + member("request_digest") + member("path_scheme") + member("identity_scheme") + member("profile") +
		`"verdict":$verdict,` + member("verdict_digest") + `}
EOF`
}

// Every binding of a protocol 2 answer is checked, one at a time: an answer bound to another request, a verdict digest that does not cover
// the verdict, an answer with a mandatory member removed, and an answer of another engine. Each is refused without a verdict (the protocol 1
// client has the same checks in TestEveryBindingOfTheAnswerIsChecked; this is the protocol 2 peer).
func TestEveryBindingOfAProtocol2AnswerIsChecked(t *testing.T) {
	zero := "sha256:" + strings.Repeat("0", 64)
	full := map[string]string{
		"protocol":        `"protocol":2,`,
		"engine":          `"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},`,
		"request_digest":  `"request_digest":"sha256:$d",`,
		"path_scheme":     `"path_scheme":"cic-path/1",`,
		"identity_scheme": `"identity_scheme":"cic-elemid/1",`,
		"profile":         `"profile":"cic-poc-numeric/1",`,
		"verdict_digest":  `"verdict_digest":"sha256:$vd"`,
	}
	with := func(over map[string]string, drop string) string {
		return v2Raw(func(k string) string {
			if k == drop {
				return ""
			}
			if v, ok := over[k]; ok {
				return v
			}
			return full[k]
		})
	}
	cases := map[string]struct {
		body  string
		codes []string
	}{
		"an answer bound to another request":               {with(map[string]string{"request_digest": `"request_digest":"` + zero + `",`}, ""), []string{CodeDigestMismatch}},
		"a verdict digest that does not cover the verdict": {with(map[string]string{"verdict_digest": `"verdict_digest":"` + zero + `"`}, ""), []string{CodeDigestMismatch}},
		"another engine name":                              {with(map[string]string{"engine": `"engine":{"name":"something-else","version":"0.1.0","source":"x"},`}, ""), []string{CodeIdentity}},
		"a missing path_scheme":                            {with(nil, "path_scheme"), []string{CodeProtocol, CodeMalformed}},
		"a missing identity_scheme":                        {with(nil, "identity_scheme"), []string{CodeProtocol, CodeMalformed}},
		"a missing profile":                                {with(nil, "profile"), []string{CodeProtocol, CodeMalformed}},
	}
	for name, c := range cases {
		res, err := clientV2(t, c.body, nil).Evaluate(context.Background(), []byte(v2Req))
		require.Error(t, err, name)
		assert.Nil(t, res, name)
		cd, _ := code(t, err)
		assert.Contains(t, c.codes, cd, name)
	}
	// the control: the same builder with nothing broken is accepted, so a refusal above is the broken binding and not the builder
	res, err := clientV2(t, with(nil, ""), nil).Evaluate(context.Background(), []byte(v2Req))
	require.NoError(t, err)
	assert.NotNil(t, res)
}

// a recorded answer is held to the same contract as a run: nothing of an earlier or later version is accepted
func TestARecordedAnswerNeedsTheCurrentVerdictContract(t *testing.T) {
	request := []byte(v2Req)
	for version, readable := range map[int]bool{1: false, 2: false, 3: false, 4: true, 5: false} {
		verdict := fmt.Sprintf(`{"verdict_schema_version":%d,"path_scheme":"cic-path/1","object":"CONFORMANT"}`, version)
		response := fmt.Sprintf(`{"protocol":2,"engine":{"name":"cic-primitive-eval","version":"0.1.0","source":"x"},"request_digest":%q,"path_scheme":"cic-path/1","identity_scheme":"cic-elemid/1","profile":"cic-poc-numeric/1","verdict":%s,"verdict_digest":%q}`,
			digest(request), verdict, digest([]byte(verdict)))
		_, err := AcceptResponse(request, []byte(response))
		assert.Equal(t, readable, err == nil, "version %d: %v", version, err)
	}
}
