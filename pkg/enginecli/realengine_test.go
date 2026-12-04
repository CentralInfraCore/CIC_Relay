package enginecli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cross-repository acceptance: the REAL evaluator binary built from the Engine repository (scripts/engine_cross_repo.sh builds
// it at a pinned commit and sets the two variables). Without them this test is skipped LOUDLY; the script fails if it was skipped.
func realEngine(t *testing.T) (*Client, string) {
	t.Helper()
	bin, corpus := os.Getenv("CIC_ENGINE_BIN"), os.Getenv("CIC_ENGINE_CORPUS")
	if bin == "" || corpus == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN and CIC_ENGINE_CORPUS are not set; run scripts/engine_cross_repo.sh")
	}
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	c, err := New(Config{Path: bin, PinnedSHA256: pinOf(raw), ExpectedName: "cic-primitive-eval", Protocol: ProtocolLegacy, AllowLegacy: true, Timeout: 20 * time.Second, MaxRequestBytes: 4 << 20, MaxResponseBytes: 4 << 20})
	require.NoError(t, err)
	return c, corpus
}

func TestTheRealEngineGivesThePinnedVerdictOfEveryDifferentialVector(t *testing.T) {
	c, corpus := realEngine(t)
	entries, err := os.ReadDir(corpus)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	checked := 0
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(corpus, n, "input.json"))
		require.NoError(t, err)
		var in map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &in))
		if _, tampered := in["tamper"]; tampered {
			continue
		}
		in["protocol"] = json.RawMessage("1")
		req, err := json.Marshal(in)
		require.NoError(t, err)
		expRaw, err := os.ReadFile(filepath.Join(corpus, n, "expected.json"))
		require.NoError(t, err)
		var exp struct {
			Canonical string `json:"canonical"`
		}
		require.NoError(t, json.Unmarshal(expRaw, &exp))
		res, err := c.Evaluate(context.Background(), req)
		require.NoError(t, err, n)
		assert.Equal(t, exp.Canonical, string(res.Verdict), n)
		assert.Equal(t, pinOf(req), res.RequestDigest, n)
		assert.Equal(t, "cic-primitive-eval", res.Engine.Name)
		checked++
	}
	assert.GreaterOrEqual(t, checked, 16, "an empty or short corpus trivially passes")
}

func TestTheRealEngineRefusalsReachTheClientWithTheirCodes(t *testing.T) {
	c, _ := realEngine(t)
	for name, tc := range map[string]struct{ req, code, eng string }{
		"malformed plan": {`{"protocol":1,"intent":{"a":1},"observed":{"a":1},"observation":[{"path":"/a","coverage":"observed"}],"plan":{"scalars":[{"path":"/a","compare":"bogus"}],"collections":[]}}`, CodeRejected, "E_PLAN_INVALID"},
		"unknown field":  {`{"protocol":1,"extra":1}`, CodeRejected, "E_REQUEST_INVALID"},
		"other protocol": {`{"protocol":2,"intent":{},"observed":{}}`, CodeProtocol, ""},
		"not json (refused by the client, before the engine starts)": {`nope`, CodeProtocol, ""},
		"missing observed": {`{"protocol":1,"intent":{}}`, CodeRejected, "E_REQUEST_INVALID"},
	} {
		_, err := c.Evaluate(context.Background(), []byte(tc.req))
		cd, eng := code(t, err)
		assert.Equal(t, tc.code, cd, name)
		assert.Equal(t, tc.eng, eng, name)
	}
}

// two different integers beyond 2^53 must not be reported as equal (the evaluator once rounded numbers through float64)
func TestTheRealEngineDoesNotConflateLargeIntegers(t *testing.T) {
	c, _ := realEngine(t)
	req := `{"protocol":1,"intent":{"a":9007199254740992},"observed":{"a":9007199254740993},"observation":[{"path":"/a","coverage":"observed"}],"plan":{"scalars":[{"path":"/a","compare":"exact"}],"collections":[]}}`
	res, err := c.Evaluate(context.Background(), []byte(req))
	require.NoError(t, err)
	var v struct {
		Fields map[string]string `json:"fields"`
	}
	require.NoError(t, json.Unmarshal(res.Verdict, &v))
	assert.Equal(t, "DRIFT", v.Fields["/a"])
}
