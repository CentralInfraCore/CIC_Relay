package enginecli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Cross-repository acceptance of PROTOCOL 2: the REAL evaluator built from the Engine repository at a commit that has protocol 2
// (scripts/engine_cross_repo_v2.sh), the Engine's own asymmetric verdict-pair fixtures, and a client that speaks protocol 2 only.
// These tests are deliberately not named TestTheRealEngine...: the protocol 1 gate pins an older Engine commit and must not run them.
func realEngineV2(t *testing.T) (*Client, string) {
	t.Helper()
	bin, fx := os.Getenv("CIC_ENGINE_BIN"), os.Getenv("CIC_ENGINE_ELEMID")
	if bin == "" || fx == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN and CIC_ENGINE_ELEMID are not set; run scripts/engine_cross_repo_v2.sh")
	}
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	c, err := New(Config{Path: bin, PinnedSHA256: pinOf(raw), ExpectedName: "cic-primitive-eval", Protocol: ProtocolV2, Profile: ProfilePoC,
		RequireSelfContained: true, Timeout: 20 * time.Second, MaxRequestBytes: 4 << 20, MaxResponseBytes: 4 << 20})
	require.NoError(t, err)
	return c, fx
}

// keyDecl is a declared key of a collection; the Engine reads member names case-exactly, so the tags are part of the wire contract.
type keyDecl struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type pairV2 struct {
	ID     string        `json:"id"`
	Keys   []keyDecl     `json:"keys"`
	Intent []interface{} `json:"intent"`
	Obs    []interface{} `json:"observed"`
	Paths  []string      `json:"protocol2_observation_paths"`
	Expect struct {
		Refusal *struct{ Code, Side string } `json:"refusal"`
		NotConf bool                         `json:"not_conformant"`
	} `json:"protocol2_expect"`
}

// held reports whether the observed list has the element field path names: the element whose key declaration spells the identity in
// the path, with a value for the field. Since the evaluator contract 0.3.0 an entry has to agree with the observed value, so a path
// the observed side does not hold is covered "absent", not "observed".
func (p pairV2) held(path string, observed []interface{}) bool {
	for _, e := range observed {
		m, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		var id []string
		for _, k := range p.Keys {
			v, isString := m[k.Name].(string)
			if !isString {
				id = nil
				break
			}
			id = append(id, k.Name+"="+strconv.Quote(v))
		}
		if id != nil && path == "$.tags[{"+strings.Join(id, ",")+"}].value" {
			_, has := m["value"]
			return has
		}
	}
	return false
}

func v2Request(p pairV2, intent, observed []interface{}) []byte {
	// the list has an entry of its own (contract 0.2.0: none means UNOBSERVED); the elements follow what the observed side holds
	obs := []map[string]string{{"path": "$.tags", "coverage": "observed"}}
	for _, path := range p.Paths {
		coverage := "observed"
		if !p.held(path, observed) {
			coverage = "absent"
		}
		obs = append(obs, map[string]string{"path": path, "coverage": coverage})
	}
	b, _ := json.Marshal(map[string]interface{}{
		"protocol": 2, "path_scheme": PathSchemeV2, "identity_scheme": IdentitySchemeV2, "profile": ProfilePoC,
		"intent": map[string]interface{}{"tags": intent}, "observed": map[string]interface{}{"tags": observed}, "observation": obs,
		"plan": map[string]interface{}{"scalars": []interface{}{}, "collections": []interface{}{map[string]interface{}{
			"path": "$.tags", "keys": p.Keys, "elements": []interface{}{map[string]string{"path": "$.value", "compare": "exact"}}}}},
	})
	return b
}

func rev(l []interface{}) []interface{} {
	out := make([]interface{}, len(l))
	for i := range l {
		out[len(l)-1-i] = l[i]
	}
	return out
}

func TestRealEngineV2TheAsymmetricPairsUnderBothOrders(t *testing.T) {
	c, fx := realEngineV2(t)
	raw, err := os.ReadFile(filepath.Join(fx, "verdict-pairs.json"))
	require.NoError(t, err)
	var pairs []pairV2
	require.NoError(t, json.Unmarshal(raw, &pairs))
	require.Len(t, pairs, 7)
	runs := 0
	for _, p := range pairs {
		for _, in := range [][]interface{}{p.Intent, rev(p.Intent)} {
			for _, ob := range [][]interface{}{p.Obs, rev(p.Obs)} {
				res, err := c.Evaluate(context.Background(), v2Request(p, in, ob))
				if p.Expect.Refusal != nil {
					var e *Error
					require.ErrorAs(t, err, &e, p.ID)
					assert.Equal(t, CodeRejected, e.Code, p.ID)
					assert.Equal(t, p.Expect.Refusal.Code, e.EngineCode, p.ID)
					assert.Equal(t, p.Expect.Refusal.Side, e.Side, p.ID)
				} else {
					require.NoError(t, err, p.ID)
					var v struct{ Object string }
					require.NoError(t, json.Unmarshal(res.Verdict, &v))
					assert.NotEqual(t, "CONFORMANT", v.Object, p.ID)
					assert.Equal(t, 2, res.Protocol)
				}
				runs++
			}
		}
	}
	assert.Equal(t, 28, runs)
}

func TestRealEngineV2AConformantKeyedListAndTheProfile(t *testing.T) {
	c, _ := realEngineV2(t)
	l := []interface{}{map[string]interface{}{"key": "env", "value": "prod"}, map[string]interface{}{"key": "owner", "value": "net"}}
	p := pairV2{Keys: []keyDecl{{"key", "string"}}, Paths: []string{`$.tags[{key="env"}].value`, `$.tags[{key="owner"}].value`}}
	res, err := c.Evaluate(context.Background(), v2Request(p, l, rev(l)))
	require.NoError(t, err)
	assert.Contains(t, string(res.Verdict), `"object":"CONFORMANT"`)
	assert.Contains(t, string(res.Verdict), `"verdict_schema_version":4`)
	// a number outside the profile is refused at the boundary, with the side
	big := []interface{}{map[string]interface{}{"key": "env", "value": "prod", "n": json.Number("9007199254740992")}}
	_, err = c.Evaluate(context.Background(), v2Request(p, big, l))
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, "E_NUMERIC_PROFILE", e.EngineCode)
	assert.Equal(t, "intent", e.Side)
}

func TestRealEngineV2TheLegacyProtocolIsRefusedBeforeTheEngineStarts(t *testing.T) {
	c, _ := realEngineV2(t)
	legacy := []byte(`{"protocol":1,"intent":{"a":1},"observed":{"a":1},"observation":[{"path":"/a","coverage":"observed"}],"plan":{"scalars":[{"path":"/a","compare":"exact"}],"collections":[]}}`)
	_, err := c.Evaluate(context.Background(), legacy)
	cd, _ := code(t, err)
	assert.Equal(t, CodeProtocol, cd)
	// and a protocol 2 client is not satisfied by an engine that would answer a protocol 2 request in the legacy way: the request is
	// protocol 2 and the engine answers protocol 2 or refuses; there is no path to a protocol 1 verdict
	var buf bytes.Buffer
	buf.WriteString(`{"protocol":2,"path_scheme":"engine-path/0","identity_scheme":"cic-elemid/1","profile":"cic-poc-numeric/1","intent":{},"observed":{},"observation":[],"plan":{"scalars":[],"collections":[]}}`)
	_, err = c.Evaluate(context.Background(), buf.Bytes())
	cd, _ = code(t, err)
	assert.Equal(t, CodeProtocol, cd, "the engine refuses a legacy path scheme under protocol 2 (E_PROTOCOL, exit 2)")
}

// Evaluator contract cic-eval/engine-process@2 is deterministic: the same evaluator bytes on the same request bytes give the same
// verdict bytes. Content identity must not depend on the run.
func TestRealEngineV2TheSameRequestGivesTheSameVerdictBytes(t *testing.T) {
	c, fx := realEngineV2(t)
	raw, err := os.ReadFile(filepath.Join(fx, "verdict-pairs.json"))
	require.NoError(t, err)
	var pairs []pairV2
	require.NoError(t, json.Unmarshal(raw, &pairs))
	compared := 0
	for _, p := range pairs {
		if p.Expect.Refusal != nil {
			continue
		}
		req := v2Request(p, p.Intent, p.Obs)
		first, err := c.Evaluate(context.Background(), req)
		require.NoError(t, err, p.ID)
		second, err := c.Evaluate(context.Background(), req)
		require.NoError(t, err, p.ID)
		assert.Equal(t, string(first.Verdict), string(second.Verdict), p.ID)
		assert.Equal(t, first.VerdictDigest, second.VerdictDigest, p.ID)
		compared++
	}
	require.Positive(t, compared, "no pair was compared: the test would prove nothing")
}
