package hostsign

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vectorCase struct {
	ID               string   `json:"id"`
	Records          []Record `json:"records"`
	ExpectDigest     string   `json:"expect_digest"`
	ExpectError      string   `json:"expect_error"`
	ExpectRecordB64s []string `json:"expect_record_bytes_b64"`
}

func loadVectors(t *testing.T) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/chain-and-interaction-vectors.json")
	require.NoError(t, err)
	var f struct {
		Cases []vectorCase `json:"interaction_cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	require.NotEmpty(t, f.Cases)
	return f.Cases
}

// AC-SS-09: the list digest on the shared (PROVISIONAL, test-key) vectors is identical to the
// reference value, record by record and as a list; a seq gap or a swap is rejected with the named error.
func TestInteractionVectors(t *testing.T) {
	for _, c := range loadVectors(t) {
		t.Run(c.ID, func(t *testing.T) {
			got, err := InteractionsDigest(c.Records)
			if c.ExpectError != "" {
				require.Error(t, err)
				assert.Equal(t, c.ExpectError, err.Error())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.ExpectDigest, got)
			for i, r := range c.Records {
				b, err := RecordBytes(r)
				require.NoError(t, err)
				assert.Equal(t, c.ExpectRecordB64s[i], base64.StdEncoding.EncodeToString(b), "record bytes %d", i)
			}
		})
	}
}

func TestInteractionsDigestRefusals(t *testing.T) {
	c := loadVectors(t)[0]
	r0, r1 := c.Records[0], c.Records[1]
	d, err := InteractionsDigest([]Record{r0, r1})
	require.NoError(t, err)

	// a denied record counts: dropping it changes the digest
	d1, err := InteractionsDigest([]Record{r0})
	require.NoError(t, err)
	assert.NotEqual(t, d, d1)

	bad := r0
	bad.Host = "a\nb"
	_, err = InteractionsDigest([]Record{bad})
	assert.ErrorIs(t, err, ErrBadValue)
	bad.Host = "hé"
	_, err = InteractionsDigest([]Record{bad})
	assert.ErrorIs(t, err, ErrBadValue)

	swapped := r1
	swapped.Seq = 0
	other := r0
	other.Seq = 1
	_, err = InteractionsDigest([]Record{swapped, other})
	assert.NoError(t, err, "seq values are what is checked, so a consistently renumbered list is a different list")
	_, err = InteractionsDigest([]Record{r1, r0})
	assert.ErrorIs(t, err, ErrSeqGapOrOrder)
}

// INT-08: a context-scoped log receives the record instead of the engine's own log, a denied call included, and its
// list starts at seq 0 independently of what the engine's own log already holds.
func TestScopedLogReceivesTheRecords(t *testing.T) {
	r := newRig(t, nil)
	raw, err := json.Marshal(baseReq())
	require.NoError(t, err)

	r.e.Handle(stepFor(context.Background(), raw), raw) // the engine's own log: seq 0
	require.Len(t, r.e.Log().Records(), 1)

	scoped := NewLog()
	ctx := WithLog(context.Background(), scoped)
	got, ok := LogFrom(ctx)
	require.True(t, ok)
	assert.Same(t, scoped, got)
	_, ok = LogFrom(context.Background())
	assert.False(t, ok)

	r.e.Handle(stepFor(ctx, raw), raw)
	denied := baseReq()
	sub(denied, "request")["host"] = "evil.example.com"
	rawDenied, _ := json.Marshal(denied)
	r.e.Handle(stepFor(ctx, rawDenied), rawDenied)

	recs := scoped.Records()
	require.Len(t, recs, 2, "the allowed and the denied call, both recorded")
	assert.Equal(t, 0, recs[0].Seq)
	assert.Equal(t, 1, recs[1].Seq)
	assert.Equal(t, "denied", recs[1].Decision)
	assert.Len(t, r.e.Log().Records(), 1, "the engine's own log is untouched by the scoped calls")
	_, err = InteractionsDigest(recs)
	assert.NoError(t, err, "the scoped list is a valid contiguous list")
}

func TestANilScopedLogFallsBackToTheEngineLog(t *testing.T) {
	r := newRig(t, nil)
	raw, _ := json.Marshal(baseReq())
	var nilLog *Log
	ctx := WithLog(context.Background(), nilLog)
	_, ok := LogFrom(ctx)
	assert.False(t, ok)
	r.e.Handle(stepFor(ctx, raw), raw)
	assert.Len(t, r.e.Log().Records(), 1)
}

// the realization context is enforced at the host boundary: before signing, with a denied record, whatever the policy allows
func TestRealizationContextIsEnforcedAtTheHostBoundary(t *testing.T) {
	rz := &Realization{Digest: "sha256:" + strings.Repeat("9", 64), Host: testHost, BasePath: "/20160918"}
	req := func(mut func(r map[string]any)) map[string]any {
		r := baseReq()
		if mut != nil {
			mut(r)
		}
		return r
	}
	// positive control: the context's host and base path
	r := newRig(t, func(c *Config) { c.Realization = rz })
	resp, _ := r.do(t, req(nil))
	assert.Equal(t, "completed", resp.Outcome)
	assert.Equal(t, 1, r.dc.calls)

	for name, c := range map[string]struct {
		mut  func(map[string]any)
		code string
		rz   *Realization
	}{
		"another host":      {func(m map[string]any) { sub(m, "request")["host"] = "iaas.eu-amsterdam-1.oraclecloud.com" }, CodeRealizationMismatch, rz},
		"another base path": {func(m map[string]any) { sub(m, "request")["path"] = "/20180115/vcns/" + resA }, CodeRealizationMismatch, rz},
		"base path as a prefix of a longer segment": {func(m map[string]any) { sub(m, "request")["path"] = "/20160918x/vcns/" + resA }, CodeRealizationMismatch, rz},
		"dot segments":                        {func(m map[string]any) { sub(m, "request")["path"] = "/20160918/../20180115/vcns/" + resA }, CodeRealizationMismatch, rz},
		"percent-encoding":                    {func(m map[string]any) { sub(m, "request")["path"] = "/20160918/%2e%2e/x" }, CodeRealizationMismatch, rz},
		"doubled slash":                       {func(m map[string]any) { sub(m, "request")["path"] = "/20160918//vcns/" + resA }, CodeRealizationMismatch, rz},
		"no context configured (fail closed)": {nil, CodeRealizationRequired, &Realization{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(cfg *Config) { cfg.Realization = c.rz })
			resp, _ := r.do(t, req(c.mut))
			assert.Equal(t, "denied", resp.Outcome)
			require.NotNil(t, resp.Denial)
			assert.Equal(t, c.code, resp.Denial.Code)
			r.assertNothingLeft(t)
			recs := r.e.Log().Records()
			require.Len(t, recs, 1, "the denial is itself a host-interaction record")
			assert.Equal(t, "denied", recs[0].Decision)
			require.NotNil(t, recs[0].Code)
			assert.Equal(t, c.code, *recs[0].Code)
		})
	}

	// a base path ending in a slash and the exact base path itself
	assert.Equal(t, "", (&Realization{Host: "h.example.com", BasePath: "/v1/"}).realizationDenial("h.example.com", "/v1/x"))
	assert.Equal(t, "", (&Realization{Host: "h.example.com", BasePath: "/v1"}).realizationDenial("h.example.com", "/v1"))
	assert.Equal(t, CodeRealizationMismatch, (&Realization{Host: "h.example.com", BasePath: "/v1"}).realizationDenial("h.example.com", "/v2"))
	var none *Realization
	assert.Equal(t, "", none.realizationDenial("anything", "/any"), "nil: not enforced (library default)")
}

// A log that continues the numbering of an earlier life numbers its records above it, and says so in the interaction id.
func TestALogContinuesTheNumberingOfAnEarlierLife(t *testing.T) {
	l := NewLogFrom(7)
	r, _, err := l.Append(Record{Decision: "allowed", Method: "GET"})
	require.NoError(t, err)
	assert.Equal(t, 7, r.Seq)
	assert.Equal(t, "i-0008", r.InteractionID)
	r, _, err = l.Append(Record{Decision: "allowed", Method: "GET"})
	require.NoError(t, err)
	assert.Equal(t, 8, r.Seq)
	neg, _, nerr := NewLogFrom(-3).Append(Record{Decision: "allowed", Method: "GET"})
	require.NoError(t, nerr)
	assert.Equal(t, 0, neg.Seq, "a negative base is no base")
}
