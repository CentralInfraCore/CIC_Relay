package hostsign

import (
	"strings"

	"centralrelay/pkg/ledgerpos"
	"context"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// changingDoer answers a read after the state the marker counts has changed, as a ledger does while a slow read is in flight.
type changingDoer struct {
	inner *countingDoer
	state *atomic.Int64
}

func (d changingDoer) Do(req *http.Request) (*http.Response, error) {
	d.state.Add(1) // the state changes while the read is in flight
	return d.inner.Do(req)
}

// F-05 (independent review): the position the host records beside a read is the state of the host's ledger BEFORE the read. A change that
// happens while the read is in flight must show as after the position, not as part of it.
func TestThePositionRecordedBesideAReadIsTheOneBeforeTheReadNotAfterIt(t *testing.T) {
	var state atomic.Int64
	state.Store(7)
	r := newRig(t, func(c *Config) {
		c.Marker = &Marker{Header: ledgerpos.Header,
			Take: func(context.Context) (any, error) { return uint64(state.Load()), nil },
			Seal: func(_ context.Context, seq int, taken any) ([]byte, error) {
				return ledgerpos.Bytes(ledgerpos.Record{Seq: seq, LedgerSeq: taken.(uint64), LedgerHead: "sha256:" + strings.Repeat("a", 64)})
			}}
	})
	r.e.cfg.Doer = changingDoer{inner: r.dc, state: &state}
	resp, raw := r.do(t, baseReq())
	require.NotEmpty(t, resp.InteractionDigest, string(raw))
	var seen []string
	for _, it := range r.e.Log().Items() {
		if it.Header == ledgerpos.Header {
			rec, err := ledgerpos.Parse(it.Sealed)
			require.NoError(t, err)
			seen = append(seen, strconv.FormatUint(rec.LedgerSeq, 10))
		}
	}
	require.Len(t, seen, 1)
	assert.Equal(t, "7", seen[0], "the position is the one before the read (7), not the one the read ended on (8)")
}
