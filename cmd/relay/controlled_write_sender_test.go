package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realization"
)

const cwHost = "iaas.eu-frankfurt-1.oraclecloud.com"

// cwDoer is the substituted provider transport: it answers like a provider (or fails like a network) and keeps what it was asked. It
// never leaves the process.
type cwDoer struct {
	mu     sync.Mutex
	err    error
	seen   []*http.Request
	bodies []string
}

func (d *cwDoer) Do(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	d.seen, d.bodies = append(d.seen, r), append(d.bodies, string(b))
	if d.err != nil {
		return nil, d.err
	}
	return &http.Response{StatusCode: 201, Header: http.Header{"Etag": {"etag-c"}, "Opc-Request-Id": {"opc-c"}, "Date": {"Sat, 12 Dec 2026 10:30:00 GMT"}},
		Body: io.NopCloser(strings.NewReader(`{}`))}, nil
}

type cwSigner struct{ calls int }

func (s *cwSigner) Sign(context.Context, []byte) (string, error) { s.calls++; return "c2ln", nil }

// useTheEngine replaces the test sender by the operator-configured production path: the send policy file, the key handle, the admitted
// realization context and the relay's engine, over the substituted transport. started reports the start-up error.
func (x *cwCreate) useTheEngine(d *cwDoer, sg *cwSigner, keyRef string, withRealization bool) error {
	t := x.t
	pol := hostsign.Policy{
		Hosts: []string{cwHost},
		Operations: map[string]hostsign.OperationPolicy{
			"create-synthetic": {Methods: []string{"POST"}, PathTemplate: "/synthetic/things", Collection: true},
		},
		Bindings:                map[string]string{cwName: cwBind},
		ResponseHeaderAllowlist: []string{"date", "etag", "opc-request-id"},
		Limits:                  hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096},
		RecordVersion:           hostsign.RecordFormHeaders, RecordWriteLink: true, RecordResponseHeaders: []string{"opc-next-page"},
	}
	x.write("hostsign.json", synthetic.Bytes(t, pol))
	t.Setenv("CIC_HOSTSIGN_POLICY", filepath.Join(x.dir, "hostsign.json"))
	t.Setenv("CIC_OCI_SIGN_KEY_ID", "ten/usr/fp")
	t.Setenv(controlledWriteKeyRefEnv, keyRef)
	prevDoer, prevResolve, prevReal := controlledWriteDoer, controlledWriteKeyResolver, admittedRealization
	t.Cleanup(func() {
		controlledWriteDoer, controlledWriteKeyResolver, admittedRealization = prevDoer, prevResolve, prevReal
	})
	controlledWriteDoer = d
	controlledWriteKeyResolver = func(string) (signer, error) { return sg, nil }
	admittedRealization = nil
	if withRealization {
		raw := synthetic.Bytes(t, map[string]any{"kind": "CICRealizationContext", "version": 1, "context_id": "ctx-1", "provider": "oci", "region": "eu-frankfurt-1",
			"host": cwHost, "base_path": "/synthetic", "scope_id": cwScope})
		a, err := realization.Admit(raw, realization.Digest(raw))
		require.NoError(t, err)
		admittedRealization = a
	}
	closeControlledWrite()
	controlledWriteSender = nil
	err := loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now })
	x.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	x.mux = newMux(x.srv)
	return err
}

func TestACreateReachesTheProviderOnlyThroughTheEngine(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, d.seen, 1, "one request reached the transport")
	got := d.seen[0]
	assert.Equal(t, "POST", got.Method)
	assert.Equal(t, cwHost, got.URL.Host)
	assert.Equal(t, "/synthetic/things", got.URL.Path)
	assert.NotEmpty(t, got.Header.Get("Authorization"), "the host signed it")
	assert.Equal(t, string(x.body), d.bodies[0], "the bytes the controller derived")
	assert.Equal(t, 1, sg.calls)
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.NotEmpty(t, f.InteractionDigest, "the package names the host's own record of the send")
	assert.Equal(t, 201, f.Status)
	// a second use of the consumed Approval reaches nothing
	code, _ = x.create()
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, d.seen, 1)
}

func TestALostAnswerIsUncertainAndNothingIsRepeated(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{err: io.ErrUnexpectedEOF}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	code, body := x.create()
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	require.Len(t, d.seen, 1)
	st, _ := controlledWriteLedger.State(body["record"].(map[string]any)["approval_digest"].(string))
	assert.Equal(t, approvalledger.StateUncertain, st)
	code, _ = x.create()
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, d.seen, 1, "an uncertain write is never sent again by the same Approval")
}

func TestWithoutASendPolicyNothingIsReservedOrSent(t *testing.T) {
	x := newCWCreate(t, false)
	d := &cwDoer{}
	controlledWriteDoer = d
	t.Cleanup(func() { controlledWriteDoer = nil })
	t.Setenv("CIC_HOSTSIGN_POLICY", "")
	closeControlledWrite()
	controlledWriteSender = nil
	require.NoError(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }))
	x.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	x.mux = newMux(x.srv)
	x.documents(cwName)
	code, body := x.create()
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, controlledwrite.CodeSenderUnavailable, errCode(body))
	assert.Empty(t, d.seen)
}

func TestAHalfConfiguredSendStopsTheStartUp(t *testing.T) {
	for name, c := range map[string]struct {
		ref  string
		real bool
		want string
	}{
		"no key handle":  {"", true, controlledWriteKeyRefEnv},
		"no realization": {"oci/controlled-write", false, "realization context"},
	} {
		x := newCWCreate(t, false)
		err := x.useTheEngine(&cwDoer{}, &cwSigner{}, c.ref, c.real)
		require.Error(t, err, name)
		assert.ErrorContains(t, err, c.want, name)
	}
	// no signing key at all
	x := newCWCreate(t, false)
	require.NoError(t, x.useTheEngine(&cwDoer{}, &cwSigner{}, "oci/controlled-write", true))
	controlledWriteKeyResolver = nil
	t.Setenv("CIC_OCI_SIGN_MOUNT", "")
	closeControlledWrite()
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }), "signing key")
}

func TestTheEgressOfTheControlledWriteIsTheRealizationsAlone(t *testing.T) {
	ok := func(host string, port int, path string) bool {
		return controlledWriteEgress(cwHost, "/20160918", host, port, path)
	}
	assert.True(t, ok(cwHost, 443, "/20160918/vcns"))
	assert.True(t, ok(cwHost, 443, "/20160918"))
	assert.False(t, ok("other.example.com", 443, "/20160918/vcns"), "another host")
	assert.False(t, ok(cwHost, 8443, "/20160918/vcns"), "another port")
	assert.False(t, ok(cwHost, 443, "/20160919/vcns"), "another base path")
	assert.False(t, ok(cwHost, 443, "/20160918x/vcns"), "a prefix that is not a path segment")
}
