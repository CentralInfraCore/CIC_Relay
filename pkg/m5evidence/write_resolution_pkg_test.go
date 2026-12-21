package m5evidence_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// wrCreate is a create that went UNCERTAIN, the resolution that established its provider's answer from the host's own record of the
// request, and the package the writer made of them (as files), with the policy that pins the request.
type wrCreate struct {
	x     *world
	pkg   pkgwriter.WriteResolutionPackage
	m     pkgwriter.Material
	files map[string][]byte
	pol   m5evidence.Policy
}

func newWrCreate(t *testing.T) *wrCreate {
	t.Helper()
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ad, dd := out.Record.ApprovalDigest, out.Record.DecisionDigest
	bd, q, hd, status := hexOf(x.body), hexOf([]byte("")), hexOf([]byte("hdr")), 400
	rec := hostsign.Record{InteractionID: "i-write", Seq: 1, Decision: "allowed", Method: "POST", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		RequestBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "create-synthetic", ResourceID: "r", BindingDigest: e2eBind, ApprovalDigest: &ad, DecisionDigest: &dd}}
	digest, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	rr := js(t, rec)
	ev, err := resolutionjudge.AssembleWriteRequest(rec)
	require.NoError(t, err)

	// a controller that decides an uncertain create as NOT_EFFECTED from the host's record of the request
	ct := controlledwrite.CreateTarget{Operation: "create-synthetic", Method: "POST", Path: "/synthetic/things", BindingDigest: e2eBind,
		Scopes: []string{e2eScope}, ScopePath: "opts.scope", NamePath: "opts.name", CorrelationPath: "opts.marker"}
	judge := resolutionjudge.WriteRequestJudge{Creates: true, Operation: ct.Operation, BindingDigest: ct.BindingDigest, Method: "POST", Path: ct.Path,
		AcceptedStatuses: []int{201}, RefusedStatuses: []int{400}, Known: func(d string) bool { return d == digest },
		BodyOf: func(string) (string, bool) { return hexOf(x.body), true }}
	c, err := controlledwrite.New(controlledwrite.Config{Contract: x.a, Ledger: x.led, Target: x.sc.Target, CreateTarget: &ct, Judge: x.judge, CreateRequestJudge: judge,
		Sender: x.snd, View: x.w.View, Now: func() time.Time { return x.w.Now }})
	require.NoError(t, err)
	x.c = c
	_, in := x.resolve(out, "NOT_EFFECTED", ev)

	az := js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": "create-synthetic", "HostBoundary": "sign+send", "Effect": "external-write"})
	m := x.material()
	m.SignedAt = x.w.Now
	pkg := pkgwriter.WriteResolutionPackage{Creates: true, Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Sent: x.body, Absence: x.absence,
		Method: "POST", Path: "/synthetic/things", SerializerID: "cic-canonical-json-v1", ExpectedPRRDigest: out.Record.ExpectedPRRDigest, ActualPRRDigest: out.Record.ActualPRRDigest,
		AuthorizedAt: x.w.Now, SignedAt: x.w.Now, RequestRecord: rr, RequestAuthz: az, ResolutionDecision: in.DecisionRaw, ResolutionApproval: in.ApprovalRaw,
		ResolutionEvidence: ev, ResolvedAt: x.w.Now}
	pol := x.policy()
	pol.WriteRequest = &m5evidence.WriteRequestPins{CreateAccepted: []int{201}, CreateRefused: []int{400}}
	dir := filepath.Join(t.TempDir(), "wr")
	require.NoError(t, pkgwriter.WriteWriteResolution(dir, pkg, m, nil))
	return &wrCreate{x: x, pkg: pkg, m: m, files: packageFilesOf(t, dir), pol: pol}
}

// A write-resolution package of a create the provider refused verifies on its own, and no single change to it does: every file is needed
// and bound, the request record must be the host's record of THIS request, and the policy must pin the request.
func TestAWriteResolutionPackageVerifiesAndNoSingleChangeToItDoes(t *testing.T) {
	w := newWrCreate(t)
	verify := func(files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
		return m5evidence.VerifyWriteResolution(fstest.MapFS(toMapFS(files)), pol)
	}
	ok := verify(w.files, w.pol)
	require.True(t, ok.Accepted, "%s %s", ok.Code, ok.Detail)
	require.Contains(t, ok.Checks, "request")
	require.Contains(t, ok.Checks, "resolution")
	require.Contains(t, ok.Checks, "ledger")

	// the same package from a directory, and the proof the package is chained by
	dir := t.TempDir()
	for name, b := range w.files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	require.True(t, m5evidence.VerifyWriteResolutionDir(dir, w.pol).Accepted)
	proof := m5evidence.WriteResolutionProof(true, false)
	require.NotEmpty(t, proof)
	for _, s := range proof {
		require.Contains(t, w.files, s[1], "every proven file is in the package")
	}
	_, facts := m5evidence.VerifyFacts("write-resolution", fstest.MapFS(toMapFS(w.files)), w.pol)
	require.NotNil(t, facts)
	require.False(t, facts.WriteResolutionHeld(), "a create that was refused is not an accepted update that is held")

	// every file is needed, and no file is the same bytes changed
	for name := range w.files {
		r := verify(withFile(w.files, name, nil), w.pol)
		require.False(t, r.Accepted, "without %s", name)
		require.NotEmpty(t, r.Code, "without %s", name)
		r = verify(withFile(w.files, name, func(b []byte) []byte { return append(append([]byte(nil), b...), ' ', 'x') }), w.pol)
		require.False(t, r.Accepted, "%s with a byte added", name)
	}

	// the record's own claims are bound to what the verifier recomputes
	for member, other := range map[string]any{
		"interaction_digest": hexOf([]byte("another")), "request_authz_digest": hexOf([]byte("another")), "resolution_approval_digest": hexOf([]byte("another")),
		"resolution_decision_digest": hexOf([]byte("another")), "resolution_evidence_digest": hexOf([]byte("another")), "request_body_sha256": hexOf([]byte("another")),
		"approval_digest": hexOf([]byte("another")), "decision_digest": hexOf([]byte("another")), "serializer_id": "another", "method": "PUT", "path": "/other",
		"write": "update", "resolved_at": "not a time", "kind": "CICM5Other",
	} {
		r := verify(withFile(w.files, "record.json", setMember(t, member, other)), w.pol)
		require.False(t, r.Accepted, "record member %s changed", member)
		r = verify(withFile(w.files, "record.json", setMember(t, member, nil)), w.pol)
		require.False(t, r.Accepted, "record member %s removed", member)
	}

	// the request is judged under the operator's pins: without them, or under other ones, the package is refused
	noPins := w.pol
	noPins.WriteRequest = nil
	r := verify(w.files, noPins)
	require.False(t, r.Accepted)
	require.Equal(t, m5evidence.ReasonPolicyIncomplete, r.Code)
	noCreate := w.pol
	noCreate.Create = nil
	require.False(t, verify(w.files, noCreate).Accepted, "no create pins")
	wrongOp := w.pol
	c := *w.pol.Create
	c.Operation = "another-operation"
	wrongOp.Create = &c
	require.False(t, verify(w.files, wrongOp).Accepted, "another pinned operation")
	for name, mut := range map[string]func(*m5evidence.CreatePins){
		"another method":  func(c *m5evidence.CreatePins) { c.Method = "PUT" },
		"another path":    func(c *m5evidence.CreatePins) { c.Path = "/other" },
		"another binding": func(c *m5evidence.CreatePins) { c.BindingDigest = hexOf([]byte("other")) },
	} {
		p := w.pol
		cc := *w.pol.Create
		mut(&cc)
		p.Create = &cc
		require.False(t, verify(w.files, p).Accepted, name)
	}
	// an answer the operation does not pin as a refusal decides nothing
	other := w.pol
	other.WriteRequest = &m5evidence.WriteRequestPins{CreateAccepted: []int{201}, CreateRefused: []int{409}}
	require.False(t, verify(w.files, other).Accepted, "400 is no pinned refusal")
	// the request's authority is a write grant of the pinned operation
	for name, grant := range map[string]map[string]any{
		"a read grant":         {"Effect": "external-read"},
		"another operation":    {"Operation": "another"},
		"another boundary":     {"HostBoundary": "sign"},
		"a grant that is none": nil,
	} {
		files := withFile(w.files, "request_authz.json", func(b []byte) []byte {
			if grant == nil {
				return []byte(`[]`)
			}
			var m map[string]any
			require.NoError(t, json.Unmarshal(b, &m))
			for k, v := range grant {
				m[k] = v
			}
			out, err := json.Marshal(m)
			require.NoError(t, err)
			return out
		})
		// the record names the digest of the authority it was made under, so a changed authority is a chain gap or a mismatch
		require.False(t, verify(files, w.pol).Accepted, name)
	}
}

func packageFilesOf(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	require.NoError(t, fs.WalkDir(os.DirFS(dir), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(filepath.Join(dir, p))
		files[p] = b
		return err
	}))
	return files
}
