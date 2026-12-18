package trustbundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/releaseadmission"
)

func hx(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// mk builds a bundle: authorities is the raw JSON array, revoked nil means the member is omitted.
func mk(version int, authorities string, revoked []string) string {
	s := `{"kind":"CICTrustBundle","bundle_version":` + itoa(version) + `,"issued_at":"2026-11-28T10:00:00Z","authorities":` + authorities +
		`,"accepted_profiles":[{"id":"cic:oci@1.0.0","digest":"` + pd + `"}]`
	if revoked != nil {
		b, _ := json.Marshal(revoked)
		s += `,"revoked_approvals":` + string(b)
	}
	return s + `}`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func auth(entries ...[2]string) string {
	var parts []string
	for _, e := range entries {
		parts = append(parts, `{"key_id":"`+e[0]+`","roles":["`+e[1]+`"]}`)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func admit(t *testing.T, raw string, st State) (*Admitted, error) {
	t.Helper()
	return Admit([]byte(raw), pol(raw), st, now)
}

// oldGolden is a bundle exactly as written before WP2b (no revoked_approvals, no change:* roles).
const oldGolden = `{"kind":"CICTrustBundle","bundle_version":5,"issued_at":"2026-11-28T10:00:00Z",` +
	`"authorities":[{"key_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","roles":["module:sign"]},` +
	`{"key_id":"sha256:2222222222222222222222222222222222222222222222222222222222222222","roles":[]}],` +
	`"accepted_profiles":[{"id":"cic:oci@1.0.0","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`

// digest measured with sha256sum on the bytes of oldGolden before any WP2b change (see the evidence file)
const oldGoldenDigest = "sha256:f2894c11a1d7b0b48080b3822867f66c5901a562faa9e2c7a2d36b06c9a4c1a5"

func TestOldBundleAdmitsIdenticallyAndItsDigestIsUnchanged(t *testing.T) {
	assert.Equal(t, oldGoldenDigest, Digest([]byte(oldGolden)))
	assert.Equal(t, oldGolden, good, "the golden is the pre-existing fixture")
	a, err := admit(t, oldGolden, State{HighWatermark: 5})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{k1: true, k2: false}, a.ModuleSign)
	assert.Equal(t, map[string]bool{k1: false, k2: false}, a.ApproveRole)
	assert.Equal(t, map[string]bool{k1: false, k2: false}, a.WriteRole)
	assert.Empty(t, a.Revoked, "a bundle without the member revokes nothing")
}

func TestNewRolesAreAcceptedAndIndependent(t *testing.T) {
	raw := mk(5, auth([2]string{k1, RoleChangeApprove}, [2]string{k2, RoleChangeWrite}), nil)
	a, err := admit(t, raw, State{})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{k1: true, k2: false}, a.ApproveRole)
	assert.Equal(t, map[string]bool{k1: false, k2: true}, a.WriteRole)
	assert.Equal(t, map[string]bool{k1: false, k2: false}, a.ModuleSign)
	assert.Equal(t, "change:approve", RoleChangeApprove)
	assert.Equal(t, "change:write", RoleChangeWrite)
}

func TestApproveAndWriteOnOneKeyRefusesTheBundle(t *testing.T) {
	ok := mk(5, auth([2]string{k1, RoleChangeApprove}, [2]string{k2, RoleChangeWrite}), nil)
	_, err := admit(t, ok, State{})
	require.NoError(t, err, "positive control: separate keys")
	both := mk(5, `[{"key_id":"`+k1+`","roles":["change:approve","change:write"]}]`, nil)
	assert.Equal(t, CodeInvalid, code(t, both, pol(both), State{}))
	// each new role also needs its own key against the older roles
	for _, other := range []string{RoleModuleSign, RoleProfileSign, RoleVerifierAttest, RoleRecorderAttest, RoleReleaseStatusIssue} {
		for _, n := range []string{RoleChangeApprove, RoleChangeWrite} {
			raw := mk(5, `[{"key_id":"`+k1+`","roles":["`+n+`","`+other+`"]}]`, nil)
			assert.Equal(t, CodeInvalid, code(t, raw, pol(raw), State{}), n+" + "+other)
		}
	}
	unknown := mk(5, `[{"key_id":"`+k1+`","roles":["change:approve2"]}]`, nil)
	assert.Equal(t, CodeInvalid, code(t, unknown, pol(unknown), State{}), "the vocabulary stays closed")
}

func TestRevokedApprovalsWireShape(t *testing.T) {
	a1, a2 := hx("3"), hx("4")
	ok := mk(5, auth([2]string{k1, RoleChangeApprove}), []string{a1, a2})
	a, err := admit(t, ok, State{})
	require.NoError(t, err)
	assert.Equal(t, []string{a1, a2}, a.Revoked)
	empty := mk(5, auth([2]string{k1, RoleChangeApprove}), []string{})
	a, err = admit(t, empty, State{})
	require.NoError(t, err, "an empty list is a valid list")
	assert.Empty(t, a.Revoked)

	bad := map[string]string{
		"duplicate":    mk(5, auth([2]string{k1, RoleChangeApprove}), []string{a1, a1}),
		"unsorted":     mk(5, auth([2]string{k1, RoleChangeApprove}), []string{a2, a1}),
		"malformed":    mk(5, auth([2]string{k1, RoleChangeApprove}), []string{"sha256:ABC"}),
		"uppercase":    mk(5, auth([2]string{k1, RoleChangeApprove}), []string{"sha256:" + strings.Repeat("A", 64)}),
		"no prefix":    mk(5, auth([2]string{k1, RoleChangeApprove}), []string{strings.Repeat("3", 64)}),
		"null":         strings.Replace(ok, `["`+a1+`","`+a2+`"]`, `null`, 1),
		"not an array": strings.Replace(ok, `["`+a1+`","`+a2+`"]`, `"`+a1+`"`, 1),
		"object elem":  strings.Replace(ok, `["`+a1+`","`+a2+`"]`, `[{}]`, 1),
	}
	for name, raw := range bad {
		assert.Equal(t, CodeInvalid, code(t, raw, pol(raw), State{}), name)
	}
	dupMember := strings.Replace(ok, `"revoked_approvals":[`, `"revoked_approvals":[],"revoked_approvals":[`, 1)
	assert.Equal(t, CodeInvalid, code(t, dupMember, pol(dupMember), State{}), "duplicate member")
}

func TestShrinkingRevocationListIsRefusedAboveTheMark(t *testing.T) {
	a1, a2 := hx("3"), hx("4")
	v5 := mk(5, auth([2]string{k1, RoleChangeApprove}), []string{a1, a2})
	adm5, err := admit(t, v5, State{})
	require.NoError(t, err)
	st := State{HighWatermark: 5, HighWatermarkDigest: adm5.Digest, Revoked: adm5.Revoked}

	grow := mk(6, auth([2]string{k1, RoleChangeApprove}), []string{a1, a2, hx("5")})
	_, err = admit(t, grow, st)
	require.NoError(t, err, "positive control: a superset")
	same := mk(6, auth([2]string{k1, RoleChangeApprove}), []string{a1, a2})
	_, err = admit(t, same, st)
	require.NoError(t, err, "positive control: an equal list")

	for name, list := range map[string][]string{"lost one": {a1}, "dropped member": nil, "empty": {}, "replaced": {a1, hx("5")}} {
		raw := mk(6, auth([2]string{k1, RoleChangeApprove}), list)
		assert.Equal(t, CodeRevocationsShrink, code(t, raw, pol(raw), st), name)
		assert.Equal(t, approvalid.CodeRevocationsShrink, CodeRevocationsShrink)
	}
	// the same version is never a growth path: the same bytes re-admit, other bytes are a conflict
	_, err = admit(t, v5, st)
	require.NoError(t, err)
}

func TestStateRoundTripAndOldStateStillLoads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	// a state file exactly as written before WP2b
	require.NoError(t, os.WriteFile(path, []byte(`{"high_watermark":5,"high_watermark_digest":"`+Digest([]byte(oldGolden))+`"}`), 0o600))
	st, err := LoadState(path)
	require.NoError(t, err)
	assert.EqualValues(t, 5, st.HighWatermark)
	assert.Empty(t, st.Revoked, "an old state is the empty list")

	a1 := hx("3")
	v6 := mk(6, auth([2]string{k1, RoleChangeApprove}), []string{a1})
	adm, err := admit(t, v6, st)
	require.NoError(t, err)
	st2, err := Commit(path, st, adm)
	require.NoError(t, err)
	assert.Equal(t, []string{a1}, st2.Revoked)
	back, err := LoadState(path)
	require.NoError(t, err)
	assert.Equal(t, st2, back)

	// the next admission is checked against the persisted list
	shrink := mk(7, auth([2]string{k1, RoleChangeApprove}), []string{})
	assert.Equal(t, CodeRevocationsShrink, code(t, shrink, pol(shrink), back))

	// a state without revocations or a floor differs from the pre-WP2c shape only by the admission history (WP2c)
	path2 := filepath.Join(dir, "state2.json")
	_, err = Commit(path2, State{}, mustAdmit(t, oldGolden))
	require.NoError(t, err)
	b, err := os.ReadFile(path2)
	require.NoError(t, err)
	assert.Equal(t, `{"high_watermark":5,"high_watermark_digest":"`+Digest([]byte(oldGolden))+`","admission_history":[{"version":5,"digest":"`+Digest([]byte(oldGolden))+`"}]}`, string(b))
}

func mustAdmit(t *testing.T, raw string) *Admitted {
	t.Helper()
	a, err := admit(t, raw, State{})
	require.NoError(t, err)
	return a
}

func TestMalformedStateRevocationsAreRefused(t *testing.T) {
	dg := Digest([]byte(oldGolden))
	good1 := `{"high_watermark":5,"high_watermark_digest":"` + dg + `","revoked_approvals":["` + hx("3") + `"]}`
	cases := map[string]string{
		"unsorted":     `{"high_watermark":5,"high_watermark_digest":"` + dg + `","revoked_approvals":["` + hx("4") + `","` + hx("3") + `"]}`,
		"duplicate":    `{"high_watermark":5,"high_watermark_digest":"` + dg + `","revoked_approvals":["` + hx("3") + `","` + hx("3") + `"]}`,
		"malformed":    `{"high_watermark":5,"high_watermark_digest":"` + dg + `","revoked_approvals":["x"]}`,
		"without mark": `{"high_watermark":0,"high_watermark_digest":"","revoked_approvals":["` + hx("3") + `"]}`,
		"unknown":      `{"high_watermark":5,"high_watermark_digest":"` + dg + `","other":1}`,
	}
	path := filepath.Join(t.TempDir(), "s.json")
	require.NoError(t, os.WriteFile(path, []byte(good1), 0o600))
	_, err := LoadState(path)
	require.NoError(t, err, "positive control")
	for name, c := range cases {
		require.NoError(t, os.WriteFile(path, []byte(c), 0o600))
		_, err := LoadState(path)
		assert.Error(t, err, name)
	}
}

// ---- end to end: bundle -> admission -> View -> approval.Verify with in-memory P-256 keys ----

type tkey struct {
	priv *ecdsa.PrivateKey
	id   string
	spki []byte
}

func newTKey(t *testing.T) tkey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	return tkey{priv: k, id: releaseadmission.KeyID(der), spki: der}
}

func (k tkey) sign(t *testing.T, msg []byte) []byte {
	d := sha256.Sum256(msg)
	s, err := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	require.NoError(t, err)
	return s
}

type world struct {
	approver, writer tkey
	verifier         approval.ECDSAP256Verifier
	t0               time.Time
}

func newWorld(t *testing.T) *world {
	w := &world{approver: newTKey(t), writer: newTKey(t), t0: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC)}
	w.verifier = approval.ECDSAP256Verifier{SPKI: map[string][]byte{w.approver.id: w.approver.spki, w.writer.id: w.writer.spki}}
	return w
}

func (w *world) bundle(version int, revoked []string) string {
	return w.bundleWith(version, revoked, -1)
}

// bundleWith is the standard bundle (approver holds change:approve, writer holds change:write); min < 0 omits
// min_approval_bundle_version.
func (w *world) bundleWith(version int, revoked []string, min int) string {
	return withMin(mk(version, auth([2]string{w.approver.id, RoleChangeApprove}, [2]string{w.writer.id, RoleChangeWrite}), revoked), min)
}

func withMin(raw string, min int) string {
	if min < 0 {
		return raw
	}
	return strings.TrimSuffix(raw, "}") + `,"min_approval_bundle_version":` + itoa(min) + "}"
}

func decisionRaw(t *testing.T, bundleVersion int) []byte {
	b, err := json.Marshal(map[string]any{
		"kind": approval.KindDecision, "scs_digest": hx("1"), "observe_digest": hx("2"), "etag": "etag1",
		"target":                 map[string]any{"operation": "update-vcn", "resource_id": "ocid1.vcn.x", "binding_digest": hx("3")},
		"member_contract_digest": hx("4"), "derivation_id": "derive-v1",
		"not_before": "2026-11-28T11:00:00Z", "not_after": "2026-11-28T13:00:00Z", "bundle_version": bundleVersion,
	})
	require.NoError(t, err)
	return b
}

// approvalFor signs an approval bound to the bundle (version and digest) of adm with signer and returns it with the
// decision and the approval's digest. adm need not be admitted: a test may bind to a bundle the relay never saw.
func (w *world) approvalFor(t *testing.T, adm *Admitted, signer tkey, approverID string) (ap, dec []byte, digest string) {
	return w.approvalN(t, adm, signer, approverID, "nonce-0123456789ab")
}

func (w *world) approvalN(t *testing.T, adm *Admitted, signer tkey, approverID, nonce string) (ap, dec []byte, digest string) {
	dec = decisionRaw(t, int(adm.Version))
	d, err := approval.ParseDecision(dec)
	require.NoError(t, err)
	dd, err := d.Digest()
	require.NoError(t, err)
	p := approval.Payload{ApproverKeyID: approverID, BundleVersion: adm.Version, BundleDigest: adm.Digest, DecisionDigest: dd,
		NotBefore: w.t0.Add(5 * time.Minute), NotAfter: w.t0.Add(60 * time.Minute), Nonce: nonce}
	msg, err := p.SignedMessage()
	require.NoError(t, err)
	ap, err = approval.Marshal(p, signer.sign(t, msg))
	require.NoError(t, err)
	digest, err = p.Digest()
	require.NoError(t, err)
	return
}

// relay is the integrated harness: every bundle goes through Admit and the real Commit (a state file on disk that is read
// back), the retained bytes are kept, and the View is built only by ViewFrom from what the relay holds. No test sets a
// View field.
type relay struct {
	t     *testing.T
	w     *world
	path  string
	st    State
	cur   *Admitted
	store map[uint64][]byte
	// writerKey is the configured writer principal's key id
	writerKey string
}

func newRelay(t *testing.T, w *world) *relay {
	return &relay{t: t, w: w, path: filepath.Join(t.TempDir(), "state.json"), store: map[uint64][]byte{}, writerKey: w.writer.id}
}

// admit runs the real admission and, on success, the real Commit; the state is then read back from the file.
func (r *relay) admit(raw string) error {
	r.t.Helper()
	adm, err := Admit([]byte(raw), pol(raw), r.st, now)
	if err != nil {
		return err
	}
	st, err := Commit(r.path, r.st, adm)
	require.NoError(r.t, err)
	back, err := LoadState(r.path)
	require.NoError(r.t, err)
	require.Equal(r.t, st, back, "the state returned by Commit is the state on disk")
	r.st, r.cur = back, adm
	r.store[adm.Version] = []byte(raw)
	return nil
}

func (r *relay) must(raw string) *Admitted {
	r.t.Helper()
	require.NoError(r.t, r.admit(raw))
	return r.cur
}

func (r *relay) view() approval.View {
	return ViewFrom(r.cur, r.st, func(v uint64) ([]byte, bool) { b, ok := r.store[v]; return b, ok }, r.w.verifier, r.writerKey)
}

func (r *relay) verify(ap, dec []byte) error {
	_, err := approval.Verify(ap, dec, r.view(), r.w.t0.Add(30*time.Minute))
	return err
}

func (r *relay) code(ap, dec []byte) string {
	r.t.Helper()
	err := r.verify(ap, dec)
	require.Error(r.t, err)
	return approval.CodeOf(err)
}

func TestViewFromCarriesTheBundleExactly(t *testing.T) {
	w := newWorld(t)
	rev := []string{hx("3"), hx("4")}
	r := newRelay(t, w)
	r.must(w.bundleWith(10, nil, -1))
	adm := r.must(w.bundleWith(11, rev, 10))
	v := r.view()
	assert.EqualValues(t, 11, v.BundleVersion)
	assert.Equal(t, adm.Digest, v.BundleDigest)
	assert.Equal(t, w.writer.id, v.WriterKeyID)
	assert.Equal(t, rev, v.Revokes)
	assert.EqualValues(t, 10, v.MinApprovalBundleVersion)
	assert.Equal(t, []string{RoleChangeApprove}, v.Roles[w.approver.id])
	assert.Equal(t, []string{RoleChangeWrite}, v.Roles[w.writer.id])
	assert.NotNil(t, v.Verifier)
	v.Revokes[0] = "x"
	assert.Equal(t, rev, adm.Revoked, "the view owns a copy")
	iss, ok := v.History(10)
	require.True(t, ok)
	assert.Equal(t, r.st.History[0].Digest, iss.Digest)
	assert.Equal(t, []string{RoleChangeApprove}, iss.Roles[w.approver.id])
	assert.Empty(t, iss.Unavailable)
	_, ok = v.History(9)
	assert.False(t, ok, "no entry, no answer")
	v.History = nil
	r.st.History[0].Digest = hx("e") // the view keeps its own copy of the history
	iss2, _ := r.view().History(10)
	assert.Equal(t, hx("e"), iss2.Digest, "a fresh view reads the state it is given")
}

// ---- the lawful flow (owner requirement 6/7): admit V10, issue, admit V11 (accepts), admit V12 revoking ----

func TestEndToEndRevocationOnTheRealDataPath(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	ap, dec, d1 := w.approvalFor(t, adm10, w.approver, w.approver.id)
	ap2, dec2, d2 := w.approvalN(t, adm10, w.approver, w.approver.id, "nonce-second-00001")
	require.NotEqual(t, d1, d2)
	require.NoError(t, r.verify(ap, dec), "positive control at V10")

	r.must(w.bundle(11, nil))
	require.NoError(t, r.verify(ap, dec), "V11 does not revoke it and the approver is still authorised: accepted")
	require.NoError(t, r.verify(ap2, dec2))

	rev := []string{d1}
	r.must(w.bundle(12, rev))
	assert.Equal(t, approvalid.CodeApprovalRevoked, r.code(ap, dec), "V12 lists the approval digest")
	assert.Equal(t, rev, r.view().Revokes, "the list reached the verifier through the admitted bundle only")
	require.NoError(t, r.verify(ap2, dec2), "control: the sibling approval, not on the list, is still accepted")
	ap3, dec3, _ := w.approvalFor(t, r.cur, w.approver, w.approver.id)
	require.NoError(t, r.verify(ap3, dec3), "control: an approval issued under V12 itself")
}

func TestEndToEndApproverRoleRemovedLaterIsACurrentRefusal(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	ap, dec, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	r.must(w.bundle(11, nil))
	require.NoError(t, r.verify(ap, dec), "control: still authorised at V11")
	// V12: the approver key is listed without the role
	r.must(mk(12, auth([2]string{w.approver.id, "module:sign"}, [2]string{w.writer.id, RoleChangeWrite}), nil))
	err := r.verify(ap, dec)
	assert.Equal(t, approvalid.CodeApproverRole, approval.CodeOf(err))
	assert.ErrorContains(t, err, "current bundle")
}

func TestEndToEndApproverWasNotAnApproverAtIssuance(t *testing.T) {
	w := newWorld(t)
	// V10: the key holds no change:approve; V11 grants it. An approval bound to V10 by that key must not become valid.
	late := newTKey(t)
	w.verifier.SPKI[late.id] = late.spki
	r := newRelay(t, w)
	adm10 := r.must(mk(10, auth([2]string{w.approver.id, RoleChangeApprove}, [2]string{w.writer.id, RoleChangeWrite}, [2]string{late.id, RoleModuleSign}), nil))
	apLate, decLate, _ := w.approvalFor(t, adm10, late, late.id)
	apOK, decOK, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	r.must(mk(11, auth([2]string{w.approver.id, RoleChangeApprove}, [2]string{w.writer.id, RoleChangeWrite}, [2]string{late.id, RoleChangeApprove}), nil))
	require.NoError(t, r.verify(apOK, decOK), "control: the approver that held the role at issuance")
	err := r.verify(apLate, decLate)
	assert.Equal(t, approvalid.CodeApproverRole, approval.CodeOf(err), "the key holds the role now but did not hold it at issuance")
	assert.ErrorContains(t, err, "issuance bundle")
	// an approval the same key issues under V11 is fine
	apNow, decNow, _ := w.approvalFor(t, r.cur, late, late.id)
	require.NoError(t, r.verify(apNow, decNow))
}

func TestEndToEndApproverWasAWriterAtIssuance(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	// V10 (an unusual bundle) makes the writer key hold change:write; approvals by it are refused in every later bundle
	adm10 := r.must(w.bundle(10, nil))
	ap, dec, _ := w.approvalFor(t, adm10, w.writer, w.writer.id)
	r.must(mk(11, auth([2]string{w.approver.id, RoleChangeApprove}, [2]string{w.writer.id, RoleChangeApprove}), nil))
	err := r.verify(ap, dec)
	assert.Equal(t, approvalid.CodeApproverRole, approval.CodeOf(err), "it held change:write, not change:approve, at issuance")
	assert.ErrorContains(t, err, "issuance bundle")
}

func TestEndToEndMinApprovalBundleVersion(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	ap, dec, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	r.must(w.bundleWith(11, nil, 10))
	require.NoError(t, r.verify(ap, dec), "boundary: min == the issuance version passes")
	r.must(w.bundleWith(12, nil, 11))
	assert.Equal(t, approvalid.CodeApprovalGenerationRevoked, r.code(ap, dec), "min raised above 10")
	apNew, decNew, _ := w.approvalFor(t, r.cur, w.approver, w.approver.id)
	require.NoError(t, r.verify(apNew, decNew), "control: an approval of the new generation")
}

func TestEndToEndMissingHistoricalBundleBytes(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	ap, dec, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	r.must(w.bundle(11, nil))
	require.NoError(t, r.verify(ap, dec), "control")
	saved := r.store[10]
	delete(r.store, 10)
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, r.code(ap, dec), "bytes missing")
	// bytes that are not the recorded bundle: another bundle, or the right bundle with a byte changed
	r.store[10] = []byte(w.bundle(10, []string{hx("7")}))
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, r.code(ap, dec), "other bytes under the version")
	r.store[10] = append(append([]byte(nil), saved...), ' ')
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, r.code(ap, dec), "one byte more")
	r.store[10] = saved
	require.NoError(t, r.verify(ap, dec), "restored")
	// no retained-bundle source at all
	v := ViewFrom(r.cur, r.st, nil, w.verifier, w.writer.id)
	_, err := approval.Verify(ap, dec, v, w.t0.Add(30*time.Minute))
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, approval.CodeOf(err))
}

func TestEndToEndSameVersionDifferentDigest(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	r.must(w.bundle(11, nil))
	// a bundle the relay never admitted that also says "version 10"
	other := mustAdmit(t, w.bundle(10, []string{hx("7")}))
	require.Equal(t, adm10.Version, other.Version)
	require.NotEqual(t, adm10.Digest, other.Digest)
	ap, dec, _ := w.approvalFor(t, other, w.approver, w.approver.id)
	assert.Equal(t, approvalid.CodeBundleMismatch, r.code(ap, dec))
	apOK, decOK, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	require.NoError(t, r.verify(apOK, decOK), "control: the digest the relay admitted")
	// the same at the current version
	cur := mustAdmit(t, w.bundle(11, []string{hx("7")}))
	ap2, dec2, _ := w.approvalFor(t, cur, w.approver, w.approver.id)
	assert.Equal(t, approvalid.CodeBundleMismatch, r.code(ap2, dec2))
}

func TestEndToEndApprovalFromAFutureVersion(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	r.must(w.bundle(10, nil))
	r.must(w.bundle(11, nil))
	raw12 := w.bundle(12, nil)
	future := &Admitted{Version: 12, Digest: Digest([]byte(raw12))}
	ap, dec, _ := w.approvalFor(t, future, w.approver, w.approver.id)
	assert.Equal(t, approvalid.CodeBundleMismatch, r.code(ap, dec), "V12 is not admitted yet")
	r.must(raw12)
	require.NoError(t, r.verify(ap, dec), "control: the same approval once V12 is the admitted bundle")
}

func TestEndToEndHistoryEntryMissing(t *testing.T) {
	w := newWorld(t)
	raw10 := w.bundle(10, nil)
	// a state written before WP2c: the mark is V10 and there is no history member
	r := newRelay(t, w)
	require.NoError(t, os.WriteFile(r.path, []byte(`{"high_watermark":10,"high_watermark_digest":"`+Digest([]byte(raw10))+`"}`), 0o600))
	st, err := LoadState(r.path)
	require.NoError(t, err)
	require.Empty(t, st.History)
	r.st = st
	adm10, err := Admit([]byte(raw10), pol(raw10), st, now)
	require.NoError(t, err)
	r.cur, r.store[10] = adm10, []byte(raw10)
	ap, dec, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, r.code(ap, dec), "admitted before WP2c: no evidence")
	// re-admitting the same bundle records it (the same bytes change nothing else)
	back, err := Commit(r.path, r.st, adm10)
	require.NoError(t, err)
	r.st = back
	assert.Equal(t, []HistoryEntry{{Version: 10, Digest: adm10.Digest, Backfilled: true}}, back.History)
	assert.Equal(t, back.History, back.Backfilled(), "the audit view names the migration entry")
	// the marker is persisted and survives a reload
	loaded, err := LoadState(r.path)
	require.NoError(t, err)
	assert.Equal(t, back.History, loaded.History)
	require.NoError(t, r.verify(ap, dec), "control: with the entry recorded")
	// and a second Commit of it is a no-op
	again, err := Commit(r.path, r.st, adm10)
	require.NoError(t, err)
	assert.Equal(t, back, again)
	assert.Len(t, again.Backfilled(), 1, "idempotent: no second marker")
	// an approval at a version that has no entry although a later bundle was admitted
	r.must(w.bundle(11, nil))
	ap9, dec9, _ := w.approvalFor(t, &Admitted{Version: 9, Digest: hx("9")}, w.approver, w.approver.id)
	assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, r.code(ap9, dec9))
}

func TestEndToEndShrinkingRevokedListOrFloorIsRefusedAtAdmission(t *testing.T) {
	w := newWorld(t)
	d := hx("3")
	r := newRelay(t, w)
	r.must(w.bundleWith(11, []string{d}, 10))
	before := r.st
	for name, raw := range map[string]string{
		"list shrinks":     w.bundleWith(12, []string{}, 10),
		"list member lost": w.bundleWith(12, nil, 10),
	} {
		err := r.admit(raw)
		require.Error(t, err, name)
		assert.Equal(t, CodeRevocationsShrink, CodeOf(err), name)
	}
	for name, raw := range map[string]string{
		"floor lowered": w.bundleWith(12, []string{d}, 9),
		"floor dropped": w.bundleWith(12, []string{d}, -1),
	} {
		err := r.admit(raw)
		require.Error(t, err, name)
		assert.Equal(t, CodeMinApprovalLowered, CodeOf(err), name)
	}
	onDisk, err := LoadState(r.path)
	require.NoError(t, err)
	assert.Equal(t, before, onDisk, "a refused admission leaves the state untouched")
	// positive controls: equal and larger are admitted
	require.NoError(t, r.admit(w.bundleWith(12, []string{d}, 10)))
	require.NoError(t, r.admit(w.bundleWith(13, []string{d, hx("4")}, 12)))
	assert.EqualValues(t, 12, r.st.MinApproval)
	assert.Equal(t, []string{d, hx("4")}, r.st.Revoked)
}

func TestEndToEndSwappedKeysAreRefused(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	adm10 := r.must(w.bundle(10, nil))
	// the writer key signs an approval: it holds change:write, not change:approve
	ap, dec, _ := w.approvalFor(t, adm10, w.writer, w.writer.id)
	assert.Equal(t, approvalid.CodeApproverRole, r.code(ap, dec))
	// the roles swapped in a later bundle: the former approver is now the writer
	apA, decA, _ := w.approvalFor(t, adm10, w.approver, w.approver.id)
	require.NoError(t, r.verify(apA, decA), "control")
	r.must(mk(11, auth([2]string{w.approver.id, RoleChangeWrite}, [2]string{w.writer.id, RoleChangeApprove}), nil))
	err := r.verify(apA, decA)
	assert.Equal(t, approvalid.CodeApproverRole, approval.CodeOf(err))
	assert.ErrorContains(t, err, "current bundle")
	// the configured writer key equals the approver
	r2 := newRelay(t, w)
	adm := r2.must(w.bundle(10, nil))
	ap3, dec3, _ := w.approvalFor(t, adm, w.approver, w.approver.id)
	require.NoError(t, r2.verify(ap3, dec3), "positive control")
	r2.writerKey = w.approver.id
	assert.Equal(t, approvalid.CodeApproverIsWriter, r2.code(ap3, dec3))
}

// ---- admission, state and compatibility ----

func TestMinApprovalWireShape(t *testing.T) {
	w := newWorld(t)
	ok := w.bundleWith(5, nil, 3)
	a, err := admit(t, ok, State{})
	require.NoError(t, err)
	assert.EqualValues(t, 3, a.MinApproval)
	a, err = admit(t, w.bundle(5, nil), State{})
	require.NoError(t, err)
	assert.EqualValues(t, 0, a.MinApproval, "absent means no bound")
	for name, raw := range map[string]string{
		"null":      strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":null`, 1),
		"string":    strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":"3"`, 1),
		"negative":  strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":-1`, 1),
		"fraction":  strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":3.5`, 1),
		"array":     strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":[3]`, 1),
		"duplicate": strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":3,"min_approval_bundle_version":3`, 1),
		"huge":      strings.Replace(ok, `"min_approval_bundle_version":3`, `"min_approval_bundle_version":18446744073709551616`, 1),
	} {
		require.NotEqual(t, ok, raw, name)
		assert.Equal(t, CodeInvalid, code(t, raw, pol(raw), State{}), name)
	}
}

func TestAdmitHistoricalAppliesNoFreshnessRuleButChecksShapeDigestAndVersion(t *testing.T) {
	w := newWorld(t)
	raw := w.bundle(3, nil) // below the operator's minimum, below any mark, issued long ago
	dg := Digest([]byte(raw))
	_, err := Admit([]byte(raw), pol(raw), State{HighWatermark: 9, HighWatermarkDigest: hx("9")}, now)
	require.Error(t, err, "control: as a current admission it is refused")
	adm, err := AdmitHistorical([]byte(raw), 3, dg)
	require.NoError(t, err)
	assert.True(t, adm.ApproveRole[w.approver.id])
	_, err = AdmitHistorical([]byte(raw), 3, hx("e"))
	assert.Equal(t, CodeNotPinned, CodeOf(err), "digest other than the recorded one")
	_, err = AdmitHistorical([]byte(raw), 4, dg)
	assert.Equal(t, CodeConflict, CodeOf(err), "version other than the recorded one")
	_, err = AdmitHistorical([]byte(raw), 3, "sha256:x")
	assert.Equal(t, CodeNotPinned, CodeOf(err))
	for name, bad := range map[string]string{
		"unknown member": strings.Replace(raw, `{"kind"`, `{"extra":1,"kind"`, 1),
		"two roles":      strings.Replace(raw, `"roles":["change:approve"]`, `"roles":["change:approve","change:write"]`, 1),
		"trailing":       raw + " 1",
	} {
		require.NotEqual(t, raw, bad, name)
		_, err := AdmitHistorical([]byte(bad), 3, Digest([]byte(bad)))
		assert.Equal(t, CodeInvalid, CodeOf(err), name+": strict shape even when the digest matches")
	}
}

func TestAdmissionHistoryIsAppendOnlyAndStrictOnLoad(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	r.must(w.bundle(10, nil))
	r.must(w.bundle(11, nil))
	require.Len(t, r.st.History, 2)
	b, err := os.ReadFile(r.path)
	require.NoError(t, err)
	assert.Equal(t, `{"high_watermark":11,"high_watermark_digest":"`+r.cur.Digest+`","admission_history":[{"version":10,"digest":"`+r.st.History[0].Digest+`"},{"version":11,"digest":"`+r.cur.Digest+`"}]}`, string(b))
	// committing a version that is not above the last entry is refused, and nothing is written
	bad := r.st
	bad.HighWatermark = 9
	_, err = Commit(r.path, bad, &Admitted{Version: 10, Digest: hx("e")})
	assert.Error(t, err)
	// the loader refuses a history that is not ascending, has a duplicate version, is above the mark, or disagrees with it
	d10, d11 := r.st.History[0].Digest, r.cur.Digest
	cases := map[string]string{
		"descending":          `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":11,"digest":"` + d11 + `"},{"version":10,"digest":"` + d10 + `"}]}`,
		"duplicate version":   `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":10,"digest":"` + d10 + `"},{"version":10,"digest":"` + d11 + `"}]}`,
		"above the mark":      `{"high_watermark":10,"high_watermark_digest":"` + d10 + `","admission_history":[{"version":11,"digest":"` + d11 + `"}]}`,
		"disagrees with mark": `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":11,"digest":"` + d10 + `"}]}`,
		"bad digest":          `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":10,"digest":"x"}]}`,
		"version zero":        `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":0,"digest":"` + d10 + `"}]}`,
		"unknown member":      `{"high_watermark":11,"high_watermark_digest":"` + d11 + `","admission_history":[{"version":10,"digest":"` + d10 + `","x":1}]}`,
		"no mark":             `{"high_watermark":0,"high_watermark_digest":"","admission_history":[{"version":10,"digest":"` + d10 + `"}]}`,
		"floor without mark":  `{"high_watermark":0,"high_watermark_digest":"","min_approval_bundle_version":3}`,
	}
	path := filepath.Join(t.TempDir(), "s.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	_, err = LoadState(path)
	require.NoError(t, err, "positive control: the file Commit wrote")
	for name, c := range cases {
		require.NoError(t, os.WriteFile(path, []byte(c), 0o600))
		_, err := LoadState(path)
		assert.Error(t, err, name)
	}
}

func TestSwappedBundlesWithTheSameVersionAreRefusedByTheMark(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	r.must(w.bundle(10, nil))
	err := r.admit(w.bundle(10, []string{hx("7")}))
	assert.Equal(t, CodeConflict, CodeOf(err), "one version names one bundle")
}

func TestApprovalRolesAreTheSameStringsAsPkgApproval(t *testing.T) {
	assert.Equal(t, approval.RoleApprove, RoleChangeApprove)
	assert.Equal(t, approval.RoleWrite, RoleChangeWrite)
}

// a bundle recorded at its own admission carries no migration marker, and only the high-water bundle can be migrated.
func TestHistoryMarkerOnlyOnTheMigrationEntry(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	r.must(w.bundle(10, nil))
	r.must(w.bundle(11, nil))
	assert.Empty(t, r.st.Backfilled(), "entries written at admission are not marked")
	require.Len(t, r.st.History, 2)
	// an older admitted bundle cannot be migrated in afterwards: its version is below the mark and it has an entry
	old := mustAdmit(t, w.bundle(10, nil))
	again, err := Commit(r.path, r.st, old)
	require.NoError(t, err)
	assert.Equal(t, r.st, again)
	// an old-format state (no marker member) loads with no migration entry
	require.NoError(t, os.WriteFile(r.path, []byte(`{"high_watermark":10,"high_watermark_digest":"`+hx("a")+`","admission_history":[{"version":10,"digest":"`+hx("a")+`"}]}`), 0o600))
	loaded, err := LoadState(r.path)
	require.NoError(t, err)
	assert.Empty(t, loaded.Backfilled())
	// a marker that is not a boolean is refused
	require.NoError(t, os.WriteFile(r.path, []byte(`{"high_watermark":10,"high_watermark_digest":"`+hx("a")+`","admission_history":[{"version":10,"digest":"`+hx("a")+`","backfilled":"yes"}]}`), 0o600))
	_, err = LoadState(r.path)
	assert.Error(t, err)
}

// The History closure ViewFrom builds is callable on its own, so its own behaviour is tested, not only what Verify makes of
// it: for the current version it must refuse (Unavailable) when the history records another digest than the admitted bundle.
func TestViewFromHistoryClosureStandsOnItsOwn(t *testing.T) {
	w := newWorld(t)
	r := newRelay(t, w)
	r.must(w.bundle(10, nil))
	adm := r.must(w.bundle(11, nil))

	// control: a consistent state answers for the current version with the roles of the admitted bundle
	view := ViewFrom(adm, r.st, nil, nil, w.writer.id)
	iss, ok := view.History(11)
	require.True(t, ok)
	assert.Empty(t, iss.Unavailable)
	assert.Equal(t, adm.Digest, iss.Digest)
	assert.NotEmpty(t, iss.Roles)

	// the history records another digest for the current version: the closure itself says unavailable
	bad := r.st
	bad.History = append([]HistoryEntry(nil), r.st.History...)
	bad.History[len(bad.History)-1].Digest = hx("e")
	view = ViewFrom(adm, bad, nil, nil, w.writer.id)
	iss, ok = view.History(11)
	require.True(t, ok)
	assert.NotEmpty(t, iss.Unavailable, "an inconsistent entry for the current version is never served")
	assert.Empty(t, iss.Roles, "and carries no roles")

	// no entry at all for a version: not answered
	_, ok = view.History(99)
	assert.False(t, ok)
	// an older version with no retained source: unavailable, no roles
	iss, ok = ViewFrom(adm, r.st, nil, nil, w.writer.id).History(10)
	require.True(t, ok)
	assert.NotEmpty(t, iss.Unavailable)
	assert.Empty(t, iss.Roles)
}
