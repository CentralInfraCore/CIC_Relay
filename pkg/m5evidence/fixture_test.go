package m5evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/releaseadmission"
)

// tkey is a test P-256 key with its SPKI and key id.
type tkey struct {
	priv *ecdsa.PrivateKey
	spki []byte
	id   string
}

// newKey makes a fresh test key.
func newKey(t *testing.T) tkey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	return tkey{priv: k, spki: der, id: releaseadmission.KeyID(der)}
}

// sign signs sha256 of msg in ASN.1 DER, the scheme of the production verifier.
func (k tkey) sign(t *testing.T, msg []byte) []byte {
	d := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	require.NoError(t, err)
	return sig
}

// hx is a digest of one repeated hex digit.
func hx(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// jb marshals a map or slice (sorted keys, the canonical shape for the closed ASCII documents of the fixtures).
func jb(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// spec describes one package; every field has the baseline value of V00 in newSpec, and a vector changes exactly one thing.
type spec struct {
	approverRoles  []string
	v1Revoked      []string
	v2Revoked      []string
	revokeApproval bool
	v1Min, v2Min   int // -1: the member is absent
	issuedVersion  uint64
	issuedDigest   string // override of the bundle digest the Approval names ("" = the real v1 digest)
	apNB, apNA     string
	decNB, decNA   string
	authorizedAt   string
	observe1       map[string]any
	observe2       map[string]any
	scs            map[string]any
	contract       map[string]any
	measurement    map[string]any // nil: no measurement.json
	sent           []byte
	decMut         func(map[string]any)
	decPostSign    func([]byte) []byte
	apPostSign     func([]byte) []byte
	recMut         func(map[string]any)
	polMut         func(*Policy, tkey, tkey)
	filesMut       func(map[string][]byte)
	prior          []ledgerLine // ledger entries between the other execution and this one
	manifest       map[string]any
	dropProofStep  string
	otherLedger    bool // default true: a previous execution precedes this one in the ledger
	setMut         func(set []map[string]any, seqs [2]int64) []map[string]any
	noSet          bool
	ledgerStatus   int
}

// baseContract is the synthetic V00 contract: a replace-whole-map member (the "env" key is the one mutable key, every other
// key is carried and must be preserved, "managed" is reserved) and a scalar member whose only observed path is volatile.
func baseContract() map[string]any {
	return map[string]any{
		"kind": realizationrel.KindContract, "contract_id": "synthetic-m5", "version": "1.0.0", "serializer_id": realizationrel.SerializerCanonicalV1,
		"measured": realizationrel.MeasuredSynthetic,
		"members": []any{
			map[string]any{"body_member": "freeformTags", "covers": []any{"tags.*"}, "semantics": realizationrel.SemReplaceWholeMap, "unchanged": realizationrel.UnchangedCarry,
				"mutable": []any{"freeformTags.env"}, "carried": []any{"freeformTags.*"}, "reserved": []any{"freeformTags.managed"}, "volatile": []any{}},
			map[string]any{"body_member": "lifecycleState", "covers": []any{"lifecycle_state"}, "semantics": realizationrel.SemReplaceScalar, "unchanged": realizationrel.UnchangedOmit,
				"mutable": []any{}, "carried": []any{"lifecycleState"}, "reserved": []any{}, "volatile": []any{"lifecycle_state"}},
		},
	}
}

// newSpec returns the V00 baseline.
func newSpec() *spec {
	return &spec{
		approverRoles: []string{"change:approve"},
		v1Revoked:     []string{hx("1")}, v2Revoked: []string{hx("1"), hx("2")}, v1Min: -1, v2Min: -1,
		issuedVersion: 1,
		apNB:          "2026-12-12T10:05:00Z", apNA: "2026-12-12T11:00:00Z",
		decNB: "2026-12-12T10:00:00Z", decNA: "2026-12-12T13:00:00Z",
		authorizedAt: "2026-12-12T10:30:00Z",
		observe1: map[string]any{"kind": "CICObservationEvidenceV0", "etag": "etag-1",
			"observed": map[string]any{"tags.env": "drift", "tags.team": "net", "lifecycle_state": "AVAILABLE"}},
		observe2: map[string]any{"kind": "CICObservationEvidenceV0", "etag": "etag-2",
			"observed": map[string]any{"tags.env": "prod", "tags.team": "net", "lifecycle_state": "AVAILABLE"}},
		scs: map[string]any{"kind": "CICSCSV1", "changes": map[string]any{"tags.env": map[string]any{"from": "drift", "to": "prod"}},
			"preserve": map[string]any{"tags.team": "net"}},
		contract:    baseContract(),
		sent:        []byte(`{"freeformTags":{"env":"prod","team":"net"}}`),
		otherLedger: true, ledgerStatus: 200,
	}
}

// bundle builds a trust bundle with the approver and the writer authorities.
func bundle(t *testing.T, version int, approver, writer tkey, roles []string, revoked []string, min int) []byte {
	t.Helper()
	rs := roles
	if rs == nil {
		rs = []string{}
	}
	doc := map[string]any{
		"kind": "CICTrustBundle", "bundle_version": version, "issued_at": "2026-12-01T10:00:00Z",
		"authorities": []any{
			map[string]any{"key_id": approver.id, "roles": rs},
			map[string]any{"key_id": writer.id, "roles": []string{"change:write"}},
		},
		"accepted_profiles": []any{map[string]any{"id": "cic:oci@1.0.0", "digest": hx("a")}},
	}
	if revoked != nil {
		sorted := append([]string(nil), revoked...)
		sort.Strings(sorted)
		doc["revoked_approvals"] = sorted
	}
	if min >= 0 {
		doc["min_approval_bundle_version"] = min
	}
	return jb(t, doc)
}

// ledgerLine is one ledger line in the field order of pkg/approvalledger.
type ledgerLine struct {
	Seq      uint64 `json:"seq"`
	State    string `json:"state"`
	Approval string `json:"approval_digest"`
	Decision string `json:"decision_digest"`
	Target   string `json:"target"`
	Status   int    `json:"status,omitempty"`
	ETag     string `json:"etag,omitempty"`
	OPC      string `json:"opc_request_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Prev     string `json:"prev_digest"`

	Creates  bool   `json:"creates,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	Evidence string `json:"evidence_digest,omitempty"`
	Document string `json:"resolution_digest,omitempty"`
	Resolver string `json:"resolver_approval_digest,omitempty"`
}

// built is a package ready to verify, with the pieces a test may want to read.
type built struct {
	fs       fstest.MapFS
	files    map[string][]byte
	pol      Policy
	approver tkey
	writer   tkey
	apDigest string
	decRaw   []byte
}

var (
	testApprover, testWriter tkey
	keysReady                bool
)

// build assembles the package of s, signing the Approval and recomputing every dependent digest honestly.
func build(t *testing.T, s *spec) *built {
	t.Helper()
	if !keysReady {
		testApprover, testWriter, keysReady = newKey(t), newKey(t), true
	}
	approver, writer := testApprover, testWriter
	v1 := bundle(t, 1, approver, writer, s.approverRoles, s.v1Revoked, s.v1Min)
	d1 := sha256Hex(v1)

	cdig, err := realizationrel.DigestOf(jb(t, s.contract))
	require.NoError(t, err)
	obs1, scsRaw := jb(t, s.observe1), jb(t, s.scs)
	dec := map[string]any{
		"kind": approval.KindDecision, "scs_digest": sha256Hex(scsRaw), "observe_digest": sha256Hex(obs1), "etag": "etag-1",
		"target":                 map[string]any{"operation": "update-resource", "resource_id": "res-1", "binding_digest": hx("3")},
		"member_contract_digest": cdig, "derivation_id": realizationrel.DerivationID,
		"not_before": s.decNB, "not_after": s.decNA, "bundle_version": s.issuedVersion,
	}
	if s.decMut != nil {
		s.decMut(dec)
	}
	decRaw := jb(t, dec)
	decDigest := sha256Hex(decRaw)
	issuedDigest := d1
	if s.issuedDigest != "" {
		issuedDigest = s.issuedDigest
	}
	pl := approval.Payload{DecisionDigest: decDigest, ApproverKeyID: approver.id, BundleVersion: s.issuedVersion, BundleDigest: issuedDigest,
		NotBefore: mustTime(t, s.apNB), NotAfter: mustTime(t, s.apNA), Nonce: "nonce-0123456789abcdef"}
	msg, err := pl.SignedMessage()
	require.NoError(t, err)
	apRaw, err := approval.Marshal(pl, approver.sign(t, msg))
	require.NoError(t, err)
	apDigest, err := pl.Digest()
	require.NoError(t, err)
	if s.apPostSign != nil {
		apRaw = s.apPostSign(apRaw)
	}
	if s.decPostSign != nil {
		decRaw = s.decPostSign(decRaw)
	}

	v2rev := append([]string(nil), s.v2Revoked...)
	if s.revokeApproval {
		v2rev = append(v2rev, apDigest)
	}
	sort.Strings(v2rev)
	v2 := bundle(t, 2, approver, writer, s.approverRoles, v2rev, s.v2Min)
	d2 := sha256Hex(v2)

	prr := canonicalPRRDigest([]byte(`{"freeformTags":{"env":"prod","team":"net"}}`))
	var sentCanon []byte
	if body, derr := decodeObject(s.sent); derr == nil {
		sentCanon, _ = canonicalBytes(body)
	}
	actual := canonicalPRRDigest(sentCanon)
	rec := map[string]any{
		"kind": "CICM5RecordV0", "approval_digest": apDigest, "decision_digest": decDigest, "authorized_at": s.authorizedAt,
		"bundle_version": 2, "bundle_digest": d2, "revokes_digest": sha256Hex(jb(t, orEmpty(v2rev))),
		"member_contract_digest": cdig, "if_match": "etag-1", "serializer_id": realizationrel.SerializerCanonicalV1,
		"expected_prr_digest": prr, "actual_prr_digest": actual, "request_body_sha256": sha256Hex(s.sent), "signed_at": "2026-12-12T10:30:01Z",
	}
	if s.recMut != nil {
		s.recMut(rec)
	}

	// the ledger: an earlier execution of another Approval, then this one
	target := "update-resource|res-1"
	var lines [][]byte
	prev := genesisDigest
	add := func(l ledgerLine) {
		l.Seq, l.Prev = uint64(len(lines)+1), prev
		b := jb(t, l)
		lines = append(lines, b)
		prev = sha256Hex(b)
	}
	var h2 string
	if s.otherLedger {
		add(ledgerLine{State: "RESERVED", Approval: hx("a"), Decision: hx("b"), Target: "update-resource|res-0"})
		add(ledgerLine{State: "COMPLETED", Approval: hx("a"), Decision: hx("b"), Target: "update-resource|res-0", Status: 200, ETag: "etag-0", OPC: "opc-0"})
		h2 = prev
	}
	for _, p := range s.prior {
		add(p)
	}
	add(ledgerLine{State: "RESERVED", Approval: apDigest, Decision: decDigest, Target: target})
	add(ledgerLine{State: "COMPLETED", Approval: apDigest, Decision: decDigest, Target: target, Status: s.ledgerStatus, ETag: "etag-2", OPC: "opc-1"})
	ledger := []byte(string(joinLines(lines)))
	hwSeq := int64(len(lines))
	hw := jb(t, map[string]any{"seq": hwSeq, "head_digest": prev})

	files := map[string][]byte{
		"decision.json": decRaw, "approval.json": apRaw, "record.json": jb(t, rec), "scs.json": scsRaw, "contract.json": jb(t, s.contract),
		"observe1.json": obs1, "observe2.json": jb(t, s.observe2), "sent_body.bin": s.sent,
		"execute_result.json": jb(t, map[string]any{"kind": "CICM5ExecuteResultV0", "status": 200, "etag": "etag-2", "opc_request_id": "opc-1", "date": "Sat, 12 Dec 2026 10:30:01 GMT"}),
		"ledger.log":          ledger, "ledger.highwater": hw,
		"history.json":   jb(t, map[string]any{"admission_history": []any{map[string]any{"version": 1, "digest": d1}, map[string]any{"version": 2, "digest": d2}}}),
		"bundles/1.json": v1, "bundles/2.json": v2,
		"keys.json":      jb(t, map[string]string{approver.id: base64.StdEncoding.EncodeToString(approver.spki), writer.id: base64.StdEncoding.EncodeToString(writer.spki)}),
		"logs/relay.log": []byte("relay: request accepted status=200 target=res-1\n"),
	}
	if s.measurement != nil {
		files["measurement.json"] = jb(t, s.measurement)
	}
	if !s.noSet {
		ours := map[string]any{"approval_digest": apDigest, "ledger_seq": hwSeq, "ledger_head": prev}
		var set []map[string]any
		if s.otherLedger {
			set = append(set, map[string]any{"approval_digest": hx("a"), "ledger_seq": 2, "ledger_head": h2})
		}
		set = append(set, ours)
		if s.setMut != nil {
			set = s.setMut(set, [2]int64{2, hwSeq})
		}
		files["evidence_set.json"] = jb(t, map[string]any{"executions": set})
	}
	man := map[string]any{"format": FormatID}
	if s.manifest != nil {
		man = s.manifest
	}
	files["manifest.json"] = jb(t, man)
	if s.filesMut != nil {
		s.filesMut(files)
	}
	if _, ok := files["proof.json"]; !ok {
		files["proof.json"] = proofFor(t, files, s.dropProofStep)
	}

	pol := Policy{PinnedCurrentBundleDigest: d2, WriterKeyID: writer.id, PinnedContractDigests: []string{cdig}, RecordSignedAt: true}
	if s.polMut != nil {
		s.polMut(&pol, approver, writer)
	}
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: v}
	}
	return &built{fs: m, files: files, pol: pol, approver: approver, writer: writer, apDigest: apDigest, decRaw: decRaw}
}

// orEmpty returns a non-nil slice.
func orEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// joinLines joins ledger lines, each ending in a newline.
func joinLines(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	return out
}

// mustTime parses a closed-form time.
func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err, s)
	return tm
}

// proofFor builds the proof.json of the given files (a step may be dropped to model a gap).
func proofFor(t *testing.T, files map[string][]byte, drop string) []byte {
	t.Helper()
	link := "CICM5PROOFv0"
	var steps []any
	for _, ps := range proofSteps {
		if ps.step == drop {
			continue
		}
		d := sha256Hex(files[ps.file])
		steps = append(steps, map[string]any{"step": ps.step, "digest": d})
		link = proofLink(link, ps.step, d)
	}
	return jb(t, map[string]any{"kind": "CICM5ProofV0", "steps": steps, "head": link})
}

// check runs the verifier on b.
func (b *built) check() Result { return Verify(b.fs, b.pol) }

// need fails the test unless the result is a refusal with code.
func need(t *testing.T, r Result, code string) {
	t.Helper()
	require.False(t, r.Accepted, "expected refusal %s, got ACCEPTED (checks %v)", code, r.Checks)
	require.Equal(t, code, r.Code, "detail: %s", r.Detail)
}

// accept fails the test unless the result is ACCEPTED.
func accept(t *testing.T, r Result) {
	t.Helper()
	require.True(t, r.Accepted, "refused %s: %s (after %v)", r.Code, r.Detail, r.Checks)
	require.Empty(t, r.Code)
}
