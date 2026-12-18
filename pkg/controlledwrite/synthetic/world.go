package synthetic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/releaseadmission"
	"centralrelay/pkg/trustbundle"
)

// Key is a throw-away P-256 key of the synthetic world.
type Key struct {
	priv *ecdsa.PrivateKey
	// ID is the key_id: sha256 of the DER SubjectPublicKeyInfo.
	ID string
	// SPKI is the DER SubjectPublicKeyInfo.
	SPKI []byte
}

// NewKey generates a throw-away key.
func NewKey(t testing.TB) Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Key{priv: k, ID: releaseadmission.KeyID(der), SPKI: der}
}

// Sign signs msg as pkg/approval's ECDSAP256Verifier verifies it.
func (k Key) Sign(t testing.TB, msg []byte) []byte {
	t.Helper()
	d := sha256.Sum256(msg)
	s, err := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// T0 is the start of the synthetic Decision window; the host clock of the world is T0 + 30 minutes.
var T0 = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// profileDigest is the one accepted profile pin every synthetic bundle carries.
const profileDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// World is a synthetic trust world driven through the same data path the relay uses: a bundle is admitted (Admit), its exact
// bytes are retained (RetainedStore.Put) and the state is committed (Commit) and read back; the verification View is built
// only by trustbundle.ViewFrom from what that path leaves behind.
type World struct {
	T        testing.TB
	Approver Key
	Writer   Key
	Other    Key
	Verifier approval.ECDSAP256Verifier
	// StatePath is the trust-bundle state file; Store the retained bundle bytes.
	StatePath string
	Store     *trustbundle.RetainedStore
	State     trustbundle.State
	Current   *trustbundle.Admitted
	// Now is the host clock.
	Now time.Time
}

// NewWorld returns a world with an approver key (change:approve), a writer key (change:write) and no admitted bundle.
func NewWorld(t testing.TB) *World {
	t.Helper()
	dir := t.TempDir()
	store, err := trustbundle.NewRetainedStore(filepath.Join(dir, "retained"))
	if err != nil {
		t.Fatal(err)
	}
	w := &World{T: t, Approver: NewKey(t), Writer: NewKey(t), Other: NewKey(t), StatePath: filepath.Join(dir, "tb-state.json"), Store: store, Now: T0.Add(30 * time.Minute)}
	w.Verifier = approval.ECDSAP256Verifier{SPKI: map[string][]byte{w.Approver.ID: w.Approver.SPKI, w.Writer.ID: w.Writer.SPKI, w.Other.ID: w.Other.SPKI}}
	return w
}

// BundleJSON builds a trust bundle where the approver holds change:approve and the writer change:write. A nil revoked omits the
// member; minApproval < 0 omits min_approval_bundle_version.
func (w *World) BundleJSON(version int, revoked []string, minApproval int) string {
	s := `{"kind":"CICTrustBundle","bundle_version":` + strconv.Itoa(version) + `,"issued_at":"2026-12-12T09:00:00Z","authorities":[` +
		`{"key_id":"` + w.Approver.ID + `","roles":["change:approve"]},{"key_id":"` + w.Writer.ID + `","roles":["change:write"]}],` +
		`"accepted_profiles":[{"id":"cic:syn@1.0.0","digest":"` + profileDigest + `"}]`
	if revoked != nil {
		b, _ := json.Marshal(revoked)
		s += `,"revoked_approvals":` + string(b)
	}
	if minApproval >= 0 {
		s += `,"min_approval_bundle_version":` + strconv.Itoa(minApproval)
	}
	return s + "}"
}

// Admit runs a bundle through the relay's data path: Admit under a pin of its own digest, retain its bytes, Commit, reload.
func (w *World) Admit(raw string) error {
	w.T.Helper()
	adm, err := trustbundle.Admit([]byte(raw), trustbundle.Policy{PinnedDigest: trustbundle.Digest([]byte(raw))}, w.State, w.Now)
	if err != nil {
		return err
	}
	if err := w.Store.Put(adm, []byte(raw)); err != nil {
		w.T.Fatal(err)
	}
	if _, err := trustbundle.Commit(w.StatePath, w.State, adm); err != nil {
		w.T.Fatal(err)
	}
	st, err := trustbundle.LoadState(w.StatePath)
	if err != nil {
		w.T.Fatal(err)
	}
	w.State, w.Current = st, adm
	return nil
}

// MustAdmit is Admit that fails the test on a refusal and returns the admitted bundle.
func (w *World) MustAdmit(raw string) *trustbundle.Admitted {
	w.T.Helper()
	if err := w.Admit(raw); err != nil {
		w.T.Fatal(err)
	}
	return w.Current
}

// View builds the verification view with trustbundle.ViewFrom from the world's admitted bundle, state and retained bytes.
func (w *World) View() (approval.View, error) {
	return trustbundle.ViewFrom(w.Current, w.State, w.Store.Lookup, w.Verifier, w.Writer.ID), nil
}

// ContractDoc returns the synthetic member contract document: a replace-whole-map member (labels), a merge-keys member
// (options) and a replace-scalar member (size). It is marked synthetic.
func ContractDoc() map[string]any {
	return map[string]any{
		"kind": realizationrel.KindContract, "contract_id": "synthetic-rr", "version": "1.0.0", "serializer_id": realizationrel.SerializerCanonicalV1,
		"measured": realizationrel.MeasuredSynthetic,
		"members": []any{
			map[string]any{"body_member": "labels", "covers": []any{"tags.*"}, "semantics": realizationrel.SemReplaceWholeMap, "unchanged": realizationrel.UnchangedCarry,
				"mutable": []any{"labels.env"}, "carried": []any{"labels.*"}, "reserved": []any{"labels.managed"}, "volatile": []any{"tags.stamp"}},
			map[string]any{"body_member": "options", "covers": []any{"opts.*"}, "semantics": realizationrel.SemMergeKeys, "unchanged": realizationrel.UnchangedOmit,
				"mutable": []any{"options.*"}, "carried": []any{}, "reserved": []any{"options.locked"}, "volatile": []any{}},
			map[string]any{"body_member": "size", "covers": []any{"capacity"}, "semantics": realizationrel.SemReplaceScalar, "unchanged": realizationrel.UnchangedOmit,
				"mutable": []any{"size"}, "carried": []any{}, "reserved": []any{}, "volatile": []any{}},
		},
	}
}

// Bytes marshals v as JSON, failing the test on error.
func Bytes(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Scenario is one complete, valid request of the synthetic world: the Decision, the Approval, the SCS, the observe#1
// projection and the module's proposed request. Every field can be replaced by a test before Execute; Resign rebuilds the
// Decision and the Approval from the current SCS, observation and contract.
type Scenario struct {
	W        *World
	P        *Provider
	Contract *realizationrel.Admitted
	Target   controlledwrite.Target
	Input    controlledwrite.Input
	// Decision is the Decision document; a test may change a member before Resign.
	Decision map[string]any
	// SCS is the SCS document and Observed the observe#1 projection the scenario was built from.
	SCS      map[string]any
	Observed map[string]any
	// ApprovalNonce distinguishes two Approvals of one Decision.
	ApprovalNonce string
}

// NewScenario builds the standard scenario at the world's current bundle: change labels.env drift -> prod, preserve the other
// labels, and a module that proposes exactly the derived body.
func NewScenario(w *World, p *Provider, contract *realizationrel.Admitted) *Scenario {
	w.T.Helper()
	s := &Scenario{W: w, P: p, Contract: contract, ApprovalNonce: "nonce-0123456789ab"}
	s.Target = controlledwrite.Target{Operation: "update-synthetic", Method: "PUT", PathTemplate: PathTemplate, BindingDigest: "sha256:" + strings.Repeat("7", 64)}
	s.Observed = p.Observe()
	s.SCS = map[string]any{
		"kind": realizationrel.KindSCS,
		"changes": map[string]any{
			"tags.env": map[string]any{"from": "drift", "to": "prod"},
		},
		"preserve": map[string]any{"tags.team": "net", "tags.extra": "x", "tags.stamp": "t1"},
	}
	s.Resign()
	return s
}

// Resign rebuilds the Decision (digests from the scenario's SCS, observation and contract; etag from the provider) and an
// Approval signed by the approver under the world's current bundle, and the module's proposed request from the derivation.
func (s *Scenario) Resign() {
	s.W.T.Helper()
	t := s.W.T
	scsRaw, obsRaw := Bytes(t, s.SCS), Bytes(t, s.Observed)
	scs, err := realizationrel.ParseSCS(scsRaw)
	if err != nil {
		t.Fatal(err)
	}
	scsDigest, err := scs.Digest()
	if err != nil {
		t.Fatal(err)
	}
	obs, err := realizationrel.ParseObserved(obsRaw)
	if err != nil {
		t.Fatal(err)
	}
	obsDigest, err := realizationrel.ObservedDigest(obs)
	if err != nil {
		t.Fatal(err)
	}
	s.Decision = map[string]any{
		"kind": approval.KindDecision, "scs_digest": scsDigest, "observe_digest": obsDigest, "etag": s.P.ETag(),
		"target":                 map[string]any{"operation": s.Target.Operation, "resource_id": ResourceID, "binding_digest": s.Target.BindingDigest},
		"member_contract_digest": s.Contract.Digest(), "derivation_id": realizationrel.DerivationID,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": s.W.Current.Version,
	}
	s.Input.SCSRaw, s.Input.ObservedRaw = scsRaw, obsRaw
	body := ""
	if exp, err := realizationrel.Derive(s.Contract, obs, scs); err == nil {
		body = string(exp.CanonicalBytes)
	}
	s.Input.Module = controlledwrite.ModuleRequest{
		Method: s.Target.Method, Path: strings.Replace(PathTemplate, controlledwrite.ResourcePlaceholder, ResourceID, 1),
		Headers: map[string]string{"if-match": s.P.ETag()}, Body: []byte(body),
	}
	s.SignDecision()
}

// SignDecision marshals the scenario's Decision and signs an Approval of it with the approver key under the current bundle.
func (s *Scenario) SignDecision() {
	s.W.T.Helper()
	t := s.W.T
	s.Input.DecisionRaw = Bytes(t, s.Decision)
	dec, err := approval.ParseDecision(s.Input.DecisionRaw)
	if err != nil {
		return // a malformed Decision is a test's deliberate input; the Approval then names nothing
	}
	dd, err := dec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	s.Input.ApprovalRaw = s.ApprovalFor(dd, s.W.Approver, s.W.Approver.ID)
}

// ApprovalFor signs an Approval of decisionDigest with signer, claiming approverID, under the world's current bundle.
func (s *Scenario) ApprovalFor(decisionDigest string, signer Key, approverID string) []byte {
	s.W.T.Helper()
	t := s.W.T
	p := approval.Payload{ApproverKeyID: approverID, BundleVersion: s.W.Current.Version, BundleDigest: s.W.Current.Digest, DecisionDigest: decisionDigest,
		NotBefore: T0.Add(5 * time.Minute), NotAfter: T0.Add(60 * time.Minute), Nonce: s.ApprovalNonce}
	msg, err := p.SignedMessage()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := approval.Marshal(p, signer.Sign(t, msg))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ApprovalDigest is the approval_digest of the scenario's current Approval.
func (s *Scenario) ApprovalDigest() string {
	s.W.T.Helper()
	ap, err := approval.ParseApproval(s.Input.ApprovalRaw)
	if err != nil {
		s.W.T.Fatal(err)
	}
	d, err := ap.Payload.Digest()
	if err != nil {
		s.W.T.Fatal(err)
	}
	return d
}

// PinnedContract admits the synthetic contract document through controlledwrite.AdmitContract under a pin of its own digest.
func PinnedContract(t testing.TB, doc map[string]any) (*realizationrel.Admitted, []byte, []string) {
	t.Helper()
	raw := Bytes(t, doc)
	d, err := realizationrel.DigestOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	pins := []string{d}
	a, err := controlledwrite.AdmitContract(raw, pins, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a, raw, pins
}
