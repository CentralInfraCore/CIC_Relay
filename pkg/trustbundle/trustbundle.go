// Package trustbundle admits the operator's trust bundle (O-1 INT-12; contract: release-admission-contract-draft 9.2).
//
// The bundle carries what the relay must take from the operator's trust domain: which signer keys hold module:sign
// (authority bindings) and which ABI profiles are accepted (id, digest). It does NOT authenticate itself: whatever it
// contains, it is only as good as the operator's pin. Admission is therefore four independent checks, in this order,
// each with its own result code:
//
//	BUNDLE_NOT_PINNED  the presented bytes are not the bundle whose sha256 the operator pinned (checked first and on the
//	                   raw bytes: nothing of an unpinned bundle is trusted, not even its version or its age)
//	BUNDLE_INVALID     the pinned bytes do not have the exact wire shape (strict JSON, closed vocabulary, no duplicates)
//	BUNDLE_STALE       bundle_version is below the operator's minimum_bundle_version
//	BUNDLE_ROLLBACK    bundle_version is below the highest version this relay has already admitted (anti-rollback)
//	BUNDLE_CONFLICT    bundle_version equals the highest admitted version but the content differs (TB-01): one version
//	                   names one bundle; re-admitting the same bytes is fine, different bytes under the same version is not
//	BUNDLE_EXPIRED     the bundle is older than the operator's max age, or is issued in the future
//
// Since WP2c the bundle may also carry min_approval_bundle_version (optional, monotone like revoked_approvals), and the
// state keeps an append-only admission history (version -> digest) of the bundles this relay admitted. They give an
// Approval, which stays bound to the bundle it was issued under, two ways to lose its authority without a new binding:
// the approver's current role and the generation floor (see pkg/approval.Verify and ViewFrom).
//
// The first two codes and the minimum version are the draft's; the anti-rollback high-water mark and the age check are the
// owner's INT-12 list (digest pin, minimum version, freshness, anti-rollback) given a code each. The high-water mark
// is advanced by the caller only through Commit, after every check passed, and is persisted atomically.
package trustbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"centralrelay/pkg/abiprofile"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/strictjson"
)

// Kind is the wire kind of the bundle.
const Kind = "CICTrustBundle"

// RoleModuleSign is the authority a signer key must hold to sign module releases (#162 V2b).
const RoleModuleSign = "module:sign"

// RoleVerifierAttest is the authority a key must hold to sign a VerificationResult as the independent verifier (INT-10).
const RoleVerifierAttest = "verifier:attest"

// RoleRecorderAttest is the authority a key must hold to sign a ProofTrace V2 persistence attestation (INT-10).
const RoleRecorderAttest = "recorder:attest"

// RoleReleaseStatusIssue is the authority a key must hold to issue ReleaseStatus records and heads (O-6): the applicability of a
// released artifact is a claim of its own, separate from the artifact's authenticity. It does not imply any signing authority.
const RoleReleaseStatusIssue = "release-status:issue"

// RoleProfileSign is the authority a signer key must hold to sign an ABI-profile artifact (INT-05). It extends the
// closed role vocabulary of the bundle; the profile's signed domain is CICABIPROFv1 (ref 02 section 3).
const RoleProfileSign = "profile:sign"

// RoleChangeApprove is the authority a key must hold to sign an Approval (WP2b; the value is pkg/approval.RoleApprove).
const RoleChangeApprove = approval.RoleApprove

// RoleChangeWrite is the authority of the writer principal (WP2b; the value is pkg/approval.RoleWrite). It never shares a
// key with change:approve, nor with any other authority role.
const RoleChangeWrite = approval.RoleWrite

// MaxClockSkew is how far in the future an issued_at may lie before the bundle is refused.
const MaxClockSkew = 5 * time.Minute

// Result codes.
const (
	// CodeNotPinned: the presented bytes are not the bundle the operator pinned.
	CodeNotPinned = "BUNDLE_NOT_PINNED"
	// CodeInvalid: the bundle does not have the exact wire shape.
	CodeInvalid = "BUNDLE_INVALID"
	// CodeStale: bundle_version is below the operator's minimum.
	CodeStale = "BUNDLE_STALE"
	// CodeRollback: bundle_version is below the highest admitted version.
	CodeRollback = "BUNDLE_ROLLBACK"
	// CodeConflict: the version equals the admitted high-water mark but the digest differs.
	CodeConflict = "BUNDLE_CONFLICT"
	// CodeExpired: the bundle is older than the operator's limit or issued in the future.
	CodeExpired = "BUNDLE_EXPIRED"
	// CodeRevocationsShrink: a bundle above the high-water mark lost an element of the previous revoked_approvals list (B2).
	CodeRevocationsShrink = approvalid.CodeRevocationsShrink
	// CodeMinApprovalLowered: a bundle above the high-water mark lowered min_approval_bundle_version (shared contract, version 5).
	CodeMinApprovalLowered = approvalid.CodeMinApprovalVersionLowered
)

// Error is a named admission failure.
type Error struct {
	Code    string
	Message string
}

// Error renders the code and the message.
func (e *Error) Error() string { return e.Code + ": " + e.Message }

// fail builds a named admission error.
func fail(code, format string, a ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// CodeOf returns the result code of an admission error ("" for any other error).
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

var (
	// digestRE is the closed form of a digest: sha256: and 64 lowercase hex.
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// bundleShape is the exact wire shape of the bundle.
var bundleShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "bundle_version": nil, "issued_at": nil,
		"authorities":       {Elem: &strictjson.Shape{Keys: map[string]*strictjson.Shape{"key_id": nil, "roles": nil}, Required: []string{"key_id", "roles"}}},
		"accepted_profiles": {Elem: &strictjson.Shape{Keys: map[string]*strictjson.Shape{"id": nil, "digest": nil}, Required: []string{"id", "digest"}}},
		// optional: a bundle without the member accepts no evaluator policy; a reader that does not know it refuses the bundle
		"accepted_evaluator_policies": nil,
		// optional (WP2b): the monotone list of revoked approval digests; a bundle without the member revokes nothing; a
		// reader that does not know it refuses the bundle
		"revoked_approvals": nil,
		// optional (WP2c): the generation floor for Approvals; a bundle without the member sets no lower bound; a reader that
		// does not know it refuses the bundle
		"min_approval_bundle_version": nil,
	},
	Required: []string{"kind", "bundle_version", "issued_at", "authorities", "accepted_profiles"},
}

// Policy is what the operator pins; it is not read from the bundle.
type Policy struct {
	// PinnedDigest is the sha256:<hex> of the exact bundle bytes the operator accepts. Required.
	PinnedDigest string
	// MinVersion is minimum_bundle_version: a bundle below it is stale.
	MinVersion uint64
	// MaxAge bounds now - issued_at; zero means no age limit.
	MaxAge time.Duration
}

// State is the relay's persisted admission state.
type State struct {
	// HighWatermark is the highest bundle_version this relay has admitted.
	HighWatermark uint64 `json:"high_watermark"`
	// HighWatermarkDigest is the digest of the bundle admitted at the mark (empty only on a first start, mark 0).
	HighWatermarkDigest string `json:"high_watermark_digest"`
	// Revoked is the revoked_approvals list of the bundle admitted at the mark (WP2b). The member is optional in the state
	// file and omitted while empty, so a state written before WP2b loads as the empty list and a state without revocations
	// is byte-identical to the old shape.
	Revoked []string `json:"revoked_approvals,omitempty"`
	// MinApproval is the min_approval_bundle_version of the bundle admitted at the mark (WP2c); 0 means no bound. Optional in
	// the state file and omitted while 0.
	MinApproval uint64 `json:"min_approval_bundle_version,omitempty"`
	// History is the append-only record of the bundles this relay admitted since WP2c, strictly ascending by version (WP2c).
	// Optional in the state file: a state written before WP2c loads as the empty history, and a bundle admitted earlier has
	// no entry (an Approval issued under it is refused as not provable).
	History []HistoryEntry `json:"admission_history,omitempty"`
}

// HistoryEntry records one admitted bundle: the version and the digest of the exact bytes admitted.
type HistoryEntry struct {
	Version uint64 `json:"version"`
	Digest  string `json:"digest"`
	// Backfilled marks the one migration entry: a bundle admitted before the history existed, recorded when the same bundle
	// (version and digest equal to the persisted high-water state) passed a full admission again. Absent (false) for every
	// bundle recorded at its own admission, so a state written before this member existed reads unchanged.
	Backfilled bool `json:"backfilled,omitempty"`
}

// Backfilled lists the migration entries of the history: the audit view of every bundle whose entry was recorded after its
// admission instead of at it.
func (st State) Backfilled() []HistoryEntry {
	var out []HistoryEntry
	for _, e := range st.History {
		if e.Backfilled {
			out = append(out, e)
		}
	}
	return out
}

// historyDigest returns the recorded digest for version ("" when there is no entry).
func (st State) historyDigest(version uint64) string {
	for _, e := range st.History {
		if e.Version == version {
			return e.Digest
		}
	}
	return ""
}

// Profile is one accepted ABI profile pin.
type Profile struct{ ID, Digest string }

// Admitted is an admitted bundle's content.
type Admitted struct {
	Digest   string
	Version  uint64
	IssuedAt time.Time
	// ModuleSign holds, per signer key_id, whether module:sign is granted.
	ModuleSign map[string]bool
	// ProfileSign holds, per signer key_id, whether profile:sign is granted.
	ProfileSign map[string]bool
	// VerifierAttest holds, per signer key_id, whether verifier:attest is granted.
	VerifierAttest map[string]bool
	// RecorderAttest holds, per signer key_id, whether recorder:attest is granted.
	RecorderAttest map[string]bool
	// ReleaseStatusIssue holds, per signer key_id, whether release-status:issue is granted.
	ReleaseStatusIssue map[string]bool
	// ApproveRole holds, per signer key_id, whether change:approve is granted (WP2b).
	ApproveRole map[string]bool
	// WriteRole holds, per signer key_id, whether change:write is granted (WP2b).
	WriteRole map[string]bool
	// Revoked is the bundle's strictly ascending list of revoked approval digests (WP2b); nil without the member.
	Revoked []string
	// MinApproval is the bundle's min_approval_bundle_version (WP2c); 0 when the member is absent.
	MinApproval uint64
	Profiles    []Profile
	// EvaluatorPolicies are the digests of the evaluator policies this bundle accepts (WP4-POL-2).
	EvaluatorPolicies []string
}

// wire is the decoded bundle, read only after the strict scan.
type wire struct {
	Kind        string `json:"kind"`
	Version     uint64 `json:"bundle_version"`
	IssuedAt    string `json:"issued_at"`
	Authorities []struct {
		KeyID string   `json:"key_id"`
		Roles []string `json:"roles"`
	} `json:"authorities"`
	Profiles []struct {
		ID     string `json:"id"`
		Digest string `json:"digest"`
	} `json:"accepted_profiles"`
	EvaluatorPolicies []string        `json:"accepted_evaluator_policies"`
	Revoked           json.RawMessage `json:"revoked_approvals"`
	MinApproval       json.RawMessage `json:"min_approval_bundle_version"`
}

// Digest is the sha256:<hex> of the raw bundle bytes.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// parse reads the exact wire shape and the content of a bundle. It judges nothing about the bundle's age, version or pin.
func parse(raw []byte) (*Admitted, error) {
	got := Digest(raw)
	if err := strictjson.Scan(raw, bundleShape); err != nil {
		return nil, fail(CodeInvalid, "%v", err)
	}
	var w wire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fail(CodeInvalid, "%v", err)
	}
	if w.Kind != Kind {
		return nil, fail(CodeInvalid, "kind must be %s", Kind)
	}
	issued, err := time.Parse(time.RFC3339, w.IssuedAt)
	if err != nil {
		return nil, fail(CodeInvalid, "issued_at is not RFC 3339: %v", err)
	}
	out := &Admitted{Digest: got, Version: w.Version, IssuedAt: issued, ModuleSign: map[string]bool{}, ProfileSign: map[string]bool{}, VerifierAttest: map[string]bool{}, RecorderAttest: map[string]bool{}, ReleaseStatusIssue: map[string]bool{}, ApproveRole: map[string]bool{}, WriteRole: map[string]bool{}}
	for i, a := range w.Authorities {
		if !digestRE.MatchString(a.KeyID) {
			return nil, fail(CodeInvalid, "authorities[%d].key_id is not sha256:<64 lowercase hex>", i)
		}
		if _, dup := out.ModuleSign[a.KeyID]; dup {
			return nil, fail(CodeInvalid, "authorities[%d]: duplicate key_id", i)
		}
		var module, profile, verifier, recorder, issuer, approve, write bool
		for _, r := range a.Roles {
			switch r {
			case RoleModuleSign:
				module = true
			case RoleProfileSign:
				profile = true
			case RoleVerifierAttest:
				verifier = true
			case RoleRecorderAttest:
				recorder = true
			case RoleReleaseStatusIssue:
				issuer = true
			case RoleChangeApprove:
				approve = true
			case RoleChangeWrite:
				write = true
			default:
				return nil, fail(CodeInvalid, "authorities[%d]: unknown role %q", i, clip(r))
			}
		}
		held := 0
		for _, h := range []bool{module, profile, verifier, recorder, issuer, approve, write} {
			if h {
				held++
			}
		}
		if held > 1 {
			// the seven authority roles attest seven different claims; one key standing behind two of them collapses two
			// responsibilities into one (O-1 key separation)
			return nil, fail(CodeInvalid, "authorities[%d]: a key holds %d authority roles; module:sign, profile:sign, recorder:attest, verifier:attest, release-status:issue, change:approve and change:write need separate keys", i, held)
		}
		out.ModuleSign[a.KeyID] = module
		out.ProfileSign[a.KeyID] = profile
		out.VerifierAttest[a.KeyID] = verifier
		out.RecorderAttest[a.KeyID] = recorder
		out.ReleaseStatusIssue[a.KeyID] = issuer
		out.ApproveRole[a.KeyID] = approve
		out.WriteRole[a.KeyID] = write
	}
	seen := map[string]bool{}
	for i, p := range w.Profiles {
		if !abiprofile.ValidID(p.ID) || !digestRE.MatchString(p.Digest) {
			return nil, fail(CodeInvalid, "accepted_profiles[%d]: id or digest is malformed", i)
		}
		if seen[p.ID] {
			return nil, fail(CodeInvalid, "accepted_profiles[%d]: duplicate profile id", i)
		}
		seen[p.ID] = true
		out.Profiles = append(out.Profiles, Profile{ID: p.ID, Digest: p.Digest})
	}
	seenPolicy := map[string]bool{}
	for i, d := range w.EvaluatorPolicies {
		if !digestRE.MatchString(d) || seenPolicy[d] {
			return nil, fail(CodeInvalid, "accepted_evaluator_policies[%d]: not sha256:<64 lowercase hex>, or listed twice", i)
		}
		seenPolicy[d] = true
		out.EvaluatorPolicies = append(out.EvaluatorPolicies, d)
	}
	if len(w.Revoked) > 0 {
		if string(w.Revoked) == "null" {
			return nil, fail(CodeInvalid, "revoked_approvals is null; omit the member instead")
		}
		var list []string
		if err := json.Unmarshal(w.Revoked, &list); err != nil {
			return nil, fail(CodeInvalid, "revoked_approvals: %v", err)
		}
		if err := checkRevokedList(list); err != nil {
			return nil, fail(CodeInvalid, "revoked_approvals%v", err)
		}
		out.Revoked = list
	}
	if len(w.MinApproval) > 0 {
		if err := json.Unmarshal(w.MinApproval, &out.MinApproval); err != nil || string(w.MinApproval) == "null" {
			return nil, fail(CodeInvalid, "min_approval_bundle_version is not an unsigned integer (omit the member for no bound)")
		}
	}
	return out, nil
}

// Admit checks raw against the operator's policy and the relay's state at time now. It does not change the state.
func Admit(raw []byte, pol Policy, st State, now time.Time) (*Admitted, error) {
	if !digestRE.MatchString(pol.PinnedDigest) {
		return nil, fail(CodeNotPinned, "the operator has not pinned a bundle digest (sha256:<64 lowercase hex>)")
	}
	got := Digest(raw)
	if got != pol.PinnedDigest {
		return nil, fail(CodeNotPinned, "the presented bundle is %s, the operator pinned %s", got, pol.PinnedDigest)
	}
	out, err := parse(raw)
	if err != nil {
		return nil, err
	}
	issued := out.IssuedAt
	if out.Version < pol.MinVersion {
		return nil, fail(CodeStale, "bundle_version %d is below the minimum %d", out.Version, pol.MinVersion)
	}
	if out.Version < st.HighWatermark {
		return nil, fail(CodeRollback, "bundle_version %d is below the highest admitted version %d", out.Version, st.HighWatermark)
	}
	if out.Version == st.HighWatermark && st.HighWatermarkDigest != "" && got != st.HighWatermarkDigest {
		return nil, fail(CodeConflict, "bundle_version %d was admitted as %s, this bundle with the same version is %s", out.Version, st.HighWatermarkDigest, got)
	}
	if out.Version > st.HighWatermark {
		// B2: above the mark the revoked list may only grow; an equal version is the same bytes (checked above)
		if err := approval.CheckRevocationsMonotone(st.Revoked, out.Revoked); err != nil {
			return nil, fail(CodeRevocationsShrink, "%v", err)
		}
		// WP2c: the generation floor only rises
		if out.MinApproval < st.MinApproval {
			return nil, fail(CodeMinApprovalLowered, "min_approval_bundle_version %d is below the admitted %d", out.MinApproval, st.MinApproval)
		}
	}
	if issued.After(now.Add(MaxClockSkew)) {
		return nil, fail(CodeExpired, "issued_at %s is in the future", issued.Format(time.RFC3339))
	}
	if pol.MaxAge > 0 && now.Sub(issued) > pol.MaxAge {
		return nil, fail(CodeExpired, "the bundle is %s old, the maximum is %s", now.Sub(issued).Round(time.Second), pol.MaxAge)
	}
	return out, nil
}

// HistoricalBundles supplies the retained bytes of a bundle this relay admitted earlier; ok is false when it has none. The
// caller owns the storage: the bytes are never trusted, only checked against the digest the admission history recorded.
type HistoricalBundles func(version uint64) (raw []byte, ok bool)

// AdmitHistorical reads the retained bytes of an earlier bundle for the roles it granted. It is NOT an admission: no
// freshness, minimum-version, anti-rollback or pin rule applies to an old bundle. What it does check is that the bytes are
// exactly the bundle the history recorded (digest equal to wantDigest), that they have the strict wire shape, and that the
// version they carry is the recorded one. Nothing it returns may be committed.
func AdmitHistorical(raw []byte, wantVersion uint64, wantDigest string) (*Admitted, error) {
	if !digestRE.MatchString(wantDigest) {
		return nil, fail(CodeNotPinned, "the history digest is not sha256:<64 lowercase hex>")
	}
	if got := Digest(raw); got != wantDigest {
		return nil, fail(CodeNotPinned, "the retained bundle is %s, the admission history recorded %s", got, wantDigest)
	}
	adm, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if adm.Version != wantVersion {
		return nil, fail(CodeConflict, "the retained bundle carries version %d, the admission history recorded it as version %d", adm.Version, wantVersion)
	}
	return adm, nil
}

// checkRevokedList requires closed-form digests in strictly ascending order (which also excludes duplicates): one list has
// exactly one byte form, so a revocation cannot hide in a reordering. The returned error text starts with a separator.
func checkRevokedList(list []string) error {
	for i, d := range list {
		if !digestRE.MatchString(d) {
			return fmt.Errorf("[%d]: not sha256:<64 lowercase hex>", i)
		}
		if i > 0 && list[i-1] >= d {
			return fmt.Errorf("[%d]: not strictly ascending (duplicate or out of order)", i)
		}
	}
	return nil
}

// rolesOf lists, per key, every authority role the bundle grants it.
func rolesOf(adm *Admitted) map[string][]string {
	roles := map[string][]string{}
	for key := range adm.ModuleSign {
		var r []string
		for _, g := range []struct {
			role string
			held map[string]bool
		}{
			{RoleModuleSign, adm.ModuleSign}, {RoleProfileSign, adm.ProfileSign}, {RoleVerifierAttest, adm.VerifierAttest},
			{RoleRecorderAttest, adm.RecorderAttest}, {RoleReleaseStatusIssue, adm.ReleaseStatusIssue},
			{RoleChangeApprove, adm.ApproveRole}, {RoleChangeWrite, adm.WriteRole},
		} {
			if g.held[key] {
				r = append(r, g.role)
			}
		}
		roles[key] = r
	}
	return roles
}

// ViewFrom builds the verification view for pkg/approval.Verify from the admitted current bundle, the relay's persisted
// state (after Commit of adm: the history must contain the current version) and the caller's retained historical bundles.
// Everything in it comes from those; the verifier and the writer principal's key are the relay's own configuration.
//
// The issuance lookup answers only for versions in st.History. For the current version the roles come from adm itself; for
// an older version they come from the retained bytes, which AdmitHistorical checks against the recorded digest. A missing
// lookup, missing bytes or bytes that do not match leave the issuance unavailable, which Verify refuses.
func ViewFrom(adm *Admitted, st State, retained HistoricalBundles, verifier approval.Verifier, writerKeyID string) approval.View {
	history := append([]HistoryEntry(nil), st.History...) // the view owns a copy of the state it was built from
	hs := State{History: history}
	return approval.View{
		BundleVersion:            adm.Version,
		BundleDigest:             adm.Digest,
		Roles:                    rolesOf(adm),
		WriterKeyID:              writerKeyID,
		Revokes:                  append([]string(nil), adm.Revoked...),
		MinApprovalBundleVersion: adm.MinApproval,
		Verifier:                 verifier,
		History: func(version uint64) (approval.Issuance, bool) {
			digest := hs.historyDigest(version)
			if digest == "" {
				return approval.Issuance{}, false
			}
			iss := approval.Issuance{Digest: digest}
			if version == adm.Version {
				if adm.Digest != digest {
					iss.Unavailable = "the admission history records another digest for the current version"
					return iss, true
				}
				iss.Roles = rolesOf(adm)
				return iss, true
			}
			if retained == nil {
				iss.Unavailable = "no source of retained bundles"
				return iss, true
			}
			raw, ok := retained(version)
			if !ok {
				iss.Unavailable = "the retained bundle bytes are missing"
				return iss, true
			}
			old, err := AdmitHistorical(raw, version, digest)
			if err != nil {
				iss.Unavailable = err.Error()
				return iss, true
			}
			iss.Roles = rolesOf(old)
			return iss, true
		},
	}
}

// clip bounds an offending value before it is repeated in an error message.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// stateShape is the exact wire shape of the persisted state.
var stateShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"high_watermark": nil, "high_watermark_digest": nil, "revoked_approvals": nil, "min_approval_bundle_version": nil,
		"admission_history": {Elem: &strictjson.Shape{Keys: map[string]*strictjson.Shape{"version": nil, "digest": nil, "backfilled": nil}, Required: []string{"version", "digest"}}}},
	Required: []string{"high_watermark", "high_watermark_digest"},
}

// LoadState reads the persisted state. A missing file is the zero state (first start); an unreadable or malformed file
// is an error, never a silent reset: resetting the high-water mark would re-open a rollback.
func LoadState(path string) (State, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied state path
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("read trust-bundle state: %w", err)
	}
	if err := strictjson.Scan(data, stateShape); err != nil {
		return State{}, fmt.Errorf("trust-bundle state: %w", err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("trust-bundle state: %w", err)
	}
	if (st.HighWatermark == 0) != (st.HighWatermarkDigest == "") || (st.HighWatermark > 0 && !digestRE.MatchString(st.HighWatermarkDigest)) {
		return State{}, fmt.Errorf("trust-bundle state: the mark and its digest are inconsistent")
	}
	if err := checkRevokedList(st.Revoked); err != nil || (st.HighWatermark == 0 && len(st.Revoked) > 0) {
		return State{}, fmt.Errorf("trust-bundle state: revoked_approvals is malformed or has no mark")
	}
	if st.MinApproval > 0 && st.HighWatermark == 0 {
		return State{}, fmt.Errorf("trust-bundle state: min_approval_bundle_version has no mark")
	}
	for i, e := range st.History {
		switch {
		case e.Version == 0 || !digestRE.MatchString(e.Digest):
			return State{}, fmt.Errorf("trust-bundle state: admission_history[%d] is malformed", i)
		case i > 0 && st.History[i-1].Version >= e.Version:
			return State{}, fmt.Errorf("trust-bundle state: admission_history is not strictly ascending by version")
		case e.Version > st.HighWatermark:
			return State{}, fmt.Errorf("trust-bundle state: admission_history[%d] is above the mark", i)
		case e.Version == st.HighWatermark && e.Digest != st.HighWatermarkDigest:
			return State{}, fmt.Errorf("trust-bundle state: admission_history disagrees with the mark")
		}
	}
	return st, nil
}

// Commit raises the high-water mark to the admitted version, records the bundle in the admission history and persists the
// state atomically (write, sync, rename). It never lowers the mark. Call it only after Admit succeeded.
func Commit(path string, st State, adm *Admitted) (State, error) {
	backfill := false
	if adm.Version <= st.HighWatermark {
		// The same bundle again changes nothing, except that a bundle admitted before WP2c has no history entry yet: record it
		// as a marked migration entry (auditable, idempotent, only the bundle the high-water state itself vouches for).
		backfill = true
		if adm.Version != st.HighWatermark || !digestRE.MatchString(adm.Digest) || adm.Digest != st.HighWatermarkDigest || st.historyDigest(adm.Version) != "" {
			return st, nil
		}
	} else {
		st.HighWatermark = adm.Version
		st.HighWatermarkDigest = adm.Digest
		st.Revoked = append([]string(nil), adm.Revoked...)
		st.MinApproval = adm.MinApproval
	}
	if n := len(st.History); n > 0 && st.History[n-1].Version >= adm.Version {
		return st, fmt.Errorf("trust-bundle state: the admission history is append-only (last version %d, committing %d)", st.History[n-1].Version, adm.Version)
	}
	st.History = append(append([]HistoryEntry(nil), st.History...), HistoryEntry{Version: adm.Version, Digest: adm.Digest, Backfilled: backfill})
	data, err := json.Marshal(st)
	if err != nil {
		return st, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tb-state-*")
	if err != nil {
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	if err := syncFile(tmp); err != nil {
		tmp.Close()
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	// The rename is atomic but not yet durable: the directory entry must reach the disk too (TB-02).
	if err := syncDir(filepath.Dir(path)); err != nil {
		return st, fmt.Errorf("persist trust-bundle state: %w", err)
	}
	return st, nil
}

// syncDir flushes a directory's entries to stable storage.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the directory of the operator-supplied state path
	if err != nil {
		return err
	}
	defer d.Close()
	return syncFile(d)
}

// syncFile flushes a file or a directory to stable storage. It is a variable only so that a test can observe that the
// flush happens, in which order relative to the rename, and that its failure is not swallowed (TB-02): removing an fsync
// is a durability change that no unit test can see on a healthy disk, so the call sequence itself is what is asserted.
var syncFile = func(f *os.File) error { return f.Sync() }

// Lock takes an exclusive, non-blocking lock beside the state file for the duration of one admission (TB-03). The
// supported operating boundary is one relay instance per state file: the lock makes a second instance that starts
// against the same file fail instead of racing the load-admit-commit sequence. It does not make a shared state file a
// supported multi-instance design (see the contract note). The returned function releases the lock.
func Lock(statePath string) (func(), error) {
	f, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("trust-bundle state lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("trust-bundle state %q is locked by another admission (one relay instance per state file): %w", statePath, err)
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
