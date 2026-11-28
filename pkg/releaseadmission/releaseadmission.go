// Package releaseadmission is the common release-admission semantics (O-6; contract: release-admission-contract-draft, A1..A4),
// as a Go package the Relay can use. A release is admitted ONLY IF every mandatory claim holds:
//
//	bundle        the trust bundle comes from the OPERATOR trust domain: pinned by digest there, not older than the operator's minimum
//	authenticity  A1: every required role is signed by an authorised signer, chained to an anchor of that bundle, over the artifact
//	identity      A2: the content identity (digest of the parsed spec) and the artifact identity (digest of the exact bytes)
//	freshness     A3: a ReleaseStatusHead that is current, not replayed, not forked, complete and anchored on first admission
//	applicability A4: the latest ReleaseStatus of THIS CONTENT allows it (status is scoped to content, not to one artifact)
//
// Every claim is evaluated independently; the returned code is the diagnostic of the highest-priority failing claim, never a
// replacement for the full requirement. A bundle never authenticates itself with the roots it carries, and the authority of a
// ReleaseStatus issuer comes from the bundle (release-status:issue), never from what a record claims about itself.
//
// What this package does and does not do. It is the SEMANTICS, ported from the reference model and checked against it on shared
// vectors. Signature verification is not performed here: a signature is taken as already verified by the caller's cryptography
// (Signature.Verified), because the canonical byte form and the real signing are review-bound and signing is HOLD. The digests
// use the reference's placeholder canonical form (CanonicalDigest), not a normative one. Deviations from the reference, all fail
// closed: a malformed head timestamp is a refusal instead of an exception, and a spec containing floats, timestamps or non-string
// keys has no determinable content digest.
package releaseadmission

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Roles and codes.
const (
	// RequiredCapability is the authority a ReleaseStatus issuer must hold in the bundle.
	RequiredCapability = "release-status:issue"
	// RotationCapability is the authority a key must hold to rotate the trust bundle.
	RotationCapability = "trust-rotation"
	// Skew is how far in the future a head may be issued.
	Skew = 5 * time.Minute
)

// ClaimOrder is the logical priority of the claims (not the call order).
var ClaimOrder = []string{"bundle", "authenticity", "identity", "freshness", "applicability"}

// tsRE is the strict timestamp form.
var tsRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// ParseTS parses the strict RFC 3339 UTC form `YYYY-MM-DDTHH:MM:SSZ` (no fraction, no offset).
func ParseTS(s string) (time.Time, error) {
	if !tsRE.MatchString(s) {
		return time.Time{}, fmt.Errorf("not a UTC timestamp: %q", s)
	}
	return time.Parse("2006-01-02T15:04:05Z", s)
}

// --- generic document access (the inputs are decoded JSON; a missing or mistyped member is a structural failure) ---

// doc is a decoded JSON object.
type doc = map[string]any

// get follows a path of object members; ok is false if any step is missing or not an object.
func get(v any, path ...string) (any, bool) {
	for _, k := range path {
		m, ok := v.(doc)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

// getStr reads a string member at a path.
func getStr(v any, path ...string) (string, bool) {
	x, ok := get(v, path...)
	s, isStr := x.(string)
	return s, ok && isStr
}

// getInt reads an integer member at a path.
func getInt(v any, path ...string) (int64, bool) {
	x, ok := get(v, path...)
	if !ok {
		return 0, false
	}
	n, isNum := x.(json.Number)
	if !isNum {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

// Decode decodes one JSON document with numbers kept as literals.
func Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// --- ReleaseStatus records and the head ---

// State is what an admitting party persists: the highest head it accepted (the anti-replay high-water mark).
type State struct {
	HighWaterSequence int64
	// HighWaterRoot is the root digest of that head; "" when none was accepted.
	HighWaterRoot string
}

// Policy is the operator's head policy.
type Policy struct {
	// MaxAge bounds now - issued_at of a head.
	MaxAge time.Duration
	// MinimumHeadSequence anchors a verifier's FIRST admission.
	MinimumHeadSequence int64
}

// chainKey is the chain key of a record: (schema, content_digest). Status is scoped to CONTENT, not to one artifact.
func chainKey(rec any) (string, string, bool) {
	s, ok1 := getStr(rec, "subject", "content", "schema")
	d, ok2 := getStr(rec, "subject", "content", "content_digest")
	return s, d, ok1 && ok2
}

// isDigest reports whether s has the sha256:<64 hex> length and prefix.
func isDigest(s string) bool { return strings.HasPrefix(s, "sha256:") && len(s) == 71 }

// validateRecord returns "" when the record is structurally acceptable, else the reason code. issuerOK decides issuer authority.
func validateRecord(rec any, issuerOK func(rec any) bool) string {
	if k, ok := getStr(rec, "kind"); !ok || k != "ReleaseStatus" {
		return "INVALID_RECORD"
	}
	status, ok := getStr(rec, "status")
	if !ok || (status != "applicable" && status != "restricted" && status != "not-applicable") {
		return "INVALID_RECORD"
	}
	if status != "applicable" {
		if r, has := get(rec, "reason"); !has || isEmpty(r) {
			return "INVALID_RECORD"
		}
	}
	cd, ok1 := getStr(rec, "subject", "content", "content_digest")
	ad, ok2 := getStr(rec, "subject", "artifact", "artifact_digest")
	if !ok1 || !ok2 || !isDigest(cd) || !isDigest(ad) {
		return "INVALID_RECORD"
	}
	if seq, ok := getInt(rec, "sequence"); !ok || seq < 1 {
		return "INVALID_RECORD"
	}
	if ef, ok := getStr(rec, "effective_from"); !ok {
		return "INVALID_RECORD"
	} else if _, err := ParseTS(ef); err != nil {
		return "INVALID_RECORD"
	}
	if !issuerOK(rec) {
		return "INVALID_ISSUER"
	}
	return ""
}

// isEmpty is Python truthiness for the members the record check reads.
func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// checkChain: per (schema, content_digest) the sequence runs 1..n without gaps and `supersedes` is the digest of the previous
// record. Returns "" or a code.
func checkChain(records []any, issuerOK func(any) bool) string {
	chains := map[[2]string][]any{}
	var order [][2]string
	for _, r := range records {
		if code := validateRecord(r, issuerOK); code != "" {
			return code
		}
		s, d, _ := chainKey(r)
		k := [2]string{s, d}
		if _, seen := chains[k]; !seen {
			order = append(order, k)
		}
		chains[k] = append(chains[k], r)
	}
	for _, k := range order {
		bySeq := map[int64]any{}
		for _, r := range chains[k] {
			seq, _ := getInt(r, "sequence")
			if _, dup := bySeq[seq]; dup {
				return "BAD_CHAIN" // two records with one sequence number
			}
			bySeq[seq] = r
		}
		prev, havePrev := "", false
		for i := int64(1); i <= int64(len(bySeq)); i++ {
			r, present := bySeq[i]
			if !present {
				return "BAD_CHAIN" // a gap
			}
			sup, hasSup := get(r, "supersedes")
			supStr, supIsStr := sup.(string)
			okSup := (!havePrev && hasSup && sup == nil) || (havePrev && supIsStr && supStr == prev)
			if !okSup {
				return "BAD_CHAIN"
			}
			d, err := CanonicalDigest(r)
			if err != nil {
				return "BAD_CHAIN"
			}
			prev, havePrev = d, true
		}
	}
	return ""
}

// RootDigest is the head's root over the ordered record digests (placeholder construction of the reference).
func RootDigest(records []any) (string, error) {
	ds := make([]string, 0, len(records))
	for _, r := range records {
		d, err := CanonicalDigest(r)
		if err != nil {
			return "", err
		}
		ds = append(ds, d)
	}
	sort.Strings(ds)
	list := make([]any, len(ds))
	for i, d := range ds {
		list[i] = d
	}
	return CanonicalDigest(doc{"records": list})
}

// HeadResult is the outcome of a head check; State is the (possibly advanced) verifier state.
type HeadResult struct {
	Code  string
	State State
}

// CheckHead is freshness + anti-replay + anchoring + completeness of a head. Code "OK" is the only success.
func CheckHead(head any, records []any, st State, pol Policy, now time.Time, issuerOK func(any) bool) HeadResult {
	if head == nil {
		return HeadResult{"UNVERIFIED_FRESHNESS", st}
	}
	if code := checkChain(records, issuerOK); code != "" {
		return HeadResult{code, st}
	}
	issuedS, ok1 := getStr(head, "issued_at")
	untilS, ok2 := getStr(head, "valid_until")
	if !ok1 || !ok2 {
		return HeadResult{"INVALID_HEAD", st}
	}
	issued, err1 := ParseTS(issuedS)
	validUntil, err2 := ParseTS(untilS)
	if err1 != nil || err2 != nil {
		return HeadResult{"INVALID_HEAD", st}
	}
	if issued.After(now.Add(Skew)) {
		return HeadResult{"NOT_YET_VALID", st}
	}
	if now.After(validUntil) {
		return HeadResult{"STALE_EXPIRED", st}
	}
	if now.Sub(issued) > pol.MaxAge {
		return HeadResult{"STALE_AGE", st}
	}
	seq, ok := getInt(head, "sequence")
	root, okRoot := getStr(head, "root_digest")
	count, okCount := getInt(head, "record_count")
	if !ok || !okRoot || !okCount {
		return HeadResult{"INVALID_HEAD", st}
	}
	if st.HighWaterSequence != 0 { // a verifier that has seen a head
		if seq < st.HighWaterSequence {
			return HeadResult{"REPLAY", st}
		}
		if seq == st.HighWaterSequence && root != st.HighWaterRoot {
			return HeadResult{"FORK", st}
		}
	} else if seq < pol.MinimumHeadSequence { // first admission: anchored by the trust bundle
		return HeadResult{"UNVERIFIED_FRESHNESS", st}
	}
	want, err := RootDigest(records)
	if err != nil || count != int64(len(records)) || root != want {
		return HeadResult{"ROOT_MISMATCH", st}
	}
	return HeadResult{"OK", State{HighWaterSequence: seq, HighWaterRoot: root}}
}

// Applicability is the admission decision for ANY artifact carrying contentDigest (re-signed files included): admit only with a
// valid head; no record under a valid, complete head means no restriction; otherwise the latest record of this content decides.
func Applicability(schema, contentDigest string, hr HeadResult, records []any) string {
	if hr.Code != "OK" {
		return "FAIL_CLOSED:" + hr.Code
	}
	var latest any
	var latestSeq int64 = -1
	for _, r := range records {
		s, d, _ := chainKey(r)
		if s != schema || d != contentDigest {
			continue
		}
		if seq, _ := getInt(r, "sequence"); seq > latestSeq {
			latest, latestSeq = r, seq
		}
	}
	if latest == nil {
		return "ADMIT"
	}
	status, _ := getStr(latest, "status")
	if v, ok := map[string]string{"applicable": "ADMIT", "restricted": "REFUSE:restricted", "not-applicable": "REFUSE:not-applicable"}[status]; ok {
		return v
	}
	return "REFUSE:unknown"
}

// --- the trust bundle of the release admission, and the whole admission ---

// Bundle is the release-admission trust bundle (anchors, authorities per key, required roles, the first-admission checkpoint).
type Bundle struct {
	// Raw is the bundle as decoded; its digest is over everything except its own `digest` member.
	Raw                 doc
	Version             int64
	Anchors             map[string]bool
	Authorities         map[string][]string
	RequiredRoles       []string
	MinimumHeadSequence int64
}

// ParseBundle reads a decoded bundle; a malformed one is an error (and the admission refuses).
func ParseBundle(v any) (*Bundle, error) {
	m, ok := v.(doc)
	if !ok {
		return nil, fmt.Errorf("the bundle is not an object")
	}
	b := &Bundle{Raw: m, Anchors: map[string]bool{}, Authorities: map[string][]string{}}
	var okV bool
	if b.Version, okV = getInt(m, "version"); !okV {
		return nil, fmt.Errorf("the bundle has no integer version")
	}
	strList := func(x any) ([]string, bool) {
		l, ok := x.([]any)
		if !ok {
			return nil, false
		}
		out := make([]string, len(l))
		for i, e := range l {
			if out[i], ok = e.(string); !ok {
				return nil, false
			}
		}
		return out, true
	}
	anchors, ok := strList(m["anchors"])
	if !ok {
		return nil, fmt.Errorf("the bundle has no anchors list")
	}
	for _, a := range anchors {
		b.Anchors[a] = true
	}
	auth, ok := m["authorities"].(doc)
	if !ok {
		return nil, fmt.Errorf("the bundle has no authorities map")
	}
	for k, v := range auth {
		roles, ok := strList(v)
		if !ok {
			return nil, fmt.Errorf("authorities[%q] is not a list of roles", k)
		}
		b.Authorities[k] = roles
	}
	if b.RequiredRoles, ok = strList(m["required_roles"]); !ok {
		return nil, fmt.Errorf("the bundle has no required_roles")
	}
	if b.MinimumHeadSequence, ok = getInt(m, "initial_checkpoint", "min_head_sequence"); !ok {
		return nil, fmt.Errorf("the bundle has no initial_checkpoint.min_head_sequence")
	}
	return b, nil
}

// Digest is the bundle's digest over everything except its own `digest` member.
func (b *Bundle) Digest() (string, error) {
	c := doc{}
	for k, v := range b.Raw {
		if k != "digest" {
			c[k] = v
		}
	}
	return CanonicalDigest(c)
}

// holds reports whether the bundle grants key the role.
func (b *Bundle) holds(key, role string) bool {
	for _, r := range b.Authorities[key] {
		if r == role {
			return true
		}
	}
	return false
}

// Operator is what the operator pins; none of it is read from the bundle.
type Operator struct {
	PinnedBundleDigest   string
	MinimumBundleVersion int64
}

// Signature is one signature on an artifact. Verified is the caller's cryptographic verdict (the signature value verifies under
// the signer's key over Signs); this package does not verify signatures.
type Signature struct {
	Role         string
	Signer       string
	Chain        []string
	Signs        string
	Verified     bool
	CertNotAfter string
}

// Artifact is the released bytes and its signatures.
type Artifact struct {
	Payload    string
	Signatures []Signature
}

// Input is everything one admission needs.
type Input struct {
	Artifact Artifact
	Schema   string
	Records  []any
	Head     any
	Bundle   *Bundle
	Operator Operator
	State    State
	Policy   Policy
	Now      time.Time
	// TimeEvidence maps a signer to a trustworthy time at which its signature existed (nil: none).
	TimeEvidence map[string]string
}

// Result is the admission verdict.
type Result struct {
	Admitted       bool
	Code           string
	Claims         map[string]string
	ContentDigest  string
	ArtifactDigest string
	State          State
}

// bundleClaim: the bundle must be the one the operator pinned, and not older than the operator's minimum.
func bundleClaim(b *Bundle, op Operator) string {
	d, err := b.Digest()
	if err != nil || d != op.PinnedBundleDigest {
		return "BUNDLE_NOT_PINNED"
	}
	if b.Version < op.MinimumBundleVersion {
		return "BUNDLE_STALE"
	}
	return "OK"
}

// sha is the sha256:<hex> of a string's bytes.
func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// authenticityClaim is A1: every required role is signed by an authorised signer chained to an anchor of the pinned bundle.
func authenticityClaim(a Artifact, b *Bundle, now time.Time, evidence map[string]string) string {
	digest := sha(a.Payload)
	for _, role := range b.RequiredRoles {
		var s *Signature
		for i := range a.Signatures {
			if a.Signatures[i].Role == role {
				s = &a.Signatures[i]
				break
			}
		}
		if s == nil {
			return "SIGNATURE_MISSING"
		}
		if !b.holds(s.Signer, role) {
			return "SIGNER_NOT_AUTHORIZED"
		}
		if len(s.Chain) == 0 || !b.Anchors[s.Chain[len(s.Chain)-1]] {
			return "UNTRUSTED_ANCHOR" // a root embedded in the artifact is not enough
		}
		if s.Signs != digest || !s.Verified {
			return "SIGNATURE_INVALID"
		}
		notAfter, err := ParseTS(s.CertNotAfter)
		if err != nil {
			return "SIGNATURE_INVALID"
		}
		if now.After(notAfter) {
			ev, has := evidence[s.Signer]
			if !has {
				return "UNVERIFIED_TIME" // no trustworthy time evidence: the historical claim is not verified
			}
			t, err := ParseTS(ev)
			if err != nil || t.After(notAfter) {
				return "CERT_EXPIRED_AS_OF"
			}
		}
	}
	return "OK"
}

// toCanonicalValue converts a YAML-decoded value into the canonical-form domain; ok=false when a value has no exact counterpart
// (floats, timestamps, non-string keys): the content digest is then undetermined, never guessed.
func toCanonicalValue(v any) (any, bool) {
	switch t := v.(type) {
	case nil, bool, string:
		return t, true
	case int:
		return json.Number(fmt.Sprint(t)), true
	case int64:
		return json.Number(fmt.Sprint(t)), true
	case uint64:
		return json.Number(fmt.Sprint(t)), true
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			c, ok := toCanonicalValue(e)
			if !ok {
				return nil, false
			}
			out[i] = c
		}
		return out, true
	case map[string]any:
		out := doc{}
		for k, e := range t {
			c, ok := toCanonicalValue(e)
			if !ok {
				return nil, false
			}
			out[k] = c
		}
		return out, true
	}
	return nil, false
}

// identityClaim is A2: the content digest (of the parsed spec) and the artifact digest (of the exact bytes).
func identityClaim(a Artifact) (content string, artifact string, code string) {
	artifact = sha(a.Payload)
	var root map[string]any
	if err := yaml.Unmarshal([]byte(a.Payload), &root); err != nil {
		return "", artifact, "CONTENT_DIGEST_UNDETERMINED"
	}
	spec, ok := root["spec"]
	if !ok {
		return "", artifact, "CONTENT_DIGEST_UNDETERMINED"
	}
	cv, ok := toCanonicalValue(spec)
	if !ok {
		return "", artifact, "CONTENT_DIGEST_UNDETERMINED"
	}
	d, err := CanonicalDigest(doc{"spec": cv})
	if err != nil {
		return "", artifact, "CONTENT_DIGEST_UNDETERMINED"
	}
	return d, artifact, "OK"
}

// Admit evaluates every claim independently and derives the verdict: Admitted only if ALL claims are OK.
func Admit(in Input) Result {
	claims := map[string]string{}
	if in.Bundle == nil {
		for _, c := range ClaimOrder {
			claims[c] = "BUNDLE_NOT_PINNED"
		}
		return Result{Code: "BUNDLE_NOT_PINNED", Claims: claims, State: in.State}
	}
	claims["bundle"] = bundleClaim(in.Bundle, in.Operator)
	claims["authenticity"] = authenticityClaim(in.Artifact, in.Bundle, in.Now, in.TimeEvidence)
	contentDigest, artifactDigest, idCode := identityClaim(in.Artifact)
	claims["identity"] = idCode
	issuerOK := func(rec any) bool {
		key, _ := getStr(rec, "issuer", "key")
		return in.Bundle.holds(key, RequiredCapability)
	}
	pol := in.Policy
	pol.MinimumHeadSequence = in.Bundle.MinimumHeadSequence
	hr := CheckHead(in.Head, in.Records, in.State, pol, in.Now, issuerOK)
	claims["freshness"] = hr.Code
	if hr.Code != "OK" || idCode != "OK" {
		claims["applicability"] = "UNEVALUABLE"
	} else {
		v := Applicability(in.Schema, contentDigest, hr, in.Records)
		if v == "ADMIT" {
			v = "OK"
		}
		claims["applicability"] = v
	}
	res := Result{Claims: claims, ContentDigest: contentDigest, ArtifactDigest: artifactDigest, State: hr.State, Code: "ADMIT", Admitted: true}
	for _, c := range ClaimOrder {
		if claims[c] != "OK" {
			res.Admitted, res.Code = false, claims[c]
			break
		}
	}
	return res
}

// AcceptRotation accepts a new bundle only through the CURRENT bundle's rotation policy: an authorised key, a valid signature
// over the new bundle's digest, no downgrade, and at least one anchor. signs is what the rotation signature covers and
// verified the caller's cryptographic verdict on it.
func AcceptRotation(current *Bundle, authorizedBy, signs string, verified bool, next *Bundle) string {
	if !current.holds(authorizedBy, RotationCapability) {
		return "UNAUTHORIZED_ROTATION"
	}
	d, err := next.Digest()
	if err != nil || !verified || signs != d {
		return "UNAUTHORIZED_ROTATION"
	}
	if next.Version <= current.Version {
		return "ROTATION_DOWNGRADE"
	}
	if len(next.Anchors) == 0 {
		return "ROTATION_EMPTY_ANCHORS"
	}
	return "OK"
}
