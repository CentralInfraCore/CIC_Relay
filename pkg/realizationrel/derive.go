package realizationrel

import (
	"sort"
	"strings"
)

// DerivationID names this derivation algorithm; a Decision carries it as derivation_id, so a change of the rules below
// is a new id and cannot silently reinterpret an old Decision.
const DerivationID = "cic-derive-v2"

// PRRDomain prefixes the canonical body bytes in canonical_prr_digest. Without it the digest would equal
// request_body_sha256 whenever the serializer is the canonical one, and two different claims would share one value.
const PRRDomain = "CICPRRv1\n"

// BodyDigests are the two separate digests of one request body and the serializer that links them (12/2).
type BodyDigests struct {
	// CanonicalPRR is sha256 of PRRDomain + the canonical bytes of the logical body.
	CanonicalPRR string `json:"canonical_prr_digest"`
	// RequestBodySHA256 is sha256 of the exact bytes sent.
	RequestBodySHA256 string `json:"request_body_sha256"`
	// SerializerID is the serializer that turned the canonical value into the sent bytes.
	SerializerID string `json:"serializer_id"`
}

// ExpectedRequest is the request body the host derived. Value is the logical body; it is the host's, never a module's.
type ExpectedRequest struct {
	Value              map[string]any
	CanonicalBytes     []byte
	CanonicalPRRDigest string

	meta map[string]*derivedMember
}

// derivedMember is what Derive keeps per body member for the later Compare: its semantics and the key sets involved.
type derivedMember struct {
	semantics string
	changed   map[string]bool // body keys the SCS changes (map members)
	observed  map[string]bool // body keys observed under the member (map members)
}

// canonicalPRRDigest returns the digest of the canonical bytes under the PRRDomain prefix, the canonical_prr_digest.
func canonicalPRRDigest(canonical []byte) string { return sha([]byte(PRRDomain + string(canonical))) }

// checked is the result of checking an SCS against an observation: the changes grouped by member.
type checked struct {
	byMember map[string]map[string]Change // body_member -> logical path -> change
}

// check applies rules R1-R4 and F1 to the SCS and the observation: every path is covered, every change is mutable and
// not stale, every preserve value is as observed, and no path is both changed and preserved.
//
// create is true when the object does not exist yet: a create-only path may then be set as well as a mutable one, and so may a
// carried one (the value an update has to send again unchanged: the host's correlation marker is such a value). For an update a
// create-only path and a carried path are not changeable.
func (a *Admitted) check(observed map[string]any, scs *SCS, create bool) (*checked, error) {
	if len(scs.Changes) == 0 {
		return nil, refuse(CodeDeriveNoChanges, "the SCS has no change")
	}
	res := &checked{byMember: map[string]map[string]Change{}}
	for _, p := range sortedKeys(scs.Changes) {
		ch := scs.Changes[p]
		m := a.memberFor(p)
		if m == nil {
			return nil, refuse(CodeDerivePathUncovered, "change path %q is covered by no member", p)
		}
		class, _ := m.classify(m.toProvider(p))
		if class == ClassCreateOnly && !create {
			return nil, refuse(CodeDeriveCreateOnly, "change path %q is create-only: it is set when the object is created, not changed by an update", p)
		}
		if class != ClassMutable && !(create && (class == ClassCreateOnly || class == ClassCarried)) {
			return nil, refuse(CodeDeriveNotMutable, "change path %q is not mutable (class %q)", p, class)
		}
		cur, has := observed[p]
		if has != ch.HasFrom || (has && !eq(cur, ch.From)) {
			return nil, refuse(CodeDeriveStale, "change path %q: the observed value is not the approved from", p)
		}
		if ch.HasFrom && ch.HasTo && eq(ch.From, ch.To) {
			return nil, refuse(CodeDeriveNoop, "change path %q does not change anything", p)
		}
		if res.byMember[m.BodyMember] == nil {
			res.byMember[m.BodyMember] = map[string]Change{}
		}
		res.byMember[m.BodyMember][p] = ch
	}
	for _, p := range sortedKeys(scs.Preserve) {
		if a.memberFor(p) == nil {
			return nil, refuse(CodeDerivePathUncovered, "preserve path %q is covered by no member", p)
		}
		if _, ok := scs.Changes[p]; ok {
			return nil, refuse(CodeDerivePreserveConflict, "path %q is both changed and preserved", p)
		}
		cur, has := observed[p]
		if !has || !eq(cur, scs.Preserve[p]) {
			return nil, refuse(CodeDerivePreserveMismatch, "preserve path %q differs from the observed value", p)
		}
	}
	return res, nil
}

// Derive computes the request body the SCS allows from the observation, by the declared semantics of each member
// (11/F2). It is deterministic: its result does not depend on map iteration or on the order anything was listed in.
// A member without a change is part of the body only if the contract says "carry" (and then only with what it carries);
// every carried value in the body must be in the SCS preserve set (DERIVE_CARRIED_NOT_PRESERVED).
func Derive(a *Admitted, observedIn map[string]any, scsIn *SCS) (*ExpectedRequest, error) {
	return deriveFor(a, observedIn, scsIn, false)
}

// deriveFor is Derive for an update (create false) or for a create (create true, observed empty).
func deriveFor(a *Admitted, observedIn map[string]any, scsIn *SCS, create bool) (*ExpectedRequest, error) {
	observed, err := normalizeObserved(observedIn)
	if err != nil {
		return nil, err
	}
	scs, err := scsIn.normalize()
	if err != nil {
		return nil, err
	}
	groups, err := a.check(observed, scs, create)
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	meta := map[string]*derivedMember{}
	for i := range a.c.Members {
		m := &a.c.Members[i]
		changes := groups.byMember[m.BodyMember]
		if len(changes) == 0 && m.Unchanged != UnchangedCarry {
			continue // the authenticated contract says an unchanged member is omitted
		}
		val, emit, dm, err := deriveMember(m, changes, observed, scs)
		if err != nil {
			return nil, err
		}
		if !emit {
			continue
		}
		meta[m.BodyMember] = dm
		body[m.BodyMember] = val
	}
	canon, err := canonicalBytes(body)
	if err != nil {
		return nil, err
	}
	return &ExpectedRequest{Value: body, CanonicalBytes: canon, CanonicalPRRDigest: canonicalPRRDigest(canon), meta: meta}, nil
}

// requirePreserved enforces carried is a subset of preserve: a value the body carries unchanged from the observation must be
// in the SCS preserve set (check has already refused a preserve entry that differs from the observation). It runs on the
// derivation inputs, never on a module's body.
func requirePreserved(scs *SCS, logical string) error {
	if _, ok := scs.Preserve[logical]; !ok {
		return refuse(CodeDeriveCarriedNotPres, "path %q is carried unchanged into the body but is not in the SCS preserve set", logical)
	}
	return nil
}

// deriveMember derives the value of one body member. A member with no change is derived only when the contract says
// "carry": a whole-map member then repeats every observed key (so replacing it loses nothing), a merge-keys member its carried
// keys and a scalar member its carried value; when nothing is carried the member is not emitted.
func deriveMember(m *Member, changes map[string]Change, observed map[string]any, scs *SCS) (any, bool, *derivedMember, error) {
	name := m.BodyMember
	dm := &derivedMember{semantics: m.Semantics, changed: map[string]bool{}, observed: map[string]bool{}}
	switch m.Semantics {
	case SemReplaceWholeMap:
		out := map[string]any{}
		for _, p := range sortedKeys(observed) {
			if !matches(m.Covers[0], p) {
				continue
			}
			pp := m.toProvider(p)
			class, ok := m.classify(pp)
			if !ok {
				return nil, false, nil, refuse(CodeDeriveUnclassified, "observed path %q (provider %q) is in no class", p, pp)
			}
			if class == ClassCreateOnly {
				return nil, false, nil, refuse(CodeDeriveCreateOnlyInReplace, "observed path %q is create-only and a whole-map update would have to send it again or drop it", p)
			}
			if class == ClassReserved {
				return nil, false, nil, refuse(CodeDeriveReservedInBody, "observed path %q is reserved and a whole-map body would drop it", p)
			}
			if class == ClassCarried {
				if err := requirePreserved(scs, p); err != nil {
					return nil, false, nil, err
				}
			}
			key := pp[len(name)+1:]
			out[key] = observed[p]
			dm.observed[key] = true
		}
		for _, p := range sortedKeys(changes) {
			key := m.toProvider(p)[len(name)+1:]
			dm.changed[key] = true
			if changes[p].HasTo {
				out[key] = changes[p].To
			} else {
				delete(out, key)
			}
		}
		return out, true, dm, nil
	case SemMergeKeys:
		out := map[string]any{}
		for p, ch := range changes {
			key := m.toProvider(p)[len(name)+1:]
			if !ch.HasTo {
				return nil, false, nil, refuse(CodeDeriveUnrepresentable, "path %q: a merge-keys body cannot remove a key", p)
			}
			out[key] = ch.To
			dm.changed[key] = true
		}
		for _, p := range sortedKeys(observed) {
			if !matches(m.Covers[0], p) {
				continue
			}
			pp := m.toProvider(p)
			key := pp[len(name)+1:]
			dm.observed[key] = true
			if len(changes) == 0 {
				if class, _ := m.classify(pp); class == ClassCarried {
					if err := requirePreserved(scs, p); err != nil {
						return nil, false, nil, err
					}
					out[key] = observed[p]
				}
			}
		}
		return out, len(changes) > 0 || len(out) > 0, dm, nil
	case SemReplaceScalar:
		for _, ch := range changes { // exactly one path is covered
			if !ch.HasTo {
				return nil, false, nil, refuse(CodeDeriveUnrepresentable, "member %q: a scalar body cannot remove its value", name)
			}
			return ch.To, true, dm, nil
		}
		if v, has := observed[m.Covers[0]]; has {
			if class, _ := m.classify(name); class == ClassCarried {
				if err := requirePreserved(scs, m.Covers[0]); err != nil {
					return nil, false, nil, err
				}
				return v, true, dm, nil
			}
		}
		return nil, false, nil, nil
	default:
		return nil, false, nil, refuse(CodeContractUnmeasured, "member %q has unmeasured semantics", name) // unreachable after Admit
	}
}

// Serialize turns a canonical body value into the exact bytes to send, by the serializer the contract pins.
func Serialize(a *Admitted, value any) ([]byte, error) {
	switch a.c.SerializerID {
	case SerializerCanonicalV1:
		n, err := normalizeValue(value, 0)
		if err != nil {
			return nil, reclass(CodeCompareMalformed, "value", err)
		}
		return canonicalBytes(n)
	default:
		return nil, refuse(CodeSerializerMismatch, "serializer %q is not known", a.c.SerializerID)
	}
}

// ComputeDigests returns the serialized bytes of the value and its two digests with the serializer id.
func ComputeDigests(a *Admitted, value any) (BodyDigests, []byte, error) {
	canon, err := canonicalBytes(value)
	if err != nil {
		return BodyDigests{}, nil, err
	}
	sent, err := Serialize(a, value)
	if err != nil {
		return BodyDigests{}, nil, err
	}
	return BodyDigests{CanonicalPRR: canonicalPRRDigest(canon), RequestBodySHA256: sha(sent), SerializerID: a.c.SerializerID}, sent, nil
}

// Sendable is what Compare lets through: the bytes the host produced from its own derivation, and their digests.
type Sendable struct {
	Bytes   []byte
	Digests BodyDigests
}

// parseBody decodes a candidate body in the closed value model and refuses anything that is not a JSON object.
func parseBody(raw []byte) (map[string]any, error) {
	v, err := decodeValue(raw)
	if err != nil {
		return nil, reclass(CodeCompareMalformed, "candidate body", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, refuse(CodeCompareMalformed, "candidate body is not a JSON object")
	}
	return m, nil
}

// Compare checks a module's candidate body against the derived one. The candidate is parsed strictly (duplicate keys are
// refused), canonicalised and compared by digest; on a match the bytes to send are the host's own serialization of the
// derived value, so the module's spelling is never sent. A candidate that differs is refused with a specific code, never corrected.
func Compare(a *Admitted, e *ExpectedRequest, candidate []byte) (*Sendable, error) {
	cand, err := parseBody(candidate)
	if err != nil {
		return nil, err
	}
	canon, err := canonicalBytes(cand)
	if err != nil {
		return nil, refuse(CodeCompareMalformed, "candidate body: %v", err)
	}
	if canonicalPRRDigest(canon) != e.CanonicalPRRDigest {
		return nil, a.diagnose(e, cand)
	}
	d, sent, err := ComputeDigests(a, e.Value)
	if err != nil {
		return nil, err
	}
	return &Sendable{Bytes: sent, Digests: d}, nil
}

// diagnose names the first difference between a candidate and the derived body; reserved paths come first, then unknown
// members, then each member in name order.
func (a *Admitted) diagnose(e *ExpectedRequest, cand map[string]any) error {
	names := sortedKeys(cand)
	for _, name := range names {
		m := a.member(name)
		if m == nil {
			continue
		}
		if m.Semantics == SemReplaceScalar {
			if c, _ := m.classify(name); c == ClassReserved {
				return refuse(CodeCompareReservedPath, "body member %q is reserved", name)
			}
			continue
		}
		if obj, ok := cand[name].(map[string]any); ok {
			for _, k := range sortedKeys(obj) {
				if c, _ := m.classify(name + "." + k); c == ClassReserved {
					return refuse(CodeCompareReservedPath, "body path %q is reserved", name+"."+k)
				}
			}
		}
	}
	for _, name := range names {
		if a.member(name) == nil {
			return refuse(CodeCompareUnknownMember, "body member %q is in no member of the contract", name)
		}
	}
	all := map[string]bool{}
	for n := range cand {
		all[n] = true
	}
	for n := range e.Value {
		all[n] = true
	}
	for _, name := range sortedKeys(all) {
		cv, inCand := cand[name]
		dv, inDer := e.Value[name]
		switch {
		case inCand && !inDer:
			return refuse(CodeCompareExtraKey, "body member %q is not derived (no approved change)", name)
		case !inCand && inDer:
			return refuse(CodeCompareMissingKey, "body member %q is missing", name)
		}
		dm := e.meta[name]
		cobj, cIsObj := cv.(map[string]any)
		dobj, dIsObj := dv.(map[string]any)
		if cIsObj != dIsObj {
			return refuse(CodeCompareWrongSemantics, "body member %q has the wrong shape for %s", name, dm.semantics)
		}
		if !cIsObj {
			if !eq(cv, dv) {
				return refuse(CodeCompareValueDiffers, "body member %q differs", name)
			}
			continue
		}
		var missing, extra []string
		for k := range dobj {
			if _, ok := cobj[k]; !ok {
				missing = append(missing, k)
			}
		}
		for k := range cobj {
			if _, ok := dobj[k]; !ok {
				extra = append(extra, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		if dm.semantics == SemReplaceWholeMap && len(dm.changed) > 0 && len(missing) > 0 && len(extra) == 0 && len(cobj) == len(dm.changed) && onlyChanged(cobj, dm.changed) {
			return refuse(CodeCompareWrongSemantics, "member %q carries only the changed keys, but its semantics is %s", name, dm.semantics)
		}
		if dm.semantics == SemMergeKeys && len(extra) > 0 && allIn(extra, dm.observed) && len(missing) == 0 {
			return refuse(CodeCompareWrongSemantics, "member %q carries unchanged keys, but its semantics is %s", name, dm.semantics)
		}
		if len(extra) > 0 {
			return refuse(CodeCompareExtraKey, "member %q has extra key %q", name, extra[0])
		}
		if len(missing) > 0 {
			return refuse(CodeCompareMissingKey, "member %q is missing key %q", name, missing[0])
		}
		for _, k := range sortedKeys(dobj) {
			if !eq(cobj[k], dobj[k]) {
				return refuse(CodeCompareValueDiffers, "member %q key %q differs", name, k)
			}
		}
	}
	return refuse(CodeCompareDigestMismatch, "the candidate differs from the derived body in a way no specific check names")
}

// onlyChanged reports whether every key of obj is one of the changed keys.
func onlyChanged(obj map[string]any, changed map[string]bool) bool {
	for k := range obj {
		if !changed[k] {
			return false
		}
	}
	return true
}

// allIn reports whether every key is present in set.
func allIn(keys []string, set map[string]bool) bool {
	for _, k := range keys {
		if !set[k] {
			return false
		}
	}
	return true
}

// VerifySent is the verifier's check of a preserved request: the recorded serializer is the pinned one (M64), the sent
// bytes are exactly the serialization of their own canonical value (M63), the canonical digest is the derived one and the
// recorded one, and the recorded request_body_sha256 is the digest of the sent bytes.
func VerifySent(a *Admitted, expectedCanonicalPRR string, sent []byte, rec BodyDigests) error {
	if rec.SerializerID != a.c.SerializerID {
		return refuse(CodeSerializerMismatch, "the record says serializer %q, the contract pins %q", rec.SerializerID, a.c.SerializerID)
	}
	body, err := parseBody(sent)
	if err != nil {
		return err
	}
	want, err := Serialize(a, body)
	if err != nil {
		return err
	}
	if string(want) != string(sent) {
		return refuse(CodeSentNotSerialization, "the sent bytes are not the %s serialization of their canonical value", a.c.SerializerID)
	}
	canon, err := canonicalBytes(body)
	if err != nil {
		return err
	}
	got := canonicalPRRDigest(canon)
	if got != expectedCanonicalPRR {
		return refuse(CodeCompareDigestMismatch, "the sent body's canonical digest is not the derived one")
	}
	if rec.CanonicalPRR != got || rec.RequestBodySHA256 != sha(sent) {
		return refuse(CodeRecordMismatch, "a recorded digest does not match the sent bytes")
	}
	return nil
}

// projection returns the observed values over the contract's mutable and carried paths and the SCS's preserve paths,
// without the volatile ones (A6, 11/F6).
func (a *Admitted) projection(observed map[string]any, preserve map[string]any) map[string]any {
	out := map[string]any{}
	for p, v := range observed {
		m := a.memberFor(p)
		if m == nil {
			continue
		}
		if m.isVolatile(p) {
			continue
		}
		if _, ok := preserve[p]; ok {
			out[p] = v
		} else if class, _ := m.classify(m.toProvider(p)); class == ClassMutable || class == ClassCarried || class == ClassCreateOnly {
			out[p] = v
		}
	}
	return out
}

// PostStateMatches checks the semantic identity of the write (A6): the projection of observe#2 equals the projection of
// observe#1 with only the SCS's changes applied. observe#1 is checked against the SCS first, exactly as Derive does.
func PostStateMatches(a *Admitted, observe1In, observe2In map[string]any, scsIn *SCS) error {
	obs1, err := normalizeObserved(observe1In)
	if err != nil {
		return err
	}
	obs2, err := normalizeObserved(observe2In)
	if err != nil {
		return err
	}
	scs, err := scsIn.normalize()
	if err != nil {
		return err
	}
	if _, err := a.check(obs1, scs, false); err != nil {
		return err
	}
	want := a.projection(obs1, scs.Preserve)
	for p, ch := range scs.Changes {
		if m := a.memberFor(p); m != nil {
			if m.isVolatile(p) {
				continue
			}
		}
		if ch.HasTo {
			want[p] = ch.To
		} else {
			delete(want, p)
		}
	}
	got := a.projection(obs2, scs.Preserve)
	all := map[string]bool{}
	for p := range want {
		all[p] = true
	}
	for p := range got {
		all[p] = true
	}
	var bad []string
	for _, p := range sortedKeys(all) {
		w, inW := want[p]
		g, inG := got[p]
		if inW != inG || (inW && !eq(w, g)) {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		return refuse(CodePostStateMismatch, "observe#2 differs from observe#1 plus the changes at %s", strings.Join(bad, ", "))
	}
	return nil
}

// isVolatile reports whether the logical path matches one of the member's volatile patterns.
func (m *Member) isVolatile(logical string) bool {
	for _, vp := range m.Volatile {
		if matches(vp, logical) {
			return true
		}
	}
	return false
}

// DeriveCreateID names the derivation of the body of a create. A CreateDecision carries it as derivation_id, so it cannot be
// mistaken for the update derivation, whose rules differ: there is no observation to start from.
const DeriveCreateID = "cic-derive-create-v1"

// DeriveDeleteID names the derivation of the request of a delete. A DeleteDecision carries it as derivation_id. There is no body to
// derive: the request is the pinned DELETE on the named object, conditional on the etag of the checked prior state.
const DeriveDeleteID = "cic-derive-delete-v1"

// DeriveCreate computes the request body of a create from the SCS alone. Nothing exists yet, so the observation is empty and
// the update rules do the rest: every change must be an add (an SCS that names a "from" is stale against an empty
// observation), every changed path must be mutable, and a preserve entry has nothing to be equal to, so none is accepted.
// A path of a KindContractV3 member that is create-only may be set here; under a KindContract member it is not expressible
// and is refused as not mutable, never sent.
func DeriveCreate(a *Admitted, scsIn *SCS) (*ExpectedRequest, error) {
	return deriveFor(a, map[string]any{}, scsIn, true)
}
