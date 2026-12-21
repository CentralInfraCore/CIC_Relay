package realizationrel

// This file holds the few accessors and checks the relay runtime (M5 WP5) needs on top of the WP3 derivation: the digest of
// an observed projection, the digest of a candidate body, the contract's measurement fields, and the carried-subset check on
// the bytes that are about to be sent. Nothing here changes a WP3 rule.

// ObservedDigest is the observe_digest a Decision carries: sha256 of the canonical bytes of the observed projection after
// it is normalized in the closed value model (valid concrete paths, integer-only numbers). The same projection always has
// the same digest, whatever order or spelling it arrived in.
func ObservedDigest(observedIn map[string]any) (string, error) {
	n, err := normalizeObserved(observedIn)
	if err != nil {
		return "", err
	}
	b, err := canonicalBytes(n)
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// CandidatePRRDigest returns the canonical_prr_digest of a module's candidate body: the digest the host computes from what
// the module offered, to be compared with the one it derived itself. The candidate is parsed strictly, as in Compare.
func CandidatePRRDigest(candidate []byte) (string, error) {
	cand, err := parseBody(candidate)
	if err != nil {
		return "", err
	}
	canon, err := canonicalBytes(cand)
	if err != nil {
		return "", refuse(CodeCompareMalformed, "candidate body: %v", err)
	}
	return canonicalPRRDigest(canon), nil
}

// MeasurementEvidenceDigest is the measurement_evidence_digest the contract carries ("" when it carries none).
func (a *Admitted) MeasurementEvidenceDigest() string { return a.c.MeasurementEvidenceDigest }

// BodyMemberSemantics maps every body member of the contract to its declared semantics.
func (a *Admitted) BodyMemberSemantics() map[string]string {
	out := make(map[string]string, len(a.c.Members))
	for _, m := range a.c.Members {
		out[m.BodyMember] = m.Semantics
	}
	return out
}

// CheckEmittedCarried enforces carried is a subset of preserve on the bytes that are about to be sent, independently of the
// derivation that produced them: every value in the body whose provider path the contract classes as carried must be in
// the SCS preserve set with exactly that value, otherwise it is refused with DERIVE_CARRIED_NOT_PRESERVED. A body member the
// contract does not name, or a member of the wrong shape, is refused as well.
func CheckEmittedCarried(a *Admitted, sent []byte, scsIn *SCS) error {
	body, err := parseBody(sent)
	if err != nil {
		return err
	}
	scs, err := scsIn.normalize()
	if err != nil {
		return err
	}
	check := func(m *Member, provider, logical string, v any) error {
		class, _ := m.classify(provider)
		if class != ClassCarried {
			return nil
		}
		// a carried value is repeated from the preserve set; one a create SETS is the SCS's own addition (an update can change no carried
		// path: the derivation refused that before anything was built)
		if ch, added := scs.Changes[logical]; added && ch.HasTo && !ch.HasFrom && eq(ch.To, v) {
			return nil
		}
		pv, ok := scs.Preserve[logical]
		if !ok || !eq(pv, v) {
			return refuse(CodeDeriveCarriedNotPres, "the emitted body carries %q, which the SCS preserve set does not hold with that value", logical)
		}
		return nil
	}
	for _, name := range sortedKeys(body) {
		m := a.member(name)
		if m == nil {
			return refuse(CodeCompareUnknownMember, "the emitted body has member %q, which no contract member names", name)
		}
		if m.Semantics == SemReplaceScalar {
			if err := check(m, name, m.Covers[0], body[name]); err != nil {
				return err
			}
			continue
		}
		obj, ok := body[name].(map[string]any)
		if !ok {
			return refuse(CodeCompareWrongSemantics, "the emitted body member %q is not an object", name)
		}
		prefix := m.Covers[0][:len(m.Covers[0])-1] // keeps the dot
		for _, key := range sortedKeys(obj) {
			if err := check(m, name+"."+key, prefix+key, obj[key]); err != nil {
				return err
			}
		}
	}
	return nil
}
