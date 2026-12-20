// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package realizationrel

import "strings"

// ObservedFromProvider projects the body a provider answered for one object into the logical namespace of the contract: the observed
// projection a Decision binds (its observe_digest) and an SCS is checked against. It is the inverse of the contract's own mapping, and only
// of it: a scalar member's body value becomes its one covered logical path, a map member's every key becomes "<L>.<key>"; a body member the
// contract does not declare is not carried over, and one the contract declares but the body lacks is absent from the projection (an
// absent value is not a null). It decides nothing about what may change: that stays with Derive.
func ObservedFromProvider(a *Admitted, body map[string]any) (map[string]any, error) {
	if a == nil {
		return nil, refuse(CodeObservedMalformed, "no admitted contract to project by")
	}
	out := map[string]any{}
	for i := range a.c.Members {
		m := &a.c.Members[i]
		v, has := body[m.BodyMember]
		if !has {
			continue
		}
		if m.Semantics == SemReplaceScalar {
			out[m.Covers[0]] = v
			continue
		}
		fields, ok := v.(map[string]any)
		if !ok {
			return nil, refuse(CodeObservedMalformed, "body member %q is a map member of the contract and the provider's value is not an object", m.BodyMember)
		}
		prefix := strings.TrimSuffix(m.Covers[0], "*")
		for key, val := range fields {
			out[prefix+key] = val
		}
	}
	return normalizeObserved(out)
}
