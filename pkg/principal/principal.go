// Package principal is the one contract of who counts as an authenticated principal, for the host that authorizes a step
// and for the verifier that judges the recorded decision.
package principal

import "strings"

// The known principal types.
const (
	// TypeHuman is an interactive person.
	TypeHuman = "human"
	// TypeService is a dedicated, authenticated service identity.
	TypeService = "service"
	// TypeAgent is a delegated agent acting for someone else.
	TypeAgent = "agent"
	// TypeSharedBearer is the shared API token identity, which does not distinguish callers.
	TypeSharedBearer = "shared-bearer-token"
)

// ValidType reports whether t is one of the known principal types.
func ValidType(t string) bool {
	switch t {
	case TypeHuman, TypeService, TypeAgent, TypeSharedBearer:
		return true
	}
	return false
}

// Authenticated reports whether the parts name an authenticated principal: an id, a method without the separator of the
// recorded form, and a known type or none.
func Authenticated(typ, id, method string) bool {
	return id != "" && method != "" && !strings.Contains(method, "/") && (typ == "" || ValidType(typ))
}

// AuthenticatedRecord judges the recorded form "type:id/method" by the same rule. Anything else, "unavailable" and the
// empty string included, names nobody.
func AuthenticatedRecord(s string) bool {
	typ, rest, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	at := strings.LastIndex(rest, "/")
	if at == -1 {
		return false // no method part
	}
	return Authenticated(typ, rest[:at], rest[at+1:])
}
