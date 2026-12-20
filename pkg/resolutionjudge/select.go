package resolutionjudge

import (
	"encoding/json"

	"centralrelay/pkg/hostsign"
)

// SameJSON reports whether two JSON values are the same document, numbers compared by their written form (hostsign.SameJSON).
func SameJSON(a, b json.RawMessage) bool { return hostsign.SameJSON(a, b) }

// SelectUnique is the select-unique rule of an effective-configuration profile (hostsign.SelectUnique): the o1verify check of an
// observation and the adoption of an object that already exists both derive a relation by this one function.
func SelectUnique(list []map[string]json.RawMessage, where, require map[string]json.RawMessage, pick, pattern string) (json.RawMessage, bool) {
	return hostsign.SelectUnique(list, where, require, pick, pattern)
}
