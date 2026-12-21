// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	"centralrelay/pkg/strictjson"
)

// The host and the offline verifier read the same list bytes: the host's unique-key rule says what the verifier's does, on every shape of
// document that matters (repeats at any depth, in a list element, none, trailing bytes, broken documents).
func TestTheHostsUniqueKeyRuleIsTheVerifiersOnTheDocumentsThatMatter(t *testing.T) {
	for _, doc := range []string{
		`[]`, `[{"a":1,"b":2}]`, `[{"a":1,"a":2}]`, `{"a":{"b":1,"b":2}}`, `{"a":[{"b":1},{"b":2}]}`, `[{"a":1},{"a":1}]`, `{"a":1}{"a":2}`, `[`, ``,
		`{"a":1,}`, `[{"a":{"x":1},"b":{"x":2}}]`, `{"a":1,"A":2}`, `null`, `[1,2,3]`, `{"a":1} x`, `{"":1,"":2}`,
	} {
		assert.Equal(t, strictjson.Unique([]byte(doc)) == nil, UniqueKeys([]byte(doc)), doc)
	}
}

func TestSelectUniqueNeedsOneMatchAndTheRequirementsAndTheForm(t *testing.T) {
	list := func(s string) []map[string]json.RawMessage {
		var l []map[string]json.RawMessage
		assert.NoError(t, json.Unmarshal([]byte(s), &l))
		return l
	}
	where := map[string]json.RawMessage{"k": json.RawMessage(`"x"`)}
	v, ok := SelectUnique(list(`[{"k":"x","p":"ocid1.a"},{"k":"y","p":"ocid1.b"}]`), where, nil, "p", "^ocid1")
	assert.True(t, ok)
	assert.Equal(t, `"ocid1.a"`, string(v))
	for name, c := range map[string]struct{ l, req, pick, pat string }{
		"two matches":          {`[{"k":"x","p":"a"},{"k":"x","p":"b"}]`, ``, "p", ""},
		"no match":             {`[{"k":"y","p":"a"}]`, ``, "p", ""},
		"a failed requirement": {`[{"k":"x","p":"a","n":1}]`, `{"n":0}`, "p", ""},
		"a missing member":     {`[{"k":"x"}]`, ``, "p", ""},
		"the wrong form":       {`[{"k":"x","p":"a"}]`, ``, "p", "^ocid1"},
	} {
		var req map[string]json.RawMessage
		if c.req != "" {
			assert.NoError(t, json.Unmarshal([]byte(c.req), &req))
		}
		_, ok := SelectUnique(list(c.l), where, req, c.pick, c.pat)
		assert.False(t, ok, name)
	}
}
