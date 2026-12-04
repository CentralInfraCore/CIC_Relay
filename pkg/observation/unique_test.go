// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package observation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"centralrelay/pkg/realization"
	"centralrelay/pkg/strictjson"
)

func TestAnAnswerWithARepeatedKeyIsNotAnObservation(t *testing.T) {
	rules := &Rules{Kinds: []KindRules{{Kind: "k"}}}
	scope := realization.Context{ScopeID: "s"}
	good := `{"state":{"id":"r","compartmentId":"s"},"provider_metadata":{"resource_id":"r"}}`
	_, err := Accept(rules, "k", "r", scope, Outcome{Result: []byte(good)})
	assert.NoError(t, err)
	deep := strings.Repeat("[", strictjson.MaxDepth) + strings.Repeat("]", strictjson.MaxDepth)
	for name, result := range map[string]string{
		"in the state":     strings.Replace(good, `"id":"r",`, `"id":"other","id":"r",`, 1),
		"in the answer":    strings.Replace(good, `{"state"`, `{"state":{},"state"`, 1),
		"too deep to read": strings.Replace(good, `{"state"`, `{"x":`+deep+`,"state"`, 1),
	} {
		_, err := Accept(rules, "k", "r", scope, Outcome{Result: []byte(result)})
		assert.ErrorContains(t, err, CodeResultInvalid+": the observe result is ambiguous", name)
	}
}
