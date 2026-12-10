// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"os"
	"strings"
	"testing"

	"centralrelay/pkg/realization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func networkInput(t *testing.T, attributes string) InputMaterial {
	t.Helper()
	read := func(name string) []byte {
		raw, err := os.ReadFile("testdata/network-space/" + name)
		require.NoError(t, err)
		return raw
	}
	return InputMaterial{SchemaYAML: read("schema.yaml"), Correspondence: read("correspondence.yaml"),
		ObjectProjection: []byte(`{"fields":[{"key":"cidr_block","value":"10.0.0.0/16"},{"key":"dns_label","value":"prod"},` +
			`{"key":"secondary_cidr_blocks","value":[{"cidr":"10.1.0.0/16"}]},{"key":"tags","value":[]}]}`),
		Rules: rules(t), Scope: realization.Context{ScopeID: vcnScope},
		OracleResponse: answer(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `",` + attributes + `}`)}
}

// The observed side of a list is derived from the provider attribute, under the schema's names, with the coverage of
// every element field either side names, in path order.
func TestARequestCarriesTheListsOfBothSides(t *testing.T) {
	request, err := DeriveRequest(networkInput(t, `"dnsLabel":"prod","cidrBlocks":["10.0.0.0/16","10.2.0.0/16"],"freeformTags":{},"definedTags":{}`), vcnKind, vcnID)
	require.NoError(t, err)
	text := string(request)
	assert.Contains(t, text, `"observed":{"cidr_block":"10.0.0.0/16","dns_label":"prod","secondary_cidr_blocks":[{"cidr":"10.2.0.0/16"}],"tags":[]}`)
	assert.Contains(t, text, `"observation":[{"coverage":"observed","path":"$.cidr_block"},{"coverage":"observed","path":"$.dns_label"},`+
		`{"coverage":"observed","path":"$.secondary_cidr_blocks"},`+
		`{"coverage":"absent","path":"$.secondary_cidr_blocks[{cidr=\"10.1.0.0/16\"}].cidr"},{"coverage":"observed","path":"$.secondary_cidr_blocks[{cidr=\"10.2.0.0/16\"}].cidr"},{"coverage":"observed","path":"$.tags"}]`)
}

func TestAListIsUsedOnlyWhenTheAnswerObservesIt(t *testing.T) {
	const blocks, free, defined = `"cidrBlocks":["10.0.0.0/16"]`, `"freeformTags":{}`, `"definedTags":{}`
	for name, c := range map[string]struct {
		attributes []string
		code, text string
	}{
		"list omitted":            {[]string{blocks, defined}, CodeCoverage, "the attribute freeformTags is"},
		"required empty omitted":  {[]string{blocks, free}, CodeCoverage, "the attribute definedTags is"},
		"required empty held":     {[]string{blocks, free, `"definedTags":{"n":{}}`}, CodeObservation, "OBJREQ_ATTRIBUTE_NOT_EMPTY"},
		"list of another content": {[]string{blocks, `"freeformTags":{"a":1}`, defined}, CodeObservation, "map-records"},
		"repeated block":          {[]string{`"cidrBlocks":["10.0.0.0/16","10.0.0.0/16"]`, free, defined}, CodeObservation, "repeated"},
	} {
		_, err := DeriveRequest(networkInput(t, `"dnsLabel":"prod",`+strings.Join(c.attributes, ",")), vcnKind, vcnID)
		require.Error(t, err, name)
		assert.Equal(t, c.code, code(t, err).Code, name)
		assert.ErrorContains(t, err, c.text, name)
	}
}

// An object that plans nothing but a list: the list itself has a coverage entry and so a verdict of its own (evaluator contract
// 0.2.0), so an observed list with no element on either side is a request (the engine judges the empty list), and a list the answer
// does not observe is still no request.
func TestAListAloneIsJudgedWhenObserved(t *testing.T) {
	only := func(observed string) InputMaterial {
		m := networkInput(t, `"freeformTags":`+observed+`,"definedTags":{}`)
		m.ObjectProjection = []byte(`{"fields":[{"key":"tags","value":[]}]}`)
		return m
	}
	empty, err := DeriveRequest(only(`{}`), vcnKind, vcnID)
	require.NoError(t, err)
	assert.Contains(t, string(empty), `{"coverage":"observed","path":"$.tags"}`)
	_, err = DeriveRequest(func() InputMaterial {
		m := networkInput(t, `"definedTags":{}`)
		m.ObjectProjection = []byte(`{"fields":[{"key":"tags","value":[]}]}`)
		return m
	}(), vcnKind, vcnID)
	require.Error(t, err)
	assert.Equal(t, CodeCoverage, code(t, err).Code)
	request, err := DeriveRequest(only(`{"a":"1"}`), vcnKind, vcnID)
	require.NoError(t, err)
	assert.Contains(t, string(request), `"coverage":"observed","path":"$.tags[{key=\"a\"}].key"`)
}
