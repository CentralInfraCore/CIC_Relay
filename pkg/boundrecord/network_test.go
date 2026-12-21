// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"os"
	"strings"
	"testing"

	"centralrelay/pkg/observation"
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
		`{"coverage":"absent","path":"$.secondary_cidr_blocks[{cidr=\"10.1.0.0/16\"}].cidr"},{"coverage":"observed","path":"$.secondary_cidr_blocks[{cidr=\"10.2.0.0/16\"}].cidr"},`+
		`{"coverage":"observed","path":"$.tags"}]`)
}

// listsObserved is a network answer in which every compared attribute agrees with the object.
const listsObserved = `"dnsLabel":"prod","cidrBlocks":["10.0.0.0/16","10.1.0.0/16"],"freeformTags":{},"definedTags":{}`

// networkBinding is the input binding of the network object with the given answer, with its request derived.
func networkBinding(t *testing.T) (InputBinding, InputMaterial) {
	t.Helper()
	m := networkInput(t, listsObserved)
	m.Receipt = receiptFor(objDigest)
	m.Evidence = evidenceFor(objDigest, Digest(m.Receipt))
	request, err := DeriveRequest(m, vcnKind, vcnID)
	require.NoError(t, err)
	m.Request = request
	b, err := NewInput(m, meta)
	require.NoError(t, err)
	return b, m
}

// editObservation rewrites the observation list of a request; the result keeps the canonical form of the original.
func editObservation(t *testing.T, request []byte, old, new string) []byte {
	t.Helper()
	require.Equal(t, 1, strings.Count(string(request), old), old)
	return []byte(strings.Replace(string(request), old, new, 1))
}

// The lists of a request are held to the answer under every version of the correspondence contract that reads them (2, 3 and 4): the
// same object, the same answer, and the record is accepted; the version is the only thing that changes.
func TestTheListsOfARecordAreVerifiedUnderEveryContractThatReadsThem(t *testing.T) {
	for _, version := range []string{"2", "3", "4"} {
		m := networkInput(t, listsObserved)
		m.Correspondence = []byte(strings.Replace(string(m.Correspondence), "cic-provider-correspondence/2", "cic-provider-correspondence/"+version, 1))
		m.Receipt = receiptFor(objDigest)
		m.Evidence = evidenceFor(objDigest, Digest(m.Receipt))
		request, err := DeriveRequest(m, vcnKind, vcnID)
		require.NoError(t, err, version)
		assert.Contains(t, string(request), `"path":"$.tags"`, version)
		m.Request = request
		b, err := NewInput(m, meta)
		require.NoError(t, err, version)
		assert.NoError(t, VerifyInput(b, m), "version "+version)
	}
}

// A request whose list coverage is not what the answer gives is not this binding, although every scalar agrees and the
// record names the edited bytes: a list left out, one claimed unobserved, and a list claimed observed beside an answer
// that does not hold its attribute.
func TestTheVerifierHoldsTheCoverageOfAListToTheAnswer(t *testing.T) {
	b, m := networkBinding(t)
	require.NoError(t, VerifyInput(b, m))
	const tags = `,{"coverage":"observed","path":"$.tags"}`
	for name, c := range map[string]struct{ old, new, code string }{
		"left out":           {tags, "", CodeRequest},
		"claimed unobserved": {tags, `,{"coverage":"unobserved","path":"$.tags"}`, CodeCoverage},
	} {
		edited, material := b, m
		material.Request = editObservation(t, m.Request, c.old, c.new)
		edited.Request.Digest = Digest(material.Request)
		err := VerifyInput(edited, material)
		require.Error(t, err, name)
		assert.Equal(t, c.code, code(t, err).Code, name)
	}
	// the answer without the attribute, the request still claiming the list observed
	other, material := b, m
	material.OracleResponse = networkInput(t, `"dnsLabel":"prod","cidrBlocks":["10.0.0.0/16","10.1.0.0/16"],"definedTags":{}`).OracleResponse
	acc, err := observation.Accept(material.Rules, vcnKind, vcnID, material.Scope, observation.Outcome{Result: material.OracleResponse})
	require.NoError(t, err)
	other.Observation.Digest = Digest(material.OracleResponse)
	other.Observation.DerivationDigest = acc.DerivationDigest
	err = VerifyInput(other, material)
	require.Error(t, err)
	assert.Equal(t, CodeCoverage, code(t, err).Code)
}

// A record made under cic-object-request-map/3 is not accepted: neither as it was written, with a request that says
// nothing about a list as a whole, nor with today's request under the old name. Nothing is migrated.
func TestARecordOfTheReplacedListMappingIsRefused(t *testing.T) {
	b, m := networkBinding(t)
	require.NoError(t, VerifyInput(b, m))
	old := m
	old.Request = editObservation(t, m.Request, `,{"coverage":"observed","path":"$.secondary_cidr_blocks"}`, "")
	old.Request = editObservation(t, old.Request, `,{"coverage":"observed","path":"$.tags"}`, "")
	for name, material := range map[string]InputMaterial{"as written": old, "today's request": m} {
		replaced := b
		replaced.Map.Verifier.ID = "cic-object-request-map/3"
		replaced.Request.Digest = Digest(material.Request)
		err := VerifyInput(replaced, material)
		require.Error(t, err, name)
		assert.Equal(t, CodeMap, code(t, err).Code, name)
	}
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
