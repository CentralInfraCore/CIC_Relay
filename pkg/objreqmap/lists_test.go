// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package objreqmap

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const listProjection = `{"fields":[{"key":"cidr_block","value":"10.0.0.0/16"},{"key":"dns_label","value":"prod"},` +
	`{"key":"secondary_cidr_blocks","value":[{"cidr":"10.2.0.0/16"},{"cidr":"10.1.0.0/16"}]},{"key":"tags","value":[{"key":"env","value":"prod"}]}]}`

func listMaterial(t *testing.T) (schema []byte, text string) {
	t.Helper()
	schema, err := os.ReadFile("../boundrecord/testdata/network-space/schema.yaml")
	require.NoError(t, err)
	raw, err := os.ReadFile("../boundrecord/testdata/network-space/correspondence.yaml")
	require.NoError(t, err)
	return schema, string(raw)
}

func parsed(t *testing.T, text string) *Correspondence {
	t.Helper()
	c, err := ParseCorrespondence([]byte(text))
	require.NoError(t, err)
	return c
}

func changed(t *testing.T, text, old, new string) string {
	t.Helper()
	out := strings.Replace(text, old, new, 1)
	require.NotEqual(t, text, out, old)
	return out
}

func TestTheListOperationsBelongToVersionTwo(t *testing.T) {
	_, text := listMaterial(t)
	c := parsed(t, text)
	assert.Equal(t, CorrespondenceContract2, c.Contract)
	for name, change := range map[string][2]string{
		"rest-records under version 1": {"cic-provider-correspondence/2", "cic-provider-correspondence/1"},
		"rest-records alone":           {"operation: first-element", "operation: direct"},
		"rest-records and direct":      {"target: cidrBlocks, operation: first-element", "target: cidrBlocks, operation: direct"},
		"two first elements":           {"operation: rest-records", "operation: first-element"},
		"three readers":                {"target: dnsLabel", "target: cidrBlocks"},
		"another shared target":        {"target: freeformTags", "target: dnsLabel"},
		"require_empty missing":        {", require_empty: [definedTags]", ""},
		"require_empty elsewhere":      {"operation: direct", "operation: direct, require_empty: []"},
		"required empty and read":      {"require_empty: [definedTags]", "require_empty: [dnsLabel]"},
		"required empty not a name":    {"require_empty: [definedTags]", "require_empty: [a.b]"},
	} {
		_, err := ParseCorrespondence([]byte(changed(t, text, change[0], change[1])))
		assert.Equal(t, CodeCorrespondenceInvalid, refused(t, err), name)
	}
	parsed(t, changed(t, text, "require_empty: [definedTags]", "require_empty: []"))
}

func TestEachContractMapsUnderItsOwnVersion(t *testing.T) {
	schema, text := listMaterial(t)
	_, err := Map2(schema, []byte(listProjection), parsed(t, text))
	assert.Equal(t, CodeCorrespondenceInvalid, refused(t, err))
	synthetic, projection, one := networkVector(t)
	_, err = Map3(synthetic, projection, parsed(t, string(one)))
	assert.Equal(t, CodeCorrespondenceInvalid, refused(t, err))
}

func TestAListObjectIsMappedWithItsKeys(t *testing.T) {
	schema, text := listMaterial(t)
	c := parsed(t, text)
	m, err := Map3(schema, []byte(listProjection), c)
	require.NoError(t, err)
	assert.Equal(t, c.Digest, m.CorrespondenceDigest)
	assert.Equal(t, []string{"$.secondary_cidr_blocks", "$.tags"}, m.Lists())
	assert.Contains(t, m.PlanPaths, `$.secondary_cidr_blocks[{cidr="10.1.0.0/16"}].cidr`)
	assert.Contains(t, m.PlanPaths, `$.tags[{key="env"}].key`)
	assert.Contains(t, m.PlanPaths, `$.tags[{key="env"}].value`)

	for name, c2 := range map[string]struct{ old, new, code string }{
		"the rest not named":      {`{"key":"secondary_cidr_blocks","value":[{"cidr":"10.2.0.0/16"},{"cidr":"10.1.0.0/16"}]},`, "", CodeUnmapped},
		"the first not named":     {`{"key":"cidr_block","value":"10.0.0.0/16"},`, "", CodeUnmapped},
		"an element twice":        {`"10.2.0.0/16"`, `"10.1.0.0/16"`, CodeInput},
		"the first in the rest":   {`"10.2.0.0/16"`, `"10.0.0.0/16"`, CodeInput},
		"a field with no mapping": {`{"key":"dns_label"`, `{"key":"ipv6_enabled","value":true},{"key":"dns_label"`, CodeUnmapped},
		"a tag key twice":         {`[{"key":"env","value":"prod"}]`, `[{"key":"env","value":"prod"},{"key":"env","value":"prod"}]`, CodeInput},
	} {
		_, err := Map3(schema, []byte(changed(t, listProjection, c2.old, c2.new)), c)
		require.Error(t, err, name)
		assert.Equal(t, c2.code, refused(t, err), name)
	}
	// neither of the pair: nothing of the attribute is compared
	_, err = Map3(schema, []byte(`{"fields":[{"key":"dns_label","value":"prod"}]}`), c)
	require.NoError(t, err)

	for name, change := range map[string][2]string{
		"a list read directly":     {"target: freeformTags, operation: map-records, require_empty: [definedTags]", "target: freeformTags, operation: direct"},
		"a scalar read as records": {"source: dns_label, target: dnsLabel, operation: direct", "source: dns_label, target: dnsLabel, operation: map-records, require_empty: []"},
		"records of one field":     {"source: tags", "source: secondary"},
		"another schema":           {"version: v0.1.0", "version: v0.2.0"},
	} {
		_, err := Map3(schema, []byte(listProjection), parsed(t, changed(t, text, change[0], change[1])))
		assert.Equal(t, CodeCorrespondenceIdentity, refused(t, err), name)
	}
}

func TestTheObservedSideOfAListCoversEveryElementOfBothSides(t *testing.T) {
	schema, text := listMaterial(t)
	c := parsed(t, text)
	m, err := Map3(schema, []byte(listProjection), c)
	require.NoError(t, err)
	rest, _ := c.Field("secondary_cidr_blocks")
	records, coverage, err := m.ObserveList("secondary_cidr_blocks", rest, json.RawMessage(`["10.0.0.0/16","10.3.0.0/16","10.1.0.0/16"]`))
	require.NoError(t, err)
	assert.Equal(t, `[{"cidr":"10.3.0.0/16"},{"cidr":"10.1.0.0/16"}]`, string(records))
	assert.Equal(t, []Coverage{
		{Path: `$.secondary_cidr_blocks[{cidr="10.1.0.0/16"}].cidr`, Coverage: "observed"},
		{Path: `$.secondary_cidr_blocks[{cidr="10.2.0.0/16"}].cidr`, Coverage: "absent"},
		{Path: `$.secondary_cidr_blocks[{cidr="10.3.0.0/16"}].cidr`, Coverage: "observed"},
	}, coverage)
	tags, _ := c.Field("tags")
	records, coverage, err = m.ObserveList("tags", tags, json.RawMessage(`{"z":"1","a":"2"}`))
	require.NoError(t, err)
	assert.Equal(t, `[{"key":"a","value":"2"},{"key":"z","value":"1"}]`, string(records))
	assert.Len(t, coverage, 6)

	for name, bad := range map[string]struct{ field, value string }{
		"not a list":        {"secondary_cidr_blocks", `"10.0.0.0/16"`},
		"empty":             {"secondary_cidr_blocks", `[]`},
		"null element":      {"secondary_cidr_blocks", `["a",null]`},
		"repeated":          {"secondary_cidr_blocks", `["a","b","b"]`},
		"first repeated":    {"secondary_cidr_blocks", `["a","a"]`},
		"not an object":     {"tags", `[]`},
		"null":              {"tags", `null`},
		"null member":       {"tags", `{"a":null}`},
		"not a string":      {"tags", `{"a":1}`},
		"not a list at all": {"dns_label", `"x"`},
	} {
		f, _ := c.Field(bad.field)
		_, _, err := m.ObserveList(bad.field, f, json.RawMessage(bad.value))
		assert.Equal(t, CodeInput, refused(t, err), name)
	}
	assert.NoError(t, EmptyObject(json.RawMessage(`{}`)))
	for _, v := range []string{`{"a":{}}`, `null`, `[]`, `""`} {
		assert.Equal(t, CodeNotEmpty, refused(t, EmptyObject(json.RawMessage(v))), v)
	}
}
