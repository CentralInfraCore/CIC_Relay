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

func networkVector(t *testing.T) (schema, projection, correspondence []byte) {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Network struct{ Schema, Projection, Correspondence string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	return []byte(v.Network.Schema), []byte(v.Network.Projection), []byte(v.Network.Correspondence)
}

func refused(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	return e.Code
}

func TestTheCorrespondenceIsReadWholeAndClosed(t *testing.T) {
	schema, projection, raw := networkVector(t)
	c, err := ParseCorrespondence(raw)
	require.NoError(t, err)
	assert.Equal(t, [4]string{"cic:synthetic:SyntheticNetwork", "v0.1.0", "oci:core:Vcn", "cic:network:vcn"},
		[4]string{c.Schema, c.Version, c.Representation, c.ObservedKind})
	f, ok := c.Field("cidr_block")
	require.True(t, ok)
	assert.Equal(t, FieldMapping{Source: "cidr_block", Target: "cidrBlocks", Operation: OperationFirstElement}, f)
	m, err := Map2(schema, projection, c)
	require.NoError(t, err)
	assert.Equal(t, c.Digest, m.CorrespondenceDigest)
	assert.Equal(t, []string{"$.cidr_block", "$.dns_label"}, m.PlanPaths)
	plain, err := Map(schema, projection)
	require.NoError(t, err)
	assert.NotContains(t, string(plain.Canonical()), "correspondence_digest", "version 1 is unchanged")

	text := string(raw)
	for name, change := range map[string][2]string{
		"kind":           {"kind: ProviderCorrespondence", "kind: Other"},
		"contract":       {"cic-provider-correspondence/1", "cic-provider-correspondence/9"},
		"unknown member": {"  contract: cic", "  extra: 1\n  contract: cic"},
		"unknown inside": {"operation: direct", "operation: direct\n      default: x"},
		"no source id":   {"version: v0.1.0\n  target", "version: \"\"\n  target"},
		"no kind":        {"observed_kind: cic:network:vcn", "observed_kind: \"\""},
		"operation":      {"operation: direct", "operation: transform"},
		"source twice":   {"source: dns_label", "source: cidr_block"},
		"target twice":   {"target: dnsLabel", "target: cidrBlocks"},
		"nested source":  {"source: dns_label", "source: a.b"},
		"empty target":   {"target: dnsLabel", "target: \"\""},
	} {
		changed := strings.Replace(text, change[0], change[1], 1)
		require.NotEqual(t, text, changed, name)
		_, err := ParseCorrespondence([]byte(changed))
		assert.Equal(t, CodeCorrespondenceInvalid, refused(t, err), name)
	}
	for name, broken := range map[string]string{"not yaml": "spec: [", "no spec": "metadata: {}\n",
		"no field": "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/1\n  source: {schema: a, version: b}\n  target: {representation: c, observed_kind: d}\n  fields: []\n"} {
		_, err := ParseCorrespondence([]byte(broken))
		assert.Equal(t, CodeCorrespondenceInvalid, refused(t, err), name)
	}
}

func TestAMappingHasToFitTheSchemaAndCoverThePlan(t *testing.T) {
	schema, projection, raw := networkVector(t)
	parse := func(old, new string) *Correspondence {
		c, err := ParseCorrespondence([]byte(strings.Replace(string(raw), old, new, 1)))
		require.NoError(t, err)
		return c
	}
	for name, c := range map[string]*Correspondence{
		"another schema":  parse("cic:synthetic:SyntheticNetwork", "cic:synthetic:Other"),
		"another version": parse("version: v0.1.0\n  target", "version: v0.2.0\n  target"),
		"unknown field":   parse("source: dns_label", "source: hostname"),
	} {
		_, err := Map2(schema, projection, c)
		assert.Equal(t, CodeCorrespondenceIdentity, refused(t, err), name)
	}
	short := parse("    - source: dns_label\n      target: dnsLabel\n      operation: direct\n", "")
	_, err := Map2(schema, projection, short)
	assert.Equal(t, CodeUnmapped, refused(t, err))
	c := parse("", "")
	_, err = Map2(schema, []byte("{"), c)
	assert.Equal(t, CodeInput, refused(t, err))
	_, err = Map2([]byte("spec: ["), projection, c)
	assert.Equal(t, CodeSchemaInvalid, refused(t, err))
	identityOnly := []byte("spec:\n  identity: {namespace: \"cic:synthetic\", kind: SyntheticNetwork, version: v0.1.0}\n")
	_, err = Map2(identityOnly, projection, c)
	assert.Equal(t, CodeSchemaInvalid, refused(t, err))
}

func TestTheFirstElementIsTheFirstStringOfANonEmptyList(t *testing.T) {
	got, err := FirstElement(json.RawMessage(`["10.0.0.0/16","10.1.0.0/16"]`))
	require.NoError(t, err)
	assert.Equal(t, `"10.0.0.0/16"`, string(got))
	for _, value := range []string{`[]`, `"10.0.0.0/16"`, `null`, `[1]`, `[null]`, `[["a"]]`, `{}`} {
		_, err := FirstElement(json.RawMessage(value))
		assert.Equal(t, CodeInput, refused(t, err), value)
	}
}

func TestAPlainNameIsLettersDigitsAndUnderscores(t *testing.T) {
	for _, s := range []string{"0", "9", "a", "z", "A", "Z", "_", "dns_label", "cidrBlocks2"} {
		assert.True(t, plainName(s), s)
	}
	for _, s := range []string{"", "/", ":", "`", "{", "@", "[", "a.b", "a b", "é"} {
		assert.False(t, plainName(s), s)
	}
}

// A list the correspondence could not map is not left out of the comparison: the whole mapping is refused.
func TestASchemaWithAListHasNoMapping(t *testing.T) {
	schema, projection, raw := networkVector(t)
	c, err := ParseCorrespondence(raw)
	require.NoError(t, err)
	withList := string(schema)
	at := strings.Index(withList, "      - name: cidr_block")
	require.Positive(t, at)
	withList = withList[:at] + "      - name: blocks\n        shape_type: collection\n        collection_variant: list\n" +
		"        item_fields:\n          - {name: cidr, role: key, shape_type: scalar, scalar_type: string}\n" + withList[at:]
	listed := strings.Replace(string(projection), `{"fields":[`, `{"fields":[{"key":"blocks","value":[]},`, 1)
	require.NotEqual(t, string(projection), listed)
	_, err = Map2([]byte(withList), []byte(listed), c)
	assert.Equal(t, CodeUnmapped, refused(t, err))
	plain, err := Map([]byte(withList), []byte(listed))
	require.NoError(t, err, "version 1 maps the intent as before")
	assert.Equal(t, []string{"$.blocks"}, plain.Lists())
}

// Invert negates an explicit boolean and refuses everything else.
func TestInvertIsDefinedOnlyForExplicitBooleans(t *testing.T) {
	for in, want := range map[string]string{"true": "false", "false": "true", " true\n": "false"} {
		got, err := Invert(json.RawMessage(in))
		require.NoError(t, err, in)
		assert.Equal(t, want, string(got), in)
	}
	for _, in := range []string{"null", `"true"`, "1", "0", "{}", "[]", "", "True"} {
		_, err := Invert(json.RawMessage(in))
		assert.Equal(t, CodeInput, refused(t, err), in)
	}
}

// Where the attribute is read from is named by a reference of version 3 and by nothing else, and only as the effective configuration.
func TestAReadSourceBelongsToAVersionThreeReferenceOnly(t *testing.T) {
	doc := func(contract, field string) string {
		return "spec:\n  kind: ProviderCorrespondence\n  contract: " + contract + "\n  source: {schema: \"cic:compute:X\", version: v0.1.0}\n" +
			"  target: {representation: \"oci:core:Instance\", observed_kind: \"cic:compute:instance\"}\n  fields:\n    - " + field + "\n"
	}
	ref := `{source: a, target: subnetId, operation: reference, parent: "cic:network:Subnet", read: effective_config}`
	_, err := ParseCorrespondence([]byte(doc(CorrespondenceContract3, ref)))
	require.NoError(t, err)
	for name, raw := range map[string]string{
		"another source":             doc(CorrespondenceContract3, `{source: a, target: subnetId, operation: reference, parent: "cic:network:Subnet", read: state}`),
		"a direct read":              doc(CorrespondenceContract3, `{source: a, target: subnetId, operation: direct, read: effective_config}`),
		"an invert":                  doc(CorrespondenceContract3, `{source: a, target: subnetId, operation: invert, read: effective_config}`),
		"a version 2 correspondence": doc(CorrespondenceContract2, `{source: a, target: subnetId, operation: direct, read: effective_config}`),
	} {
		_, err := ParseCorrespondence([]byte(raw))
		assert.Error(t, err, name)
	}
}
