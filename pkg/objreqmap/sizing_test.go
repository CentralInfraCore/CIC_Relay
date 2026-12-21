// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package objreqmap

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sizingDoc(contract string, fields ...string) string {
	doc := "spec:\n  kind: ProviderCorrespondence\n  contract: " + contract + "\n  source: {schema: \"cic:compute:X\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Instance\", observed_kind: \"cic:compute:instance\"}\n  fields:\n"
	for _, f := range fields {
		doc += "    - " + f + "\n"
	}
	return doc
}

// The three operations of version 4 belong to version 4, and each member belongs to its operation and to it always.
func TestTheSizingOperationsBelongToVersionFourAndEveryMemberToItsOperation(t *testing.T) {
	good := []string{
		`{source: a, target: shapeConfig, operation: nested, path: [ocpus]}`,
		`{source: a, target: shapeConfig, operation: scaled, path: [memoryInGBs], from_unit: GiB, to_unit: MiB}`,
		`{source: a, operation: unprovable, reason: shape-dependent-ratio}`,
		`{source: a, operation: unprovable, reason: not-reported}`,
	}
	for _, f := range good {
		_, err := ParseCorrespondence([]byte(sizingDoc(CorrespondenceContract4, f)))
		require.NoError(t, err, f)
		for _, older := range []string{CorrespondenceContract, CorrespondenceContract2, CorrespondenceContract3} {
			_, err := ParseCorrespondence([]byte(sizingDoc(older, f)))
			assert.Error(t, err, older+" "+f)
		}
	}
	two := sizingDoc(CorrespondenceContract4, `{source: a, operation: unprovable, reason: not-reported}`, `{source: b, operation: unprovable, reason: shape-dependent-ratio}`)
	_, err := ParseCorrespondence([]byte(two))
	require.NoError(t, err, "fields that read nothing share no target")
	// two members of one object attribute that do not contain one another are two reads of one answer; the same member twice, a member inside
	// another, a read of another operation and a read from the other side of the answer are not
	_, err = ParseCorrespondence([]byte(sizingDoc(CorrespondenceContract4, `{source: a, target: shapeConfig, operation: nested, path: [ocpus]}`,
		`{source: b, target: shapeConfig, operation: scaled, path: [memoryInGBs], from_unit: GiB, to_unit: MiB}`)))
	require.NoError(t, err, "two disjoint members of one attribute")
	for name, pair := range map[string][2]string{
		"the same member twice":        {`{source: a, target: s, operation: nested, path: [x]}`, `{source: b, target: s, operation: nested, path: [x]}`},
		"a member inside another":      {`{source: a, target: s, operation: nested, path: [x]}`, `{source: b, target: s, operation: nested, path: [x, y]}`},
		"a direct beside a nested":     {`{source: a, target: s, operation: direct}`, `{source: b, target: s, operation: nested, path: [x]}`},
		"the other side of the answer": {`{source: a, target: s, operation: nested, path: [x]}`, `{source: b, target: s, operation: nested, path: [y], read: effective_config}`},
	} {
		_, err = ParseCorrespondence([]byte(sizingDoc(CorrespondenceContract4, pair[0], pair[1])))
		assert.Error(t, err, name)
	}
	bad := map[string]string{
		"a nested without a path":         `{source: a, target: shapeConfig, operation: nested}`,
		"a path of four names":            `{source: a, target: s, operation: nested, path: [a, b, c, d]}`,
		"an index in a path":              `{source: a, target: s, operation: nested, path: ["a[0]"]}`,
		"a path on a direct":              `{source: a, target: s, operation: direct, path: [a]}`,
		"units on a nested":               `{source: a, target: s, operation: nested, path: [a], from_unit: GB, to_unit: MB}`,
		"a scaled without units":          `{source: a, target: s, operation: scaled, path: [a]}`,
		"a decimal unit read as binary":   `{source: a, target: s, operation: scaled, path: [a], from_unit: GB, to_unit: MiB}`,
		"a binary unit read as decimal":   `{source: a, target: s, operation: scaled, path: [a], from_unit: GiB, to_unit: MB}`,
		"a GB stated as GiB":              `{source: a, target: s, operation: scaled, path: [a], from_unit: GB, to_unit: GiB}`,
		"a count of OCPUs as cores":       `{source: a, target: s, operation: scaled, path: [a], from_unit: ocpu, to_unit: core}`,
		"an unprovable without a reason":  `{source: a, operation: unprovable}`,
		"an unprovable with another one":  `{source: a, operation: unprovable, reason: because}`,
		"an unprovable that reads":        `{source: a, target: s, operation: unprovable, reason: not-reported}`,
		"a reason on a direct":            `{source: a, target: s, operation: direct, reason: not-reported}`,
		"units on an unprovable":          `{source: a, operation: unprovable, reason: not-reported, from_unit: GB, to_unit: MB}`,
		"a path on an unprovable":         `{source: a, operation: unprovable, reason: not-reported, path: [x]}`,
		"a nested without a target":       `{source: a, operation: nested, path: [x]}`,
		"a scaled with a reference":       `{source: a, target: s, operation: scaled, path: [x], from_unit: GB, to_unit: MB, parent: "cic:n:K"}`,
		"two fields read from one target": `{source: b, target: shapeConfig, operation: direct}`,
	}
	for name, f := range bad {
		fields := []string{f}
		if name == "two fields read from one target" {
			fields = []string{`{source: a, target: shapeConfig, operation: nested, path: [ocpus]}`, f}
		}
		_, err := ParseCorrespondence([]byte(sizingDoc(CorrespondenceContract4, fields...)))
		assert.Error(t, err, name)
	}
}

func TestANestedValueIsAScalarFoundByAPathThroughObjects(t *testing.T) {
	obj := json.RawMessage(`{"shapeConfig":{"ocpus":2,"memoryInGBs":16.5,"name":"x","on":true,"gone":null,"deep":{"a":1},"list":[1]}}`)
	for path, want := range map[string]string{"shapeConfig.ocpus": "2", "shapeConfig.memoryInGBs": "16.5", "shapeConfig.name": `"x"`, "shapeConfig.on": "true"} {
		got, ok := NestedValue(obj, splitPath(path))
		require.True(t, ok, path)
		assert.Equal(t, want, string(got), path)
	}
	for _, path := range []string{"shapeConfig.gone", "shapeConfig.deep", "shapeConfig.list", "shapeConfig.missing", "missing.ocpus", "shapeConfig.ocpus.x", "shapeConfig.name.x"} {
		_, ok := NestedValue(obj, splitPath(path))
		assert.False(t, ok, path)
	}
	_, ok := NestedValue(json.RawMessage(``), nil)
	assert.False(t, ok, "an empty value has no path")
	for _, in := range []string{`null`, `[1]`, `"s"`, ``, `1`} {
		_, ok := NestedValue(json.RawMessage(in), []string{"a"})
		assert.False(t, ok, in)
	}
}

func splitPath(p string) []string {
	var out []string
	cur := ""
	for _, r := range p {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

// A scaled value is an exact integer in the target unit or nothing: no rounding, no float, no unit that is only named alike.
func TestAScaledValueIsAnExactIntegerOrNothing(t *testing.T) {
	cases := []struct{ in, from, to, want string }{
		{"16", "GiB", "MiB", "16384"}, {"16", "GB", "MB", "16000"}, {"0.5", "GiB", "MiB", "512"}, {"0.5", "GB", "MB", "500"}, {"1e1", "GB", "MB", "10000"},
		{"50", "GiB", "GiB", "50"}, {"50", "GB", "GB", "50"}, {"64", "MB", "MB", "64"}, {"64.0", "MiB", "MiB", "64"}, {"0", "GB", "MB", "0"},
		{"0.001", "GB", "MB", "1"}, {"0.0009765625", "GiB", "MiB", "1"},
		{"2", "synthetic-ocpu", "synthetic-core", "4"}, {"0.5", "synthetic-ocpu", "synthetic-core", "1"},
	}
	for _, c := range cases {
		got, ok := ScaledValue(json.RawMessage(c.in), c.from, c.to)
		require.True(t, ok, c.in)
		assert.Equal(t, c.want, string(got), c.in+" "+c.from+">"+c.to)
	}
	none := []struct{ in, from, to string }{
		{"0.0001", "GB", "MB"}, {"1.5", "GB", "GB"}, {"-1", "GB", "MB"}, {`"16"`, "GiB", "MiB"}, {"null", "GiB", "MiB"}, {"true", "GiB", "MiB"},
		{"0x10", "GiB", "MiB"}, {"1/2", "GiB", "MiB"}, {"1e999999999", "GB", "MB"}, {"16", "GB", "MiB"}, {"16", "GiB", "MB"}, {"16", "GB", "GiB"}, {"16", "ocpu", "core"}, {"", "GB", "MB"},
		{"2", "synthetic-core", "synthetic-ocpu"}, {"2", "synthetic-ocpu", "core"}, {"2", "ocpu", "synthetic-core"}, {"0.25", "synthetic-ocpu", "synthetic-core"},
		{"100000000000000000000000000000000", "GB", "MB"}, {"+1", "GB", "MB"}, {"01", "GB", "MB"}, {"1.", "GB", "MB"}, {".5", "GB", "MB"},
	}
	for _, c := range none {
		_, ok := ScaledValue(json.RawMessage(c.in), c.from, c.to)
		assert.False(t, ok, c.in+" "+c.from+">"+c.to)
	}
}
