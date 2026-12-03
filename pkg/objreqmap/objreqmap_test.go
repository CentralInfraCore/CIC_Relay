// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package objreqmap

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vector struct {
	ID         string          `json:"id"`
	Schema     string          `json:"schema"`
	Projection json.RawMessage `json:"projection"`
	Canonical  string          `json:"canonical"`
}

type vectorFile struct {
	Map      string   `json:"map"`
	Positive []vector `json:"positive"`
	Negative []vector `json:"negative"`
}

// loadVectors reads the vectors the Python reference (tools/poc-measure/objreq_map.py in cic-factory) wrote; the canonical member is ITS bytes.
func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/object-request-map-v1.json")
	require.NoError(t, err)
	var f vectorFile
	require.NoError(t, json.Unmarshal(raw, &f))
	return f
}

func TestTheVectorsBelongToThisMap(t *testing.T) {
	f := loadVectors(t)
	assert.Equal(t, MapID, f.Map)
	assert.Len(t, f.Positive, 8)
	assert.Len(t, f.Negative, 10)
}

func TestEveryPositiveVectorIsByteIdenticalToTheReference(t *testing.T) {
	for _, v := range loadVectors(t).Positive {
		t.Run(v.ID, func(t *testing.T) {
			m, err := Map([]byte(v.Schema), v.Projection)
			require.NoError(t, err)
			assert.Equal(t, v.Canonical, string(m.Canonical()))
		})
	}
}

// want gives the code of every negative vector: a refusal for a wrong reason is a defect too.
var want = map[string]string{
	"refused.composite-field":             CodeShape,
	"refused.set-field":                   CodeShape,
	"refused.field-not-in-schema":         CodeFieldUnknown,
	"refused.element-field-not-in-schema": CodeFieldUnknown,
	"refused.repeated-field":              CodeInput,
	"refused.element-without-key":         CodeInput,
	"refused.list-value-not-a-list":       CodeInput,
	"refused.list-without-key":            CodeShape,
	"refused.integer-key-not-integer":     CodeInput,
	"refused.key-of-unsupported-type":     CodeShape,
}

func TestEveryNegativeVectorIsRefusedWithItsCode(t *testing.T) {
	for _, v := range loadVectors(t).Negative {
		t.Run(v.ID, func(t *testing.T) {
			m, err := Map([]byte(v.Schema), v.Projection)
			require.Error(t, err)
			assert.Nil(t, m, "a refusal never leaves a partial request")
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, want[v.ID], e.Code, e.Detail)
		})
	}
}

func TestTheRefusalsOfTheInputs(t *testing.T) {
	schema := []byte(loadVectors(t).Positive[0].Schema)
	for name, c := range map[string]struct {
		schema, projection string
		code               string
	}{
		"schema is not yaml":        {"a: [", `{"fields":[]}`, CodeSchemaInvalid},
		"schema has no nodes":       {"spec: {}", `{"fields":[]}`, CodeSchemaInvalid},
		"projection is not json":    {string(schema), `{`, CodeInput},
		"projection has trailing":   {string(schema), `{"fields":[]} {}`, CodeInput},
		"projection has no fields":  {string(schema), `{}`, CodeInput},
		"a field without a key":     {string(schema), `{"fields":[{"value":"x"}]}`, CodeInput},
		"an element that is no obj": {string(schema), `{"fields":[{"key":"routes","value":["x"]}]}`, CodeInput},
		"a string key that is int":  {string(schema), `{"fields":[{"key":"routes","value":[{"to":5}]}]}`, CodeInput},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Map([]byte(c.schema), []byte(c.projection))
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, c.code, e.Code)
		})
	}
}

func TestAnOmittedListIsNotInThePlanAndAnEmptyOrAbsentOneIs(t *testing.T) {
	f := loadVectors(t)
	plan := func(id string) []string {
		for _, v := range f.Positive {
			if v.ID == id {
				m, err := Map([]byte(v.Schema), v.Projection)
				require.NoError(t, err)
				var paths []string
				for _, c := range m.Plan["collections"].([]any) {
					paths = append(paths, c.(map[string]any)["path"].(string))
				}
				return paths
			}
		}
		t.Fatalf("no vector %s", id)
		return nil
	}
	assert.Empty(t, plan("keyed.minimal-omits-the-optional-fields-with-no-default"))
	assert.Equal(t, []string{"$.routes"}, plan("keyed.explicit-empty-list-is-a-field-with-no-elements"))
	assert.Equal(t, []string{"$.routes"}, plan("keyed.authored-absent-is-present-without-a-value"))
}

func TestAScalarWithoutAValueIsInThePlanButNotInTheIntent(t *testing.T) {
	v := loadVectors(t).Positive[0]
	m, err := Map([]byte(v.Schema), []byte(`{"fields":[{"key":"note"},{"key":"type","value":"t"}]}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"type": "t"}, m.Intent)
	assert.Equal(t, []string{"$.note", "$.type"}, m.PlanPaths)
	assert.Equal(t, []string{"$.type"}, m.LeafPaths)
}

func TestTheJSONStringEscapesAreTheDecidedOnes(t *testing.T) {
	assert.Equal(t, `"a\"b\\c\n\t\u0001é/<>&"`, JSONString("a\"b\\c\n\t\x01é/<>&"))
	assert.Equal(t, `"\b\f\r"`, JSONString("\b\f\r"))
}

func TestTheRequestIsCanonicalAndCarriesTheFixedMembers(t *testing.T) {
	v := loadVectors(t).Positive[0]
	m, err := Map([]byte(v.Schema), v.Projection)
	require.NoError(t, err)
	req, err := BuildRequest(m, []byte(`{"type":"t","label":"x"}`), []Coverage{{"$.type", "observed"}})
	require.NoError(t, err)
	assert.JSONEq(t, string(req), string(req))
	assert.Equal(t, `{"identity_scheme":"cic-elemid/1","intent":{"label":"x","type":"t"},"observation":[{"coverage":"observed","path":"$.type"}],"observed":{"label":"x","type":"t"},"path_scheme":"cic-path/1","plan":{"collections":[],"scalars":[{"compare":"exact","path":"$.label"},{"compare":"exact","path":"$.type"}]},"profile":"cic-poc-numeric/1","protocol":2}`, string(req))
	_, err = BuildRequest(m, []byte(`{`), nil)
	require.Error(t, err)
}
