package schemalite

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustCompile(t *testing.T, s string) *Schema {
	t.Helper()
	sc, err := Compile([]byte(s))
	require.NoError(t, err, s)
	return sc
}

func TestValidAndInvalidPayloads(t *testing.T) {
	sc := mustCompile(t, `{"$schema":"x","title":"t","description":"d","type":"object","required":["id","kind"],"additionalProperties":false,
		"properties":{
		 "id":{"type":"string","minLength":2,"maxLength":8,"pattern":"^[a-z]+$"},
		 "kind":{"enum":["read","write",3,null,true]},
		 "n":{"type":"integer","minimum":1,"maximum":10},
		 "x":{"type":"number"},
		 "tags":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string"}},
		 "c":{"const":"fixed"},
		 "o":{"type":"object","properties":{"z":{"type":"boolean"}}}}}`)

	for _, ok := range []string{
		`{"id":"ab","kind":"read"}`,
		`{"id":"abcdefgh","kind":"write","n":1,"x":1.5,"tags":["a"],"c":"fixed","o":{"z":true}}`,
		`{"id":"ab","kind":3,"n":10,"x":2}`, // an integer is also a number
		`{"id":"ab","kind":null}`,
		`{"id":"ab","kind":true,"tags":["a","b"]}`,
		`{"id":"ab","kind":"read","n":1.0}`,         // 1.0 is an integer value
		`{"id":"ab","kind":"read","o":{"other":1}}`, // additionalProperties is only closed where it says so
		` {"id":"ab","kind":"read"} `,
	} {
		assert.NoError(t, sc.Validate([]byte(ok)), ok)
	}
	for name, bad := range map[string]string{
		"wrong type at the root": `[]`,
		"missing required":       `{"id":"ab"}`,
		"extra property":         `{"id":"ab","kind":"read","extra":1}`,
		"string too short":       `{"id":"a","kind":"read"}`,
		"string too long":        `{"id":"abcdefghi","kind":"read"}`,
		"pattern":                `{"id":"AB","kind":"read"}`,
		"enum":                   `{"id":"ab","kind":"admin"}`,
		"enum number":            `{"id":"ab","kind":4}`,
		"integer is a float":     `{"id":"ab","kind":"read","n":1.5}`,
		"integer below minimum":  `{"id":"ab","kind":"read","n":0}`,
		"integer above maximum":  `{"id":"ab","kind":"read","n":11}`,
		"number is a string":     `{"id":"ab","kind":"read","x":"1"}`,
		"too few items":          `{"id":"ab","kind":"read","tags":[]}`,
		"too many items":         `{"id":"ab","kind":"read","tags":["a","b","c"]}`,
		"item of the wrong type": `{"id":"ab","kind":"read","tags":[1]}`,
		"const":                  `{"id":"ab","kind":"read","c":"other"}`,
		"nested type":            `{"id":"ab","kind":"read","o":{"z":"yes"}}`,
		"null where a string":    `{"id":"ab","kind":"read","c":null}`,
		"trailing data":          `{"id":"ab","kind":"read"} {}`,
		"not json":               `nope`,
		"empty":                  ``,
	} {
		t.Run(name, func(t *testing.T) { assert.Error(t, sc.Validate([]byte(bad)), bad) })
	}
}

func TestBoundariesAreInclusive(t *testing.T) {
	sc := mustCompile(t, `{"type":"object","properties":{"s":{"type":"string","minLength":2,"maxLength":3},"n":{"minimum":5,"maximum":6},"a":{"type":"array","minItems":1,"maxItems":1}}}`)
	for _, ok := range []string{`{"s":"ab"}`, `{"s":"abc"}`, `{"n":5}`, `{"n":6}`, `{"a":[1]}`, `{"s":"éé"}`} {
		assert.NoError(t, sc.Validate([]byte(ok)), ok)
	}
	for _, bad := range []string{`{"s":"a"}`, `{"s":"abcd"}`, `{"n":4.99}`, `{"n":6.01}`, `{"a":[]}`, `{"a":[1,2]}`} {
		assert.Error(t, sc.Validate([]byte(bad)), bad)
	}
}

func TestTheSubsetIsClosed(t *testing.T) {
	for _, bad := range []string{
		`{"$ref":"#/x"}`, `{"oneOf":[]}`, `{"allOf":[]}`, `{"anyOf":[]}`, `{"not":{}}`, `{"format":"date"}`, `{"patternProperties":{}}`,
		`{"uniqueItems":true}`, `{"multipleOf":2}`, `{"exclusiveMinimum":1}`, `{"definitions":{}}`,
		`{"properties":{"a":{"$ref":"x"}}}`, `{"items":{"unknown":1}}`,
	} {
		_, err := Compile([]byte(bad))
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), "not supported", bad)
	}
}

func TestMalformedSchemasAreRefused(t *testing.T) {
	for _, bad := range []string{
		``, `nope`, `[]`, `"s"`, `{} {}`,
		`{"type":"thing"}`, `{"type":7}`, `{"type":["string"]}`,
		`{"properties":[]}`, `{"properties":{"a":1}}`,
		`{"required":"a"}`, `{"required":[1]}`,
		`{"additionalProperties":{}}`, `{"additionalProperties":"no"}`,
		`{"items":[]}`, `{"enum":[]}`, `{"enum":"a"}`, `{"enum":[{}]}`, `{"enum":[[1]]}`, `{"const":{}}`, `{"const":[1]}`,
		`{"minLength":-1}`, `{"maxLength":1.5}`, `{"minItems":"1"}`, `{"maxItems":-2}`, `{"minLength":99999999999}`,
		`{"minimum":"1"}`, `{"maximum":true}`, `{"pattern":1}`, `{"pattern":"("}`,
	} {
		_, err := Compile([]byte(bad))
		assert.Error(t, err, bad)
	}
}

func TestBooleanAndNullTypes(t *testing.T) {
	assert.NoError(t, mustCompile(t, `{"type":"boolean"}`).Validate([]byte(`true`)))
	assert.Error(t, mustCompile(t, `{"type":"boolean"}`).Validate([]byte(`1`)))
	assert.NoError(t, mustCompile(t, `{"type":"null"}`).Validate([]byte(`null`)))
	assert.Error(t, mustCompile(t, `{"type":"null"}`).Validate([]byte(`0`)))
	assert.NoError(t, mustCompile(t, `{"type":"string"}`).Validate([]byte(`"x"`)))
	assert.Error(t, mustCompile(t, `{"type":"string"}`).Validate([]byte(`null`)))
	assert.NoError(t, mustCompile(t, `{"type":"array"}`).Validate([]byte(`[]`)))
	assert.Error(t, mustCompile(t, `{"type":"array"}`).Validate([]byte(`{}`)))
	assert.NoError(t, mustCompile(t, `{"type":"object"}`).Validate([]byte(`{}`)))
	assert.Error(t, mustCompile(t, `{"type":"object"}`).Validate([]byte(`[]`)))
	assert.NoError(t, mustCompile(t, `{}`).Validate([]byte(`{"anything":[1,"x",null]}`)), "an empty schema accepts any value")
}

func TestNumbersAndEnumsCompareByValue(t *testing.T) {
	sc := mustCompile(t, `{"enum":[1, "a"]}`)
	assert.NoError(t, sc.Validate([]byte(`1.0`)))
	assert.NoError(t, sc.Validate([]byte(`1e0`)))
	assert.Error(t, sc.Validate([]byte(`"1"`)), "a string is not the number")
	assert.Error(t, sc.Validate([]byte(`2`)))
	c := mustCompile(t, `{"const":1}`)
	assert.Error(t, c.Validate([]byte(`"a"`)), "a different kind never equals a number")
	assert.NoError(t, mustCompile(t, `{"const":"a"}`).Validate([]byte(`"a"`)))
	assert.Error(t, mustCompile(t, `{"const":"a"}`).Validate([]byte(`1`)))
	assert.NoError(t, mustCompile(t, `{"const":null}`).Validate([]byte(`null`)))
	assert.Error(t, mustCompile(t, `{"enum":[1]}`).Validate([]byte(`1.5`)))
}

func TestAnIntegerIsANumberButANumberIsNotAlwaysAnInteger(t *testing.T) {
	assert.NoError(t, mustCompile(t, `{"type":"number"}`).Validate([]byte(`3`)))
	assert.NoError(t, mustCompile(t, `{"type":"number"}`).Validate([]byte(`3.5`)))
	assert.NoError(t, mustCompile(t, `{"type":"integer"}`).Validate([]byte(`3`)))
	assert.Error(t, mustCompile(t, `{"type":"integer"}`).Validate([]byte(`3.5`)))
	assert.Error(t, mustCompile(t, `{"type":"number"}`).Validate([]byte(`"3"`)))
}

func TestHugeNumbersDoNotCrashTheValidator(t *testing.T) {
	sc := mustCompile(t, `{"type":"integer","maximum":10}`)
	assert.Error(t, sc.Validate([]byte(`1e999`)), "an out-of-range number is refused, not crashed on")
	assert.Error(t, sc.Validate([]byte(`1000000000000000000000`)))
}

func TestSizeKeywordBoundsAreInclusive(t *testing.T) {
	for _, ok := range []string{`{"minLength":0}`, `{"maxItems":0}`, `{"minLength":2147483647}`} {
		_, err := Compile([]byte(ok))
		assert.NoError(t, err, ok)
	}
	_, err := Compile([]byte(`{"minLength":2147483648}`))
	assert.Error(t, err)
	assert.Error(t, mustCompile(t, `{"maxItems":0}`).Validate([]byte(`[1]`)))
	assert.NoError(t, mustCompile(t, `{"maxItems":0}`).Validate([]byte(`[]`)))
}

func TestIfThenElse(t *testing.T) {
	sc := mustCompile(t, `{"type":"object","if":{"required":["k"],"properties":{"k":{"const":"a"}}},"then":{"required":["x"]},"else":{"required":["y"]}}`)
	assert.NoError(t, sc.Validate([]byte(`{"k":"a","x":1}`)), "if holds: then applies")
	assert.Error(t, sc.Validate([]byte(`{"k":"a"}`)), "if holds: then is violated")
	assert.NoError(t, sc.Validate([]byte(`{"k":"b","y":1}`)), "if fails: else applies")
	assert.Error(t, sc.Validate([]byte(`{"k":"b"}`)), "if fails: else is violated")

	onlyThen := mustCompile(t, `{"if":{"const":1},"then":{"minimum":5}}`)
	assert.Error(t, onlyThen.Validate([]byte(`1`)), "then applies and 1 is below 5")
	assert.NoError(t, onlyThen.Validate([]byte(`2`)), "if fails and there is no else")
	onlyElse := mustCompile(t, `{"if":{"const":1},"else":{"type":"string"}}`)
	assert.NoError(t, onlyElse.Validate([]byte(`1`)), "if holds and there is no then")
	assert.Error(t, onlyElse.Validate([]byte(`2`)))
	assert.NoError(t, onlyElse.Validate([]byte(`"s"`)))

	nested := mustCompile(t, `{"if":{"const":"a"},"then":{"type":"string"},"else":{"if":{"const":"b"},"then":{"type":"string","maxLength":1},"else":{"type":"integer"}}}`)
	assert.NoError(t, nested.Validate([]byte(`"a"`)))
	assert.NoError(t, nested.Validate([]byte(`"b"`)))
	assert.NoError(t, nested.Validate([]byte(`7`)))
	assert.Error(t, nested.Validate([]byte(`"c"`)), "neither a nor b: must be an integer")
}

func TestConditionalsOutsideTheSupportedFormAreRefused(t *testing.T) {
	for _, bad := range []string{
		`{"then":{"type":"string"}}`, `{"else":{"type":"string"}}`, `{"if":{"type":"string"},"then":1}`, `{"if":"x"}`, `{"if":{"$ref":"#"},"then":{}}`,
		`{"if":{},"else":{"anyOf":[]}}`,
	} {
		_, err := Compile([]byte(bad))
		assert.Error(t, err, bad)
	}
	_, err := Compile([]byte(`{"then":{}}`))
	assert.ErrorContains(t, err, "without if")
	// a schema nested beyond the bound is refused, not recursed into
	deep := `{}`
	for i := 0; i < 40; i++ {
		deep = `{"if":{},"then":` + deep + `}`
	}
	_, err = Compile([]byte(deep))
	assert.ErrorContains(t, err, "nested deeper")
	ok := `{}`
	for i := 0; i < 30; i++ {
		ok = `{"if":{},"then":` + ok + `}`
	}
	_, err = Compile([]byte(ok))
	assert.NoError(t, err, "within the bound")
}

// every way of nesting a schema counts toward the depth bound, and the bound is exact: 32 levels compile, 33 do not
func TestTheDepthBoundIsExactForEveryNestingKeyword(t *testing.T) {
	wrap := map[string]func(inner string) string{
		"properties": func(in string) string { return `{"properties":{"a":` + in + `}}` },
		"items":      func(in string) string { return `{"items":` + in + `}` },
		"if":         func(in string) string { return `{"if":` + in + `}` },
		"then":       func(in string) string { return `{"if":{},"then":` + in + `}` },
		"else":       func(in string) string { return `{"if":{},"else":` + in + `}` },
	}
	for name, w := range wrap {
		build := func(n int) string {
			doc := `{}`
			for i := 0; i < n; i++ {
				doc = w(doc)
			}
			return doc
		}
		_, err := Compile([]byte(build(32)))
		assert.NoError(t, err, name+": 32 levels")
		_, err = Compile([]byte(build(33)))
		assert.ErrorContains(t, err, "nested deeper", name+": 33 levels")
	}
}

// Numbers are compared EXACTLY: two different integers beyond 2^53 are different, in enum, const and bounds alike. A float64
// comparison would have called them equal and accepted a value the schema does not allow (a fail-open of the payload gate).
func TestNumbersBeyondFloat64PrecisionAreComparedExactly(t *testing.T) {
	cases := []struct {
		name, schema, payload string
		ok                    bool
	}{
		{"enum rejects the neighbour", `{"enum":[9007199254740992]}`, `9007199254740993`, false},
		{"enum accepts itself", `{"enum":[9007199254740993]}`, `9007199254740993`, true},
		{"const rejects the neighbour", `{"const":9007199254740993}`, `9007199254740992`, false},
		{"const accepts itself", `{"const":9007199254740993}`, `9007199254740993`, true},
		{"maximum rejects one above", `{"maximum":9007199254740992}`, `9007199254740993`, false},
		{"maximum accepts itself", `{"maximum":9007199254740993}`, `9007199254740993`, true},
		{"minimum rejects one below", `{"minimum":9007199254740993}`, `9007199254740992`, false},
		{"minimum accepts itself", `{"minimum":9007199254740992}`, `9007199254740992`, true},
		{"beyond 64 bits differs", `{"const":12345678901234567890}`, `12345678901234567891`, false},
		{"1 equals 1.0 equals 1e0", `{"const":1}`, `1.0`, true},
		{"1e2 equals 100", `{"const":100}`, `1e2`, true},
		{"integer type accepts 1e2", `{"type":"integer"}`, `1e2`, true},
		{"integer type refuses 1.5", `{"type":"integer"}`, `1.5`, false},
		{"decimal bound", `{"maximum":0.1}`, `0.10000000000000001`, false},
		{"an unrepresentable exponent is refused, not computed", `{"maximum":10}`, `1e999999999`, false},
	}
	for _, c := range cases {
		sc := mustCompile(t, c.schema)
		err := sc.Validate([]byte(c.payload))
		if c.ok {
			assert.NoError(t, err, c.name)
		} else {
			assert.Error(t, err, c.name)
		}
	}
	for _, bad := range []string{`{"maximum":1e999999999}`, `{"const":1e999999999}`} {
		_, err := Compile([]byte(bad))
		if err == nil {
			// a constant with an absurd exponent may compile (it is only compared later); it must then never equal anything
			sc := mustCompile(t, bad)
			assert.Error(t, sc.Validate([]byte(`1`)), bad)
		}
	}
}

// the limits of exact(): exactly at the limit is computed, one beyond is refused
func TestExactNumberLimits(t *testing.T) {
	ok := func(s string) bool { _, ok := exact(json.Number(s)); return ok }
	assert.True(t, ok("1e400"))
	assert.False(t, ok("1e401"))
	assert.True(t, ok("1e-400"))
	assert.False(t, ok("1e-401"))
	assert.True(t, ok("1e+400"))
	assert.False(t, ok("1e+401"))
	assert.True(t, ok(strings.Repeat("1", maxNumberText)))
	assert.False(t, ok(strings.Repeat("1", maxNumberText+1)))
	assert.False(t, ok(""))
	assert.False(t, ok("1ex"))
	// without bounds an unrepresentable number is not an error of the bound check
	assert.NoError(t, mustCompile(t, `{}`).Validate([]byte(`1e999999999`)))
	assert.Error(t, mustCompile(t, `{"minimum":0}`).Validate([]byte(`1e999999999`)))
	assert.Error(t, mustCompile(t, `{"maximum":0}`).Validate([]byte(`1e999999999`)))
}
