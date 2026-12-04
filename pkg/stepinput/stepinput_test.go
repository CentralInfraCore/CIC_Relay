package stepinput

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// code returns the refusal code of an error, "" for success, and the message of any other error.
func code(err error) string {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &e):
		return e.Code
	}
	return err.Error()
}

const example = "{observation_b64=observed.result#b64, schema_b64=input.schema_b64, scope_id=input.scope_id}"

func TestParseReadsTheCanonicalWriting(t *testing.T) {
	d, err := Parse(example)
	require.NoError(t, err)
	assert.Equal(t, []Member{
		{Target: "observation_b64", Key: "observed", Field: "result", Transform: Base64},
		{Target: "schema_b64", Key: "input", Field: "schema_b64"},
		{Target: "scope_id", Key: "input", Field: "scope_id"},
	}, d.Members)
	assert.False(t, d.Members[0].Caller())
	assert.True(t, d.Members[1].Caller())

	whole, err := Parse("{A_1=_k}")
	require.NoError(t, err)
	assert.Equal(t, []Member{{Target: "A_1", Key: "_k"}}, whole.Members)

	assert.True(t, Declares(example))
	assert.False(t, Declares("input"))
}

func TestParseRefusesEveryOtherWriting(t *testing.T) {
	for _, text := range []string{
		"", "{", "}", "{}", "a=b", "{a=b", "a=b}",
		"{a}", "{=b}", "{a=}", "{1a=b}", "{a-b=c}", "{a=1b}", "{a=b.}", "{a=.b}", "{a=b.c.d}", "{a=b.1}",
		"{a=input}", "{a=input#b64}",
		"{a=b#}", "{a=b#hex}", "{a=b#b64#b64}",
		"{b=x, a=y}", "{a=x, a=y}", "{a=x,b=y}", "{a=x,  b=y}", "{a=x , b=y}", "{ a=x}", "{a=x }", "{a = x}", "{a=x, }",
	} {
		_, err := Parse(text)
		assert.Equal(t, CodeSyntax, code(err), "%q", text)
	}
}

func TestReadFollowsTheDataPath(t *testing.T) {
	p, err := Read([]Step{
		{Input: "input", Output: "request"},      // 0: reads the input whole
		{Input: "request", Output: "observed"},   // 1: feeds the composition through 0
		{Input: "input", Output: "unrelated"},    // 2: not on the path
		{Input: example, Output: "bound"},        // 3: composes
		{Input: "bound", Output: "verdict"},      // 4: after the composition
		{Input: "{x=bound.y}", Output: "second"}, // 5: composes from a composing step
	})
	require.NoError(t, err)
	assert.Equal(t, map[int]bool{0: true, 1: true, 3: true, 4: true, 5: true}, p.Lineage)
	assert.True(t, p.CallerInput)
	assert.Equal(t, map[int]int{3: 0}, p.Reference)
	assert.Len(t, p.Declarations, 2)

	none, err := Read([]Step{{Input: "input", Output: "input"}, {Input: "anything", Output: "x"}})
	require.NoError(t, err)
	assert.Nil(t, none, "a workflow without a composition is not constrained")
}

func TestReadSaysWhenCallerMembersCannotBeBound(t *testing.T) {
	p, err := Read([]Step{{Input: "{a=input.a}", Output: "x"}, {Input: "input", Output: "late"}})
	require.NoError(t, err)
	assert.Equal(t, map[int]int{0: -1}, p.Reference, "a reference step after the composition does not count")
	assert.True(t, p.CallerInput)
}

func TestReadWithoutCallerMembersNamesNoReference(t *testing.T) {
	p, err := Read([]Step{{Input: "seed", Output: "x"}, {Input: "{a=x}", Output: "y"}})
	assert.Equal(t, CodeGraph, code(err), "a variable nobody wrote")
	assert.Nil(t, p)

	p, err = Read([]Step{{Input: "input", Output: "x"}, {Input: "{a=x}", Output: "y"}})
	require.NoError(t, err)
	assert.Empty(t, p.Reference)
	assert.True(t, p.CallerInput, "the input reaches the composition through the first step")
}

func TestReadRefusesAnAmbiguousPath(t *testing.T) {
	for name, steps := range map[string][]Step{
		"unknown key":          {{Input: "{a=nowhere}", Output: "x"}},
		"later key":            {{Input: "{a=y}", Output: "x"}, {Input: "input", Output: "y"}},
		"own output":           {{Input: "{a=x}", Output: "x"}},
		"written twice":        {{Input: "input", Output: "k"}, {Input: "input", Output: "k"}, {Input: "{a=k}", Output: "x"}},
		"written again after":  {{Input: "input", Output: "k"}, {Input: "{a=k}", Output: "x"}, {Input: "input", Output: "k"}},
		"input written":        {{Input: "input", Output: "input"}, {Input: "{a=input.a}", Output: "x"}},
		"input written after":  {{Input: "{a=input.a}", Output: "x"}, {Input: "x", Output: "input"}},
		"broken behind a step": {{Input: "ghost", Output: "k"}, {Input: "{a=k}", Output: "x"}},
		"broken behind two":    {{Input: "{a=ghost}", Output: "k"}, {Input: "k", Output: "l"}, {Input: "{a=l}", Output: "x"}},
	} {
		_, err := Read(steps)
		assert.Equal(t, CodeGraph, code(err), name)
	}
	_, err := Read([]Step{{Input: "{nope}", Output: "x"}})
	assert.Equal(t, CodeSyntax, code(err))
}

func TestAdmitAcceptsOnlyWhatSurvivesDecoding(t *testing.T) {
	for _, raw := range []string{
		`0`, `7`, `-7`, `9007199254740991`, `-9007199254740991`, `[1,{"a":2}]`, `{"a":null,"b":true,"c":"é"}`,
		`"😀"`, `"\ud83d\ude00"`, `"\\ud800"`, `"a\n\u0041"`,
	} {
		_, err := Admit([]byte(raw))
		assert.NoError(t, err, raw)
	}
	for raw, want := range map[string]string{
		`9007199254740992`:             CodeNumber,
		`9007199254740993`:             CodeNumber,
		`-9007199254740992`:            CodeNumber,
		`12345678901234567890`:         CodeNumber,
		`1.0`:                          CodeNumber,
		`0.1`:                          CodeNumber,
		`1e2`:                          CodeNumber,
		`-0`:                           CodeNumber,
		`[0,[1.5]]`:                    CodeNumber,
		`{"a":{"b":9007199254740993}}`: CodeNumber,
		`{"a":1,"a":2}`:                CodeText,
		`{"a":{"b":1,"b":1}}`:          CodeText,
		"\"\xff\"":                     CodeText,
		`"\ud800"`:                     CodeText,
		`"\udc00"`:                     CodeText,
		`"\ud800\ud800"`:               CodeText,
		`"\ud800x"`:                    CodeText,
		`"\ud800\n"`:                   CodeText,
		`"\udc00\ud800"`:               CodeText,
		`{} {}`:                        CodeText,
		``:                             CodeText,
		`{`:                            CodeText,
	} {
		_, err := Admit([]byte(raw))
		assert.Equal(t, want, code(err), "%q", raw)
	}
	_, err := Admit([]byte(`"` + strings.Repeat("a", MaxBytes) + `"`))
	assert.Equal(t, CodeSize, code(err))
	_, err = Admit([]byte(`"` + strings.Repeat("a", MaxBytes-2) + `"`))
	assert.NoError(t, err, "exactly the limit")
}

const (
	observed = `{"status":"ok","result":{"b":2,"a":"<x>"}}`
	input    = `{"schema_b64":"c2NoZW1h","scope_id":"s-1","extra":"not taken"}`
)

func TestComposeBuildsTheSameBytesFromTheSameSources(t *testing.T) {
	d, err := Parse(example)
	require.NoError(t, err)
	got, err := Compose(d, map[string][]byte{"observed": []byte(observed), "input": []byte(input), "unused": []byte("1.5")})
	require.NoError(t, err)
	member := base64.StdEncoding.EncodeToString([]byte("{\"a\":\"\\u003cx\\u003e\",\"b\":2}"))
	assert.Equal(t, `{"observation_b64":"`+member+`","schema_b64":"c2NoZW1h","scope_id":"s-1"}`, string(got))

	again, err := Compose(d, map[string][]byte{
		"observed": []byte("{ \"result\" : {\"a\":\"\\u003cx>\", \"b\":2}, \"status\":\"ok\" }"),
		"input":    []byte(input),
	})
	require.NoError(t, err)
	assert.Equal(t, string(got), string(again), "the bytes follow the values, not their writing")
}

func TestComposeCarriesAWholeValueUnchanged(t *testing.T) {
	d, err := Parse("{list=k, number=n}")
	require.NoError(t, err)
	got, err := Compose(d, map[string][]byte{"k": []byte(`[3,1,{"z":1,"a":9007199254740991}]`), "n": []byte(`-5`)})
	require.NoError(t, err)
	assert.Equal(t, `{"list":[3,1,{"a":9007199254740991,"z":1}],"number":-5}`, string(got))
}

func TestComposeRefusesWhatItCannotTakeExactly(t *testing.T) {
	d, err := Parse(example)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		observed, input string
		want            string
	}{
		"source missing":                 {"", input, CodeSource},
		"input missing":                  {observed, "", CodeSource},
		"member missing":                 {`{"status":"error","error":"send denied"}`, input, CodeSource},
		"source is not an object":        {`[1]`, input, CodeSource},
		"caller member missing":          {observed, `{"scope_id":"s"}`, CodeSource},
		"lossy number in the member":     {`{"result":{"n":9007199254740993}}`, input, CodeNumber},
		"lossy number beside the member": {`{"result":{},"n":0.5}`, input, CodeNumber},
		"lossy number in the input":      {observed, `{"schema_b64":"a","scope_id":"b","n":1.0}`, CodeNumber},
		"repeated key":                   {`{"result":1,"result":2}`, input, CodeText},
	} {
		sources := map[string][]byte{}
		if c.observed != "" {
			sources["observed"] = []byte(c.observed)
		}
		if c.input != "" {
			sources["input"] = []byte(c.input)
		}
		out, err := Compose(d, sources)
		assert.Equal(t, c.want, code(err), name)
		assert.Nil(t, out, name)
	}
}

func TestComposeBoundsWhatItBuilds(t *testing.T) {
	d, err := Parse("{a=k#b64}")
	require.NoError(t, err)
	_, err = Compose(d, map[string][]byte{"k": []byte(`"` + strings.Repeat("a", MaxBytes-2) + `"`)})
	assert.Equal(t, CodeSize, code(err), "the base64 of a source at the limit is over it")
}

func TestCanonicalRefusesAValueWithoutAnEncoding(t *testing.T) {
	_, err := Canonical(make(chan int))
	assert.Equal(t, CodeText, code(err))
	_, err = Canonical(strings.Repeat("a", MaxBytes))
	assert.Equal(t, CodeSize, code(err))
	assert.Equal(t, "COMPOSE_SIZE: x", (&Error{Code: CodeSize, Detail: "x"}).Error())
}

func TestParseNamesAreASCIIIdentifiers(t *testing.T) {
	d, err := Parse("{AZaz09_=zZaA_09.aZ_9}")
	require.NoError(t, err)
	assert.Equal(t, Member{Target: "AZaz09_", Key: "zZaA_09", Field: "aZ_9"}, d.Members[0])
	for _, bad := range []string{"@a", "[a", "`a", "a@", "a[", "a`", "a/", "a:", "0", "9a", "é"} {
		_, err := Parse("{a=" + bad + "}")
		assert.Equal(t, CodeSyntax, code(err), "%q", bad)
	}
	_, err = Parse("{}")
	assert.ErrorContains(t, err, "is not target=source", "empty braces are a declaration without a member")
	_, err = Parse("{")
	assert.ErrorContains(t, err, "between braces")
}

func TestAdmitKnowsWhereTheSurrogateRangeEnds(t *testing.T) {
	for _, raw := range []string{`"\ud7ff"`, `"\ue000"`, `"\udbff\udfff"`, `"\ud800\udc00x"`, `{"\ud800\udc00":"\t"}`} {
		_, err := Admit([]byte(raw))
		assert.NoError(t, err, raw)
	}
	for _, raw := range []string{`"\udbff"`, `"\udfff"`, `"x\udc00"`, `"\ud800\ue000"`, `"\ud800\udbff"`, `{"\udc00":1}`} {
		_, err := Admit([]byte(raw))
		assert.Equal(t, CodeText, code(err), raw)
	}
}

func TestCanonicalAcceptsExactlyTheLimit(t *testing.T) {
	b, err := Canonical(strings.Repeat("a", MaxBytes-2))
	require.NoError(t, err)
	assert.Len(t, b, MaxBytes)
}

func TestReadFollowsWhatWasComposedToTheEnd(t *testing.T) {
	p, err := Read([]Step{
		{Input: "input", Output: "x"},      // 0
		{Input: "{a=x}", Output: "bound"},  // 1
		{Input: "input", Output: "side"},   // 2: not derived
		{Input: "bound", Output: "mid"},    // 3: derived
		{Input: "mid", Output: "verdict"},  // 4: derived through 3
		{Input: "side", Output: "other"},   // 5: not derived
		{Input: "{b=x}", Output: "second"}, // 6
	})
	require.NoError(t, err)
	assert.Equal(t, map[int]bool{0: true, 1: true, 3: true, 4: true, 6: true}, p.Lineage)
	assert.Equal(t, map[string]bool{"x": true}, p.Referenced())

	_, err = Read([]Step{{Input: "input", Output: "x"}, {Input: "{a=x}", Output: "b"}, {Input: "b", Output: "mid"}, {Input: "mid", Output: "v"}, {Input: "input", Output: "mid"}})
	assert.Equal(t, CodeGraph, code(err), "a variable on the path from a composition is written once")
	_, err = Read([]Step{{Input: "input", Output: "x"}, {Input: "{a=x}", Output: "b"}, {Input: "input", Output: "k"}, {Input: "ghost", Output: "m"}, {Input: "input", Output: "k"}})
	assert.NoError(t, err, "a variable no composition depends on stays the engine's business")
	_, err = Read([]Step{{Input: "input", Output: "x"}, {Input: "{a=x}", Output: "b"}, {Input: "b", Output: "c"}, {Input: "{c=c, d=e}", Output: "d"}})
	assert.Equal(t, CodeGraph, code(err))
}

func TestAdmitDecodedTakesNoNumber(t *testing.T) {
	b, err := AdmitDecoded(map[string]any{"b": []any{"x", true, nil}, "a": "y"})
	require.NoError(t, err)
	assert.Equal(t, `{"a":"y","b":["x",true,null]}`, string(b))
	for name, v := range map[string]any{
		"integer": 1, "float": 1.0, "deep in an array": []any{[]any{2}}, "deep in an object": map[string]any{"a": map[string]any{"b": 3}},
	} {
		_, err := AdmitDecoded(v)
		assert.Equal(t, CodeNumber, code(err), name)
	}
	_, err = AdmitDecoded(0.5)
	assert.Equal(t, CodeNumber, code(err))
	_, err = AdmitDecoded(make(chan int))
	assert.Equal(t, CodeText, code(err))
}

func TestFromText(t *testing.T) {
	for text, want := range map[string]Step{
		"a@1.0.f(input)":                     {Input: "input", Output: "result"},
		"a@1.0.f({a=x, b=input.c}) -> bound": {Input: "{a=x, b=input.c}", Output: "bound"},
		"a.f(x) ->  spaced ":                 {Input: "x", Output: "spaced"},
	} {
		s, err := FromText(text)
		require.NoError(t, err, text)
		assert.Equal(t, want, s, text)
	}
	for _, text := range []string{"a.f x", "a.f(x", "a.f x)", "a.f(x) -> ", ""} {
		_, err := FromText(text)
		assert.Equal(t, CodeSyntax, code(err), text)
	}
}
