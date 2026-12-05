// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package registryrelease

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

// A PrimitiveRelease is signed over a canonical JSON of what its compiler (Python, YAML 1.1) read from the file: keys
// sorted, no spaces, everything outside printable ASCII escaped. The record is read here with a YAML 1.2 library, so only
// the scalars both read alike are accepted and every other one refuses the record: no value is guessed.

var (
	// plainInt is the one integer spelling accepted.
	plainInt = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	// otherInYAML11 are the plain spellings YAML 1.1 reads as something other than a string, beyond the ones accepted:
	// booleans, nulls, numbers in every base, timestamps, the merge key and the value key.
	otherInYAML11 = []*regexp.Regexp{
		regexp.MustCompile(`^(yes|Yes|YES|no|No|NO|True|TRUE|False|FALSE|on|On|ON|off|Off|OFF|Null|NULL|<<|=)$`),
		regexp.MustCompile(`^[-+]?(0b[0-1_]+|0[0-7_]+|0x[0-9a-fA-F_]+|(0|[1-9][0-9_]*)|[1-9][0-9_]*(:[0-5]?[0-9])+)$`),
		regexp.MustCompile(`^([-+]?([0-9][0-9_]*)\.[0-9_]*([eE][-+][0-9]+)?|\.[0-9][0-9_]*([eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`),
		regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(\.[0-9]*)?([ \t]*(Z|[-+][0-9]{1,2}(:[0-9]{2})?))?)$`),
	}
)

// value is a YAML node as the compiler read it, or an error naming what the two readings could differ on.
func value(n *yaml.Node) (any, error) {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("line %d: anchors and aliases are not read", n.Line)
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return nil, fmt.Errorf("line %d: explicit tags are not read", n.Line)
	}
	switch n.Kind {
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, err := value(n.Content[i])
			if err != nil {
				return nil, err
			}
			key, isString := k.(string)
			if _, twice := out[key]; !isString || twice {
				return nil, fmt.Errorf("line %d: a key is not a string or is repeated", n.Content[i].Line)
			}
			if out[key], err = value(n.Content[i+1]); err != nil {
				return nil, err
			}
		}
		return out, nil
	case yaml.SequenceNode:
		out := []any{}
		for _, c := range n.Content {
			v, err := value(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		return scalar(n)
	}
	return nil, fmt.Errorf("line %d: not a value", n.Line)
}

// scalar is a scalar as both YAML readings have it.
func scalar(n *yaml.Node) (any, error) {
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return n.Value, nil
	}
	switch s := n.Value; {
	case s == "true", s == "false":
		return s == "true", nil
	case s == "", s == "~", s == "null":
		return nil, nil
	case plainInt.MatchString(s):
		return json.Number(s), nil
	case slices.ContainsFunc(otherInYAML11, func(r *regexp.Regexp) bool { return r.MatchString(s) }):
		return nil, fmt.Errorf("line %d: the plain scalar %q is not read alike by YAML 1.1 and 1.2", n.Line, s)
	default:
		return s, nil
	}
}

// pythonJSON writes v as Python's json.dumps(v, sort_keys=True, separators=(",", ":")) does for the values of value.
func pythonJSON(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(string(t))
	case string:
		pythonString(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			pythonJSON(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys) // byte order of UTF-8 is code point order
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pythonString(b, k)
			b.WriteByte(':')
			pythonJSON(b, t[k])
		}
		b.WriteByte('}')
	}
}

// shortEscapes are the two-character escapes of Python's ASCII encoder.
var shortEscapes = map[rune]string{'"': `\"`, '\\': `\\`, '\b': `\b`, '\f': `\f`, '\n': `\n`, '\r': `\r`, '\t': `\t`}

// pythonString writes a string as Python's ASCII encoder does.
func pythonString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch e, short := shortEscapes[r]; {
		case short:
			b.WriteString(e)
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
}
