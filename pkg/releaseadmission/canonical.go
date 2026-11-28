package releaseadmission

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
)

// The placeholder canonical form of the reference model (verify_status.canonical_digest): compact JSON with sorted keys,
// non-ASCII characters left as they are (ensure_ascii=False) and the short escapes Python's json module uses. It is NOT the
// normative canonicalisation (that is review-bound); the digests of the shared vectors are over exactly this form, so a
// differential comparison with the reference needs exactly this form. Numbers are written as the literal they were decoded from
// (json.Number); an int is written as its decimal.

// CanonicalDigest is sha256:<hex> of the placeholder canonical form of v.
func CanonicalDigest(v any) (string, error) {
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return "", err
	}
	sum := sha256.Sum256(b.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// writeCanonical writes v in the placeholder canonical form; a value outside the JSON domain is an error.
func writeCanonical(b *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case string:
		writePyString(b, t)
	case json.Number:
		b.WriteString(t.String())
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writePyString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("value of type %T has no canonical form", v)
	}
	return nil
}

// shortEscapes are the escapes json.dumps writes for control characters that have one.
var shortEscapes = map[rune]string{'"': `\"`, '\\': `\\`, '\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}

// writePyString writes s the way json.dumps(ensure_ascii=False) does.
func writePyString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		if esc, ok := shortEscapes[r]; ok {
			b.WriteString(esc)
			continue
		}
		if r < 0x20 {
			fmt.Fprintf(b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
}

// jsonNumber is an integer literal in the canonical domain.
func jsonNumber(s string) json.Number { return json.Number(s) }
