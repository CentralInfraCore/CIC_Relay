package realizationrel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/strictjson"
)

// MaxSafeInt is the largest integer magnitude a value may carry. The numeric profile is integers only, explicitly and
// fail-closed: a fraction, an exponent form, a number outside +-(2^53-1), NaN or Inf, "-0" or a number with a leading zero
// (or any other spelling that is not the one canonical decimal form) is refused with NUMBER_NOT_SUPPORTED. Floating point
// is unsupported in this PoC: it has no single spelling across implementations, so the canonical form (and an independent
// reproduction) would not be unique.
const MaxSafeInt = 1<<53 - 1

// maxValueDepth is the deepest nesting a value may have; deeper input is refused.
const maxValueDepth = 32

var (
	// intRE is the one canonical decimal spelling of an integer: an optional minus, no leading zero.
	intRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	// segRE is the closed form of one path segment.
	segRE = regexp.MustCompile(`^[A-Za-z0-9_:@/+=~-]{1,128}$`)
)

// numberErr is the one refusal of the numeric profile; it keeps its code through every wrapper (see reclass).
func numberErr(format string, a ...any) error { return refuse(CodeNumberProfile, format, a...) }

// reclass turns a value error into the refusal of the calling context, except that a numeric-profile refusal keeps its own code.
func reclass(code Code, what string, err error) error {
	if CodeOf(err) == CodeNumberProfile {
		return refuse(CodeNumberProfile, "%s: %v", what, err.(*Refusal).Detail)
	}
	return refuse(code, "%s: %v", what, err)
}

// checkNumber returns the integer a JSON number token spells, or the numeric-profile refusal.
func checkNumber(s string) (int64, error) {
	if !intRE.MatchString(s) {
		return 0, numberErr("number %q is not a plain decimal integer (no fraction, exponent, leading zero, sign other than -, NaN or Inf)", s)
	}
	if s == "-0" {
		return 0, numberErr("number \"-0\" is not canonical")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > MaxSafeInt || n < -MaxSafeInt {
		return 0, numberErr("number %q is outside +-2^53-1", s)
	}
	return n, nil
}

// scanNumbers walks raw JSON text outside strings and checks every number token with checkNumber, so a number that the
// JSON decoder would accept in a form this profile forbids (1.0, 1e3, 9007199254740992, -0) is refused by its own code.
func scanNumbers(raw []byte) error {
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c == '"':
			i++
			for i < len(raw) && raw[i] != '"' {
				if raw[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '-' || (c >= '0' && c <= '9'):
			j := i
			for j < len(raw) && !strings.ContainsRune(" \t\r\n,]}", rune(raw[j])) {
				j++
			}
			if _, err := checkNumber(string(raw[i:j])); err != nil {
				return err
			}
			i = j
		default:
			i++
		}
	}
	return nil
}

// sha returns the "sha256:<hex>" digest of b.
func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// normalizeValue returns v in the closed value form: nil, bool, string (valid UTF-8), int64 (|n| <= MaxSafeInt), []any and
// map[string]any of such. Anything else, including a float, is refused.
func normalizeValue(v any, depth int) (any, error) {
	if depth > maxValueDepth {
		return nil, fmt.Errorf("value is nested deeper than %d", maxValueDepth)
	}
	switch t := v.(type) {
	case nil, bool:
		return t, nil
	case string:
		if !utf8.ValidString(t) {
			return nil, fmt.Errorf("string is not valid UTF-8")
		}
		return t, nil
	case json.Number:
		n, err := checkNumber(string(t))
		if err != nil {
			return nil, err
		}
		return n, nil
	case float32, float64:
		return nil, numberErr("floating-point value %v is unsupported (integers only)", t)
	case int:
		return normalizeValue(int64(t), depth)
	case int64:
		if t > MaxSafeInt || t < -MaxSafeInt {
			return nil, numberErr("integer %d is outside +-2^53-1", t)
		}
		return t, nil
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			n, err := normalizeValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			if !utf8.ValidString(k) {
				return nil, fmt.Errorf("key is not valid UTF-8")
			}
			n, err := normalizeValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = n
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value type %T", v)
	}
}

// decodeValue reads one JSON value strictly (no duplicate key at any depth, nothing after it) into the closed value form.
func decodeValue(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("not valid UTF-8")
	}
	if err := scanNumbers(raw); err != nil {
		return nil, err
	}
	if err := strictjson.Unique(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected data after the JSON value")
	}
	return normalizeValue(v, 0)
}

// canonicalBytes returns the canonical JSON bytes of v.
func canonicalBytes(v any) ([]byte, error) { return canonicaljson.ToJSONOriginal(v) }

// eq compares two values in the closed form by their canonical bytes.
func eq(a, b any) bool {
	x, err1 := canonicalBytes(a)
	y, err2 := canonicalBytes(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// sortedKeys returns the keys of m in sorted order.
func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ---- paths ----
//
// A concrete path is dot-separated segments of segRE; a pattern is a concrete path whose last segment may be "*", which
// matches exactly one segment. A map member's key is therefore always one segment.

// validConcrete reports whether p is a concrete path: at most 8 dot-separated segments of the closed form.
func validConcrete(p string) bool {
	segs := strings.Split(p, ".")
	if len(segs) > 8 {
		return false
	}
	for _, s := range segs {
		if !segRE.MatchString(s) {
			return false
		}
	}
	return true
}

// isWild reports whether p is a pattern ending in ".*".
func isWild(p string) bool { return strings.HasSuffix(p, ".*") }

// validPattern reports whether p is a concrete path or one whose last segment is "*".
func validPattern(p string) bool {
	if isWild(p) {
		return validConcrete(p[:len(p)-2])
	}
	return validConcrete(p)
}

// matches reports whether the concrete path is matched by the pattern.
func matches(pat, path string) bool {
	if !isWild(pat) {
		return pat == path
	}
	prefix := pat[:len(pat)-1]
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	rest := path[len(prefix):]
	return rest != "" && !strings.Contains(rest, ".")
}

// overlap reports whether some concrete path is matched by both patterns.
func overlap(a, b string) bool {
	switch {
	case !isWild(a) && !isWild(b):
		return a == b
	case !isWild(a):
		return matches(b, a)
	case !isWild(b):
		return matches(a, b)
	default:
		return a == b
	}
}

// specificity orders the patterns that match one path: an exact path is more specific than a wildcard.
func specificity(p string) int {
	if isWild(p) {
		return 1
	}
	return 2
}
