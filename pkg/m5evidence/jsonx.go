package m5evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// maxSafeInt is the largest integer magnitude the numeric profile allows (2^53-1).
const maxSafeInt = 1<<53 - 1

// maxDepth is the deepest JSON nesting the verifier decodes.
const maxDepth = 32

// intTokenRE is the one canonical decimal spelling of an integer: an optional minus and no leading zero.
var intTokenRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// numberError is the error of a number token outside the integer-only numeric profile.
type numberError struct{ msg string }

// Error renders the profile violation.
func (e *numberError) Error() string { return e.msg }

// checkNumberToken reports a *numberError unless tok is a plain canonical decimal integer within +-(2^53-1), and not "-0".
func checkNumberToken(tok string) error {
	if !intTokenRE.MatchString(tok) {
		return &numberError{fmt.Sprintf("number %q is not a plain decimal integer", tok)}
	}
	if tok == "-0" {
		return &numberError{`number "-0" is not canonical`}
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n > maxSafeInt || n < -maxSafeInt {
		return &numberError{fmt.Sprintf("number %q is outside +-2^53-1", tok)}
	}
	return nil
}

// scanRawNumbers walks the raw JSON text outside strings and checks every number token before any decoder sees the
// bytes, so that spellings a decoder would silently accept (1.0, 1e3, -0, 9007199254740992) are refused as they are written.
func scanRawNumbers(raw []byte) error {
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
			for j < len(raw) && !bytes.ContainsRune([]byte(" \t\r\n,]}"), rune(raw[j])) {
				j++
			}
			if err := checkNumberToken(string(raw[i:j])); err != nil {
				return err
			}
			i = j
		default:
			i++
		}
	}
	return nil
}

// decodeStrict decodes exactly one JSON value from raw into nil, bool, string, json.Number (an integer token that passed
// the numeric profile), []any or map[string]any. It refuses invalid UTF-8, a duplicate object key, trailing data, nesting
// deeper than maxDepth and (before decoding) any number token outside the integer-only profile; the last is a *numberError.
func decodeStrict(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not valid UTF-8")
	}
	if err := scanRawNumbers(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

// decodeValue reads the next value from dec.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("nested too deeply")
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, dup := m[key]; dup {
					return nil, fmt.Errorf("duplicate object key %q", key)
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return m, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, errors.New("unexpected delimiter")
	case json.Number:
		if err := checkNumberToken(string(v)); err != nil {
			return nil, err
		}
		return v, nil
	default:
		return t, nil
	}
}

// decodeObject is decodeStrict for a document that must be a JSON object.
func decodeObject(raw []byte) (map[string]any, error) {
	v, err := decodeStrict(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// canonicalBytes encodes a decoded value as cic-canonical-json-v1: object keys sorted, no whitespace, Go's JSON string
// escaping, integers exactly as spelled (the numeric profile admits only one spelling of each).
func canonicalBytes(v any) ([]byte, error) { return json.Marshal(v) }

// sha256Hex returns "sha256:" and the lowercase hex sha256 of b.
func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// canonicalDigest returns the digest of the canonical form of the JSON document raw, decoded strictly.
func canonicalDigest(raw []byte) (string, error) {
	v, err := decodeStrict(raw)
	if err != nil {
		return "", err
	}
	c, err := canonicalBytes(v)
	if err != nil {
		return "", err
	}
	return sha256Hex(c), nil
}

// prrDomain prefixes the canonical body bytes in canonical_prr_digest, so that it differs from request_body_sha256 even
// when the serializer is the canonical one.
const prrDomain = "CICPRRv1\n"

// canonicalPRRDigest is sha256(prrDomain + canonical body bytes).
func canonicalPRRDigest(canonicalBody []byte) string {
	return sha256Hex(append([]byte(prrDomain), canonicalBody...))
}
