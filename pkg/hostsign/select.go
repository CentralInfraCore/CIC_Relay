// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
)

// SameJSON reports whether two JSON values are the same document, numbers compared by their written form.
func SameJSON(a, b json.RawMessage) bool {
	decode := func(raw json.RawMessage) (any, bool) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			return nil, false
		}
		return v, true
	}
	x, ok1 := decode(a)
	y, ok2 := decode(b)
	return ok1 && ok2 && reflect.DeepEqual(x, y)
}

// SelectUnique is the select-unique rule of an effective-configuration profile, applied to a list that is already shown to be whole: the
// member pick of the one element that satisfies every where-condition, when that element also satisfies every require-condition and the
// member has the form of pattern (when one is given). With no matching element, several, a failing requirement or a member of another form
// nothing is derived (ok is false): the absence of a proof is never a value. The conditions are already bound to the requested object. The
// o1verify check of an observation and the adoption of an object that already exists both derive a relation by this one function.
func SelectUnique(list []map[string]json.RawMessage, where, require map[string]json.RawMessage, pick, pattern string) (json.RawMessage, bool) {
	var hit map[string]json.RawMessage
	for _, el := range list {
		match := true
		for k, w := range where {
			if v, ok := el[k]; !ok || !SameJSON(v, w) {
				match = false
				break
			}
		}
		if match {
			if hit != nil {
				return nil, false
			}
			hit = el
		}
	}
	if hit == nil {
		return nil, false
	}
	for k, w := range require {
		if v, ok := hit[k]; !ok || !SameJSON(v, w) {
			return nil, false
		}
	}
	v, ok := hit[pick]
	if !ok {
		return nil, false
	}
	if pattern != "" {
		var s string
		if json.Unmarshal(v, &s) != nil || !regexp.MustCompile(pattern).MatchString(s) {
			return nil, false
		}
	}
	return v, true
}

// UniqueKeys reports whether raw is one JSON document in which no object, at any depth, repeats a key. The host applies it to a list answer
// before deriving anything from it, so that two readers of the same bytes cannot take different members.
func UniqueKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return true
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				key, isStr := k.(string)
				if err != nil || !isStr || seen[key] {
					return false
				}
				seen[key] = true
				if !walk() {
					return false
				}
			}
		case '[':
			for dec.More() {
				if !walk() {
					return false
				}
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	if !walk() {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}
