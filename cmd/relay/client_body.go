// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"centralrelay/pkg/stepinput"
)

// decodeClientBody decodes a request body that becomes a workflow input into v, and refuses what the decoder would take
// with a loss or in one of several ways: invalid UTF-8, a repeated object key, an unpaired surrogate, or a member of v
// spelled with another letter case (the decoder would take it for that member). Unknown members are ignored as before.
// The bytes themselves are not retained.
func decodeClientBody(body []byte, v any) error {
	if err := stepinput.Unambiguous(body); err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return err
	}
	fields := reflect.TypeOf(v).Elem()
	for i := range fields.NumField() {
		name, _, _ := strings.Cut(fields.Field(i).Tag.Get("json"), ",")
		for member := range members {
			if member != name && strings.EqualFold(member, name) {
				return fmt.Errorf("the member %q is spelled %q", member, name)
			}
		}
	}
	return nil
}
