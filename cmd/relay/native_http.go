package main

import (
	"fmt"
	"os"

	"centralrelay/core/cabinet"
)

// allowNativeHTTPEnv is the operator's explicit permission of the native http@1.0 capability.
const allowNativeHTTPEnv = "CIC_ALLOW_NATIVE_HTTP"

// nativeHTTPOptionFromEnv returns the cabinet option of the permission: none unless the variable is exactly "1". Any value
// other than "1", "0" or empty is a configuration error rather than a silent refusal or permission.
func nativeHTTPOptionFromEnv() ([]cabinet.CabinetOption, error) {
	switch v := os.Getenv(allowNativeHTTPEnv); v {
	case "", "0":
		return nil, nil
	case "1":
		return []cabinet.CabinetOption{cabinet.WithNativeHTTP()}, nil
	default:
		return nil, fmt.Errorf("%s: unknown value %q (want 1 or 0)", allowNativeHTTPEnv, v)
	}
}
