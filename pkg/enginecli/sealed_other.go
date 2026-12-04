//go:build !linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package enginecli

import (
	"errors"
	"os"
)

// sealedPath is unused where no sealed object exists.
const sealedPath = ""

// sealed refuses: without a content-immutable executable object the digested bytes cannot be guaranteed to be the executed ones.
func sealed([]byte) (*os.File, []byte, error) {
	return nil, nil, errors.New("this platform offers no content-immutable executable object")
}
