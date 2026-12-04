// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build !wasip1

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestANativeBuildRefusesToRun(t *testing.T) {
	var code []int
	defer func(f func(int)) { exit = f }(exit)
	exit = func(c int) { code = append(code, c) }
	main()
	assert.Equal(t, []int{2}, code)
}
