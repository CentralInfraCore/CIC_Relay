//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package enginecli

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// sealedPath is how the child names the sealed object: the first inherited descriptor.
const sealedPath = "/proc/self/fd/3"

// allSeals forbid every later change of the object's content and length, and any change of the seals themselves.
const allSeals = unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL

// sealed copies raw into an anonymous memory object, seals it and returns it with the bytes read back AFTER sealing: those, and no
// others, are what a later execution of the object runs.
func sealed(raw []byte) (*os.File, []byte, error) {
	fd, err := unix.MemfdCreate("cic-engine", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) { // a kernel older than MFD_EXEC: the object is executable there by default
		fd, err = unix.MemfdCreate("cic-engine", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	}
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "cic-engine")
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, allSeals); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	back, err := io.ReadAll(io.NewSectionReader(f, 0, int64(len(raw))+1))
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, back, nil
}
