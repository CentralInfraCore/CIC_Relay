package approvalledger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrLockHeld is returned by FS.Lock when another holder has the exclusive lock.
var ErrLockHeld = errors.New("lock is held by another holder")

// File is the part of a file the ledger writes through.
type File interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
	Name() string
}

// FS is the small filesystem surface the ledger uses. It exists so that a test can inject write failures and
// simulate a crash at every step of a durable write; production uses the OS implementation (OSFS).
type FS interface {
	MkdirAll(dir string, perm os.FileMode) error
	ReadFile(name string) ([]byte, error)
	CreateTemp(dir, pattern string) (File, error)
	Rename(oldName, newName string) error
	Remove(name string) error
	// SyncDir flushes the directory entries (creates, renames) to stable storage.
	SyncDir(dir string) error
	// ListTemp returns the names (not paths) of the stale temporary files in dir.
	ListTemp(dir string) ([]string, error)
	// Lock takes an exclusive, non-blocking lock on path; ErrLockHeld if it is taken.
	Lock(path string) (unlock func(), err error)
}

// OSFS is the production filesystem.
type OSFS struct{}

// MkdirAll creates dir.
func (OSFS) MkdirAll(dir string, perm os.FileMode) error { return os.MkdirAll(dir, perm) }

// ReadFile reads a file.
func (OSFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) } // #nosec G304 -- operator-supplied path

// CreateTemp creates a 0600 temporary file.
func (OSFS) CreateTemp(dir, pattern string) (File, error) { return os.CreateTemp(dir, pattern) }

// Rename renames a file.
func (OSFS) Rename(oldName, newName string) error { return os.Rename(oldName, newName) }

// Remove removes a file.
func (OSFS) Remove(name string) error { return os.Remove(name) }

// SyncDir fsyncs a directory.
func (OSFS) SyncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- operator-supplied directory
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ListTemp lists stale temporary files.
func (OSFS) ListTemp(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Lock takes flock(LOCK_EX|LOCK_NB) on path.
func (OSFS) Lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrLockHeld, path)
		}
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// writeAtomic replaces dir/name by data: temporary file, fsync, rename, directory fsync. A crash at any step leaves
// either the old or the new content. A stale temporary file is removed on failure.
func writeAtomic(fs FS, dir, name string, data []byte) error {
	tmp, err := fs.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			fs.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := fs.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	renamed = true
	return fs.SyncDir(dir)
}

// isNotExist reports whether err means that the file does not exist.
func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }
