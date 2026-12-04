// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package evidencestore is the content-addressed evidence store of WP4-STORE: objects are kept and found by the sha256 of
// their bytes. The store is no trust root: every object read is digested again. It also carries the Bag, the objects one
// step collects until the relay persists them.
package evidencestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
)

// The refusal codes of a read (WP4-VER-8.2) and of a collection.
const (
	// CodeMissing: a referenced object can not be resolved.
	CodeMissing = "EVIDENCE_MISSING"
	// CodeMismatch: the bytes are not the ones of the referenced digest.
	CodeMismatch = "EVIDENCE_DIGEST_MISMATCH"
	// CodeLimit: a step collects more, or larger, objects than allowed.
	CodeLimit = "EVIDENCE_LIMIT"
)

// The limits of one step's collection.
const (
	// MaxObjectBytes bounds one object.
	MaxObjectBytes = 8 << 20
	// MaxObjects bounds the number of distinct objects.
	MaxObjects = 128
	// MaxBytes bounds their total size.
	MaxBytes = 32 << 20
)

// digestRE is sha256: and 64 lowercase hex.
var digestRE = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)

// Error is a refusal with its code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Digest is the object concerned.
	Digest string
	// Detail says what does not hold.
	Detail string
}

// Error renders the code, the digest and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Digest + ": " + e.Detail }

// Digest is the address of bytes.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Bag collects the objects of one step. It is safe for concurrent use; the zero value is not usable.
type Bag struct {
	mu      sync.Mutex
	objects map[string][]byte
	size    int
}

// NewBag returns an empty collection.
func NewBag() *Bag { return &Bag{objects: map[string][]byte{}} }

// Add keeps a copy of b and returns its digest. The same bytes are kept once.
func (g *Bag) Add(b []byte) (string, error) {
	d := Digest(b)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, has := g.objects[d]; has {
		return d, nil
	}
	if len(b) > MaxObjectBytes || len(g.objects) >= MaxObjects || g.size+len(b) > MaxBytes {
		return "", &Error{Code: CodeLimit, Digest: d, Detail: fmt.Sprintf("%d bytes on top of %d objects of %d bytes", len(b), len(g.objects), g.size)}
	}
	g.objects[d] = append([]byte{}, b...)
	g.size += len(b)
	return d, nil
}

// Objects are the collected objects, in the order of their digests.
func (g *Bag) Objects() [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	digests := make([]string, 0, len(g.objects))
	for d := range g.objects {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	out := make([][]byte, 0, len(digests))
	for _, d := range digests {
		out = append(out, g.objects[d])
	}
	return out
}

// bagKey is the context key of a step's collection.
type bagKey struct{}

// WithBag returns ctx carrying g.
func WithBag(ctx context.Context, g *Bag) context.Context {
	return context.WithValue(ctx, bagKey{}, g)
}

// BagFrom returns the collection of ctx, if any.
func BagFrom(ctx context.Context) (*Bag, bool) {
	g, ok := ctx.Value(bagKey{}).(*Bag)
	return g, ok && g != nil
}

// Store keeps objects in files named by their digest.
type Store struct{ dir string }

// Open makes dir the store, creating it if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// path is the file of a digest.
func (s *Store) path(digest string) (string, error) {
	m := digestRE.FindStringSubmatch(digest)
	if m == nil {
		return "", &Error{Code: CodeMissing, Digest: digest, Detail: "not a digest"}
	}
	return filepath.Join(s.dir, m[1]), nil
}

// Get reads an object and checks that its bytes are those of the digest.
func (s *Store) Get(digest string) ([]byte, error) {
	p, err := s.path(digest)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- a file of the store, named by a checked digest
	if err != nil {
		return nil, &Error{Code: CodeMissing, Digest: digest, Detail: err.Error()}
	}
	if got := Digest(b); got != digest {
		return nil, &Error{Code: CodeMismatch, Digest: digest, Detail: "the stored bytes digest to " + got}
	}
	return b, nil
}

// Put stores b durably (written aside, flushed, renamed, the directory flushed), reads it back and returns its digest. An
// object already there with the right bytes is kept; one with other bytes is replaced.
func (s *Store) Put(b []byte) (string, error) {
	d := Digest(b)
	if _, err := s.Get(d); err == nil {
		return d, nil
	}
	p, err := s.path(d)
	if err != nil {
		return "", err
	}
	if err := writeDurable(s.dir, p, b); err != nil {
		return "", err
	}
	if _, err := s.Get(d); err != nil {
		return "", err
	}
	return d, nil
}

// writeDurable writes b to the file p in dir atomically and durably. Whatever it left aside after a failure is removed; the
// removal after the rename finds nothing and says so, which is not looked at.
func writeDurable(dir, p string, b []byte) error {
	tmp, err := os.CreateTemp(dir, ".put-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.Write(b)
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the store directory
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
