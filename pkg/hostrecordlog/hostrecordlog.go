// Package hostrecordlog is the durable, authenticated log of the interaction records the host made of its own reads. A record that
// a document carries proves nothing about who wrote it, and a file named by its own digest proves only that its content was not
// changed. Membership of this log is what ties a record to the host: an entry exists only if a process holding the host's log key
// appended it, entries are chained to each other, and a head file (also authenticated) says how long the chain is, so that a
// removed tail, a reordered or replaced entry and an entry written by anyone without the key are all detected when membership is
// asked for.
//
// What it does not prove, and does not claim: that the key holder is honest, or time. The key is a secret of the relay's own trust
// domain; a party who holds it can write any history. A copy of the whole directory from an earlier time (chain and head together)
// is a valid earlier state and is not detected here; the ledger and an external anchor are the means against that.
package hostrecordlog

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// chainFile is the append-only chain; headFile the authenticated length and last hash of it.
	chainFile = "chain.log"
	// headFile is the authenticated head, written after the chain.
	headFile = "head.json"
	// MinKeyBytes is the shortest key the log accepts.
	MinKeyBytes = 32
	// genesis is the "previous hash" of the first entry.
	genesis = "CICHOSTRECORDLOGv0"
	// domain separates this log's authenticators from any other use of the key.
	domain = "CICHOSTRECORDLOGv0"
)

// Entry is one membership: a record digest, the digest of the authorization that allowed the read, and its place in the chain.
type Entry struct {
	Seq    int    `json:"seq"`
	Prev   string `json:"prev"`
	Digest string `json:"digest"`
	Authz  string `json:"authz"`
	MAC    string `json:"mac"`
}

// head is the authenticated state of the chain.
type head struct {
	Seq  int    `json:"seq"`
	Hash string `json:"hash"`
	MAC  string `json:"mac"`
}

// ErrChain is wrapped by every failure of the chain to verify.
var ErrChain = errors.New("hostrecordlog: the chain does not verify")

// Log is the log of one directory under one key.
type Log struct {
	mu  sync.Mutex
	dir string
	key []byte
}

// Open returns the log of dir under key. It verifies the chain that exists; a chain that does not verify is an error, never repaired.
func Open(dir string, key []byte) (*Log, error) {
	if len(key) < MinKeyBytes {
		return nil, fmt.Errorf("hostrecordlog: the key is %d bytes, at least %d are required", len(key), MinKeyBytes)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: dir, key: append([]byte(nil), key...)}
	if _, err := l.verify(); err != nil {
		return nil, err
	}
	return l, nil
}

// mac is the authenticator of a body under the log key.
func (l *Log) mac(parts ...string) string {
	h := hmac.New(sha256.New, l.key)
	h.Write([]byte(domain))
	for _, p := range parts {
		h.Write([]byte{'\n'})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// entryMAC is the authenticator of an entry's fields.
func (l *Log) entryMAC(e Entry) string {
	return l.mac("entry", fmt.Sprint(e.Seq), e.Prev, e.Digest, e.Authz)
}

// lineHash is the hash the next entry chains to.
func lineHash(line []byte) string {
	s := sha256.Sum256(line)
	return hex.EncodeToString(s[:])
}

// verify reads the whole chain and its head and returns the entries; any deviation is ErrChain.
func (l *Log) verify() ([]Entry, error) {
	var entries []Entry
	prev := genesis
	f, err := os.Open(filepath.Join(l.dir, chainFile)) // #nosec G304 -- the log's own directory
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			var e Entry
			dec := json.NewDecoder(strings.NewReader(string(line)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				return nil, fmt.Errorf("%w: entry %d is unreadable: %v", ErrChain, len(entries), err)
			}
			if e.Seq != len(entries) || e.Prev != prev {
				return nil, fmt.Errorf("%w: entry %d is out of place", ErrChain, len(entries))
			}
			if !hmac.Equal([]byte(e.MAC), []byte(l.entryMAC(e))) {
				return nil, fmt.Errorf("%w: entry %d was not written under this log's key", ErrChain, len(entries))
			}
			entries = append(entries, e)
			prev = lineHash(line)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(l.dir, headFile)) // #nosec G304 -- the log's own directory
	switch {
	case errors.Is(err, os.ErrNotExist):
		if len(entries) != 0 {
			return nil, fmt.Errorf("%w: the head is missing from a chain of %d entries", ErrChain, len(entries))
		}
		return entries, nil
	case err != nil:
		return nil, err
	}
	var h head
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("%w: the head is unreadable", ErrChain)
	}
	if !hmac.Equal([]byte(h.MAC), []byte(l.mac("head", fmt.Sprint(h.Seq), h.Hash))) {
		return nil, fmt.Errorf("%w: the head was not written under this log's key", ErrChain)
	}
	if h.Seq != len(entries) || h.Hash != prev {
		return nil, fmt.Errorf("%w: the head says %d entries, the chain holds %d (a removed or replaced tail)", ErrChain, h.Seq, len(entries))
	}
	return entries, nil
}

// Append adds the record digest with the digest of its authorization and returns the entry. Chain and head are written durably, the
// chain first: a crash between the two leaves a chain longer than its head, which is reported by the next verification and never
// silently accepted.
func (l *Log) Append(digest, authz string) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !validDigest(digest) || !validDigest(authz) {
		return Entry{}, errors.New("hostrecordlog: digest and authz are required in sha256:<hex> form")
	}
	entries, err := l.verify()
	if err != nil {
		return Entry{}, err
	}
	prev := genesis
	if n := len(entries); n > 0 {
		last, _ := json.Marshal(entries[n-1])
		prev = lineHash(last)
	}
	e := Entry{Seq: len(entries), Prev: prev, Digest: digest, Authz: authz}
	e.MAC = l.entryMAC(e)
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	f, err := os.OpenFile(filepath.Join(l.dir, chainFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304
	if err != nil {
		return Entry{}, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return Entry{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Entry{}, err
	}
	if err := f.Close(); err != nil {
		return Entry{}, err
	}
	h := head{Seq: e.Seq + 1, Hash: lineHash(line)}
	h.MAC = l.mac("head", fmt.Sprint(h.Seq), h.Hash)
	hb, _ := json.Marshal(h)
	tmp, err := os.CreateTemp(l.dir, ".head-")
	if err != nil {
		return Entry{}, err
	}
	if _, err := tmp.Write(hb); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return Entry{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return Entry{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return Entry{}, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(l.dir, headFile)); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Member returns the entry of the record digest if, and only if, the whole chain verifies and the digest is in it. A chain that does
// not verify is an error, not "absent": nothing is decided on a log that cannot vouch for itself.
func (l *Log) Member(digest string) (Entry, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.verify()
	if err != nil {
		return Entry{}, false, err
	}
	for _, e := range entries {
		if e.Digest == digest {
			return e, true, nil
		}
	}
	return Entry{}, false, nil
}

// validDigest is the closed form of a digest.
func validDigest(d string) bool {
	h, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && h == strings.ToLower(h)
}
