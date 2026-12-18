package approvalledger

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	errCrash    = errors.New("simulated crash")
	errInjected = errors.New("injected write failure")
)

type inode struct {
	data   []byte
	synced []byte
}

// simFS is an in-memory filesystem with a crash model. File data is durable only after File.Sync; a directory entry
// (create, rename, remove) is durable only after SyncDir. crashAt makes the n-th mutating operation (counted from the
// start) die before it takes effect and every later operation fail; failAt makes the n-th fail once with errInjected.
type simFS struct {
	mu      sync.Mutex
	ns      map[string]*inode // volatile namespace
	dur     map[string]*inode // namespace as of the last SyncDir
	locks   map[string]bool
	ops     int
	crashAt int
	failAt  int
	dead    bool
	tmpN    int
	log     []string
}

func newSimFS() *simFS {
	return &simFS{ns: map[string]*inode{}, dur: map[string]*inode{}, locks: map[string]bool{}}
}

// step counts a mutating operation and applies the crash / failure schedule.
func (s *simFS) step(op string) error {
	if s.dead {
		return errCrash
	}
	s.ops++
	s.log = append(s.log, op)
	if s.crashAt != 0 && s.ops == s.crashAt {
		s.dead = true
		return errCrash
	}
	if s.failAt != 0 && s.ops == s.failAt {
		return errInjected
	}
	return nil
}

// afterKill is the state when only the process died: everything written to the OS is still there.
func (s *simFS) afterKill() *simFS {
	n := newSimFS()
	for k, v := range s.ns {
		n.ns[k] = &inode{data: append([]byte(nil), v.data...), synced: append([]byte(nil), v.data...)}
	}
	for k, v := range n.ns {
		n.dur[k] = v
	}
	return n
}

// afterPowerLoss is the state when the machine died: only synced data under synced directory entries survives.
func (s *simFS) afterPowerLoss() *simFS {
	n := newSimFS()
	for k, v := range s.dur {
		d := append([]byte(nil), v.synced...)
		n.ns[k] = &inode{data: d, synced: append([]byte(nil), d...)}
	}
	for k, v := range n.ns {
		n.dur[k] = v
	}
	return n
}

func (s *simFS) MkdirAll(string, os.FileMode) error { return nil }

func (s *simFS) ReadFile(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.ns[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), f.data...), nil
}

type simFile struct {
	s    *simFS
	name string
	ino  *inode
}

func (s *simFS) CreateTemp(dir, pattern string) (File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.step("create"); err != nil {
		return nil, err
	}
	s.tmpN++
	name := filepath.Join(dir, strings.Replace(pattern, "*", string(rune('a'+s.tmpN%26))+itoa(s.tmpN), 1))
	ino := &inode{}
	s.ns[name] = ino
	return &simFile{s: s, name: name, ino: ino}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func (f *simFile) Name() string { return f.name }

func (f *simFile) Write(p []byte) (int, error) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if err := f.s.step("write"); err != nil {
		return 0, err
	}
	f.ino.data = append(f.ino.data, p...)
	return len(p), nil
}

func (f *simFile) Sync() error {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if err := f.s.step("fsync"); err != nil {
		return err
	}
	f.ino.synced = append([]byte(nil), f.ino.data...)
	return nil
}

func (f *simFile) Close() error { return nil }

func (s *simFS) Rename(o, n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.step("rename"); err != nil {
		return err
	}
	ino, ok := s.ns[o]
	if !ok {
		return os.ErrNotExist
	}
	delete(s.ns, o)
	s.ns[n] = ino
	return nil
}

func (s *simFS) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.step("remove"); err != nil {
		return err
	}
	delete(s.ns, name)
	return nil
}

func (s *simFS) SyncDir(string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.step("syncdir"); err != nil {
		return err
	}
	s.dur = map[string]*inode{}
	for k, v := range s.ns {
		s.dur[k] = v
	}
	return nil
}

func (s *simFS) ListTemp(dir string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.ns {
		if strings.HasPrefix(filepath.Base(k), tmpPrefix) {
			out = append(out, filepath.Base(k))
		}
	}
	return out, nil
}

func (s *simFS) Lock(path string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks[path] {
		return nil, ErrLockHeld
	}
	s.locks[path] = true
	return func() { s.mu.Lock(); delete(s.locks, path); s.mu.Unlock() }, nil
}
