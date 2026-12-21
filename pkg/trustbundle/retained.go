package trustbundle

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RetainedStore keeps the exact bytes of every bundle this relay admitted, one file per (version, digest), so that the
// issuance-time authority of an Approval can be re-verified later (HistoricalBundles). It is storage only: what it returns
// is never trusted, because ViewFrom checks the bytes against the digest the admission history recorded. A file the store
// does not have, or cannot read unambiguously, is simply "not available", which the verifier refuses.
type RetainedStore struct{ dir string }

// NewRetainedStore opens the directory that holds the retained bundles, creating that one directory (owner-only) when it is
// missing; a missing parent is an error, so a mistyped state path never grows a directory tree.
func NewRetainedStore(dir string) (*RetainedStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("retained bundle store: no directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return nil, fmt.Errorf("retained bundle store: %w", err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("retained bundle store: %q is not a directory", dir)
	}
	return &RetainedStore{dir: dir}, nil
}

// fileName is the file of one (version, digest): the digest's hex is part of the name, so two different bundles of one
// version can never overwrite one another.
func fileName(version uint64, digest string) string {
	return "v" + strconv.FormatUint(version, 10) + "-" + strings.TrimPrefix(digest, "sha256:") + ".json"
}

// Put retains the exact bytes of an admitted bundle. raw must hash to adm.Digest and adm must be what raw parses to; an
// identical file already there is left alone, a different one under the same name cannot exist (the name is the digest).
// The bytes are on stable storage when Put returns nil. Call it before Commit: a retained file without a history entry is
// harmless, a history entry without retained bytes makes every Approval issued under it unprovable.
func (s *RetainedStore) Put(adm *Admitted, raw []byte) error {
	if adm == nil || !digestRE.MatchString(adm.Digest) || Digest(raw) != adm.Digest {
		return fmt.Errorf("retained bundle store: the bytes are not the admitted bundle")
	}
	path := filepath.Join(s.dir, fileName(adm.Version, adm.Digest))
	if have, err := os.ReadFile(path); err == nil && Digest(have) == adm.Digest { // #nosec G304 -- operator-supplied directory
		return nil
	}
	tmp, err := os.CreateTemp(s.dir, ".retained-*")
	if err != nil {
		return fmt.Errorf("retained bundle store: %w", err)
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("retained bundle store: %w", err)
	}
	if err := syncFile(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("retained bundle store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("retained bundle store: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("retained bundle store: %w", err)
	}
	if err := syncDir(s.dir); err != nil {
		return fmt.Errorf("retained bundle store: %w", err)
	}
	return nil
}

// Lookup is the HistoricalBundles of the store: the bytes retained for a version, or false when there are none or when more
// than one file claims the version (ambiguous, so unavailable). It does not check the digest; the caller of AdmitHistorical does.
func (s *RetainedStore) Lookup(version uint64) ([]byte, bool) {
	names, err := filepath.Glob(filepath.Join(s.dir, "v"+strconv.FormatUint(version, 10)+"-*.json"))
	if err != nil || len(names) != 1 {
		return nil, false
	}
	raw, err := os.ReadFile(names[0]) // #nosec G304 -- a file of the operator's retained bundle directory
	if err != nil {
		return nil, false
	}
	return raw, true
}
