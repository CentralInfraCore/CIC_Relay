package m5evidence

import (
	"io/fs"
	"regexp"
	"sort"
)

// secretPatterns are the shapes a retained log must not contain (N20): tokens, private keys and provider identifiers.
var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"vault-token", regexp.MustCompile(`\b(hvs|hvb|hvr)\.[A-Za-z0-9_-]{16,}`)},
	{"legacy-vault-token", regexp.MustCompile(`\bs\.[A-Za-z0-9]{24,}`)},
	{"bearer-credential", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
	{"provider-ocid", regexp.MustCompile(`\bocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]*\.[a-z0-9]{20,}`)},
	{"assigned-secret", regexp.MustCompile(`(?i)(token|secret|password|passwd|api[_-]?key)["']?\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{16,}`)},
}

// stepSecrets scans every retained log (the files under logs/) for secret patterns; the detail names the file and the
// pattern, never the matched text.
func (r *run) stepSecrets() *refusal {
	entries, err := fs.ReadDir(r.fsys, "logs")
	if err != nil {
		return nil // no logs retained: nothing to scan
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, "logs/"+e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		raw, ok := r.read(n)
		if !ok {
			return refuse(ReasonEvidenceNotRetained, "%s cannot be read", n)
		}
		for _, p := range secretPatterns {
			if p.re.Match(raw) {
				return refuse(ReasonSecretInEvidence, "%s matches the %s pattern", n, p.name)
			}
		}
	}
	return nil
}
