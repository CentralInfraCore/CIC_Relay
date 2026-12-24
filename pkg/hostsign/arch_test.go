package hostsign

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	modPrefix  = "centralrelay/"
	ociPackage = modPrefix + "pkg/hostsign/ociprofile"
	seamPkg    = modPrefix + "pkg/hostsign"
)

// depsOf returns the transitive (non-test) dependencies of the packages matching pattern,
// including the packages themselves, as import paths.
func depsOf(t *testing.T, pattern string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-buildvcs=false", "-deps", "-f", "{{.ImportPath}}", pattern)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.Fields(string(out))
}

// mutationRuntime is the package the go-mutants mutation tester writes into its instrumented snapshot of the module
// (internal/instrument/runtime.go: "gomutants_rt" at the module root, with a number appended if the name is taken). Every
// mutated package imports it, so in that snapshot the seam's dependencies include it. It never exists in the real tree.
var mutationRuntime = regexp.MustCompile(`^` + regexp.QuoteMeta(modPrefix) + `gomutants_rt[0-9]*$`)

// isMutationRuntime reports whether d is the go-mutants runtime arriving the way the instrumentation brings it: under
// its reserved name, through the seam (seamDeps), and depending on the standard library only. A real package of that
// name that ociprofile imported by itself, or one with module-internal or third-party dependencies, is not excused.
func isMutationRuntime(t *testing.T, d string, seamDeps []string) bool {
	t.Helper()
	if !mutationRuntime.MatchString(d) || !has(seamDeps, d) {
		return false
	}
	for _, dd := range depsOf(t, "./"+strings.TrimPrefix(d, modPrefix)) {
		if dd != d && (strings.HasPrefix(dd, modPrefix) || strings.Contains(strings.Split(dd, "/")[0], ".")) {
			return false
		}
	}
	return true
}

func has(deps []string, pkg string) bool {
	for _, d := range deps {
		if d == pkg || strings.HasPrefix(d, pkg+"/") {
			return true
		}
	}
	return false
}

// AC-SS-07 (D-11): the Relay core (core/...) and the generic seam (pkg/hostsign) do not import the
// provider-specific profile, directly or transitively.
func TestAC_SS07_CoreAndSeamDoNotImportProviderProfile(t *testing.T) {
	assert.False(t, has(depsOf(t, "./core/..."), ociPackage), "core/... must not depend on ociprofile")
	assert.False(t, has(depsOf(t, "./pkg/hostsign"), ociPackage), "pkg/hostsign must not depend on ociprofile")
}

// The OCI profile depends only on the seam and the standard library: no core/..., no cmd/....
func TestAC_SS07_ProviderProfileDoesNotImportCore(t *testing.T) {
	deps := depsOf(t, "./pkg/hostsign/ociprofile")
	assert.False(t, has(deps, modPrefix+"core"), "ociprofile must not depend on core/...")
	assert.False(t, has(deps, modPrefix+"cmd"), "ociprofile must not depend on cmd/...")
	seamDeps := depsOf(t, "./pkg/hostsign")
	for _, d := range deps {
		if isMutationRuntime(t, d, seamDeps) {
			continue
		}
		if strings.HasPrefix(d, modPrefix) {
			assert.Contains(t, []string{ociPackage, seamPkg}, d, "unexpected module-internal dependency of ociprofile")
		} else {
			assert.False(t, strings.Contains(strings.Split(d, "/")[0], "."), "non-stdlib dependency %s", d)
		}
	}
}

// The checks above can fail: the dependency tool does see the real edges.
func TestArchTestCanSeeEdges(t *testing.T) {
	assert.True(t, has(depsOf(t, "./pkg/hostsign/ociprofile"), seamPkg), "ociprofile -> hostsign edge must be visible")
	assert.True(t, has(depsOf(t, "./cmd/relay"), seamPkg), "cmd/relay -> hostsign edge must be visible once wired")
	assert.True(t, has(depsOf(t, "./cmd/relay"), "centralrelay/core/cabinet"), "cmd/relay -> core edge must be visible")
}
