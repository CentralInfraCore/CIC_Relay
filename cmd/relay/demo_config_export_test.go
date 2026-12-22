package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// demoExportDirEnv names the directory the demonstration's operator configuration is exported to. Without it the export is skipped: it is
// not a check of the relay, it is a way to take the configuration the tested three-object flow runs on out of the test process.
const demoExportDirEnv = "CIC_DEMO_EXPORT_DIR"

// The placeholders of the exported configuration. Everything that is a secret, a key, a token or a time window is made when the
// demonstration runs: the files that carry them are not exported, and the places that name them hold a placeholder.
const (
	demoConfigDir  = "@CONFIG@"
	demoStateDir   = "@STATE@"
	demoRuntimeDir = "@RUNTIME@"
	demoWriterKey  = "@WRITER_KEY_ID@"
	demoBundlePin  = "@TRUST_BUNDLE_PIN@"
)

// demoRuntimeFiles are the files of the test's trust world and state; the demonstration makes its own at run time.
var demoRuntimeFiles = []string{"approver-keys.json", "bundle.json", "log.key"}

// TestExportDemoConfiguration writes the operator configuration of the three-object flow (kinds, contracts, targets, judges, pins,
// package policies, send policy) to CIC_DEMO_EXPORT_DIR/config, the environment of the relay to env.template, and a manifest that holds
// the digest of every file. It exports configuration only: no key, no token, no trust bundle, no Decision, no Approval and no
// evidence leave the test, and no result of the flow is produced.
func TestExportDemoConfiguration(t *testing.T) {
	out := os.Getenv(demoExportDirEnv)
	if out == "" {
		t.Skip(demoExportDirEnv + " is not set")
	}
	k := newChain(t)
	src := k.engineFlow.dir
	writer := os.Getenv("CIC_CHANGE_WRITER_KEY_ID")
	pin := os.Getenv("CIC_TRUST_BUNDLE_PIN")
	require.NotEmpty(t, writer)
	require.NotEmpty(t, pin)
	bare := strings.TrimPrefix(pin, "sha256:")
	scrub := func(s string) string {
		for _, r := range [][2]string{{src, demoConfigDir}, {writer, demoWriterKey}, {pin, demoBundlePin}, {bare, strings.TrimPrefix(demoBundlePin, "sha256:")}} {
			s = strings.ReplaceAll(s, r[0], r[1])
		}
		return s
	}
	cfg := filepath.Join(out, "config")
	require.NoError(t, os.MkdirAll(cfg, 0o755))
	digests := map[string]string{}
	entries, err := os.ReadDir(src)
	require.NoError(t, err)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, "tb-state") {
			continue
		}
		skip := false
		for _, r := range demoRuntimeFiles {
			skip = skip || name == r
		}
		if skip {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, name))
		require.NoError(t, err)
		body := withDemoDependents(t, name, []byte(scrub(string(b))))
		for _, leak := range []string{src, writer, bare} {
			require.NotContains(t, string(body), leak, "%s still names a value of the test's trust world or its directory", name)
		}
		require.NoError(t, os.WriteFile(filepath.Join(cfg, name), body, 0o644))
		sum := sha256.Sum256(body)
		digests[name] = "sha256:" + hex.EncodeToString(sum[:])
	}
	runtime := map[string]string{
		"CIC_APPROVER_KEYS": demoRuntimeDir + "/approver-keys.json", "CIC_TRUST_BUNDLE": demoRuntimeDir + "/bundle.json",
		"CIC_TRUST_BUNDLE_STATE": demoStateDir + "/tb-state.json", "CIC_CONTROLLED_WRITE_LOG_KEY_FILE": demoRuntimeDir + "/log.key",
		"CIC_CONTROLLED_WRITE_DIR": demoStateDir + "/ledger", "CIC_CONTROLLED_WRITE_PACKAGE_DIR": demoStateDir + "/packages",
		"CIC_CHANGE_WRITER_KEY_ID": demoWriterKey, "CIC_TRUST_BUNDLE_PIN": demoBundlePin,
	}
	var env []string
	for _, kv := range os.Environ() {
		name, val, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "CIC_") || name == "CIC_ORACLE_MODULE" || name == "CIC_ORACLE_WASM" || name == demoExportDirEnv || val == "" {
			continue
		}
		if r, ok := runtime[name]; ok {
			val = r
		} else {
			val = scrub(val)
		}
		env = append(env, name+"="+val)
	}
	sort.Strings(env)
	require.NoError(t, os.WriteFile(filepath.Join(out, "env.template"), []byte(strings.Join(env, "\n")+"\n"), 0o644))
	man, err := json.MarshalIndent(map[string]any{"kind": "cic-demo-config-export/1", "files": digests, "provider_host": cwHost,
		"placeholders": []string{demoConfigDir, demoStateDir, demoRuntimeDir, demoWriterKey, demoBundlePin}}, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(out, "export-manifest.json"), man, 0o644))
}
