package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The start-up wiring of main(): every trust, anchor, principal and policy input that is set but unusable stops the
// process with a non-zero exit before it serves. main() runs in a child process of the test binary; only refusals are
// run here (a start that succeeds would serve and never return).
func TestRelayMainHelper(t *testing.T) {
	if os.Getenv("CIC_TEST_RUN_RELAY_MAIN") != "1" {
		t.Skip("child process of TestStartupRefusesUnusableTrustInputs")
	}
	main()
}

func TestStartupRefusesUnusableTrustInputs(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage")
	require.NoError(t, os.WriteFile(garbage, []byte("garbage\n"), 0o600))
	missing := filepath.Join(dir, "missing")

	const dev = "CIC_TRUST_MODE=dev"
	cases := []struct {
		name string
		env  []string
		want string // a part of the stated reason
	}{
		{"no trust mode", nil, "CIC_TRUST_MODE is not set"},
		{"prod without the platform CA bundle", []string{"CIC_TRUST_MODE=prod"}, "requires CIC_PLATFORM_CA_BUNDLE"},
		{"unpinned trust bundle", []string{dev, "CIC_TRUST_BUNDLE=" + garbage}, "CIC_TRUST_BUNDLE_PIN is not"},
		{"unpinned realization context", []string{dev, "CIC_REALIZATION_CONTEXT=" + garbage}, "CIC_REALIZATION_CONTEXT_PIN is not"},
		{"missing source CA bundle", []string{dev, "CIC_SOURCE_CA_BUNDLE=" + missing}, "load CICSourceCA companion"},
		{"unreadable source CA bundle", []string{dev, "CIC_SOURCE_CA_BUNDLE=" + garbage}, "no valid certificates"},
		{"missing license CA bundle", []string{dev, "CIC_LICENSE_CA_BUNDLE=" + missing}, "load CICLicenseCA companion"},
		{"missing module-sign authorities", []string{dev, "CIC_MODULE_SIGN_AUTHORITIES=" + missing}, "read module-sign authorities"},
		{"invalid module-sign authorities", []string{dev, "CIC_MODULE_SIGN_AUTHORITIES=" + garbage}, "module-sign authorities"},
		{"missing ABI operator config", []string{dev, "CIC_ABI_OPERATOR_CONFIG=" + missing}, "read abi operator config"},
		{"invalid ABI operator config", []string{dev, "CIC_ABI_OPERATOR_CONFIG=" + garbage}, "abi operator config"},
		{"principal type without an id", []string{dev, "CIC_API_PRINCIPAL_TYPE=human"}, "set without CIC_API_PRINCIPAL_ID"},
		{"invalid principal id", []string{dev, "CIC_API_PRINCIPAL_ID=bad id!"}, "not a valid principal id"},
		{"invalid principal type", []string{dev, "CIC_API_PRINCIPAL_ID=op-1", "CIC_API_PRINCIPAL_TYPE=root"}, "must be human, service or agent"},
		{"missing send policy", []string{dev, "CIC_HOSTSIGN_POLICY=" + missing}, "cic-flow.send policy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestRelayMainHelper$")
			cmd.Dir = dir
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "CIC_TEST_RUN_RELAY_MAIN=1"}, tc.env...)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			require.NoError(t, cmd.Start())
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				var ee *exec.ExitError
				require.ErrorAs(t, err, &ee, "the process must refuse to start: %s", out.String())
				assert.NotZero(t, ee.ExitCode())
				assert.Contains(t, out.String(), tc.want)
			case <-time.After(60 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("the process did not stop; it may be serving: %s", out.String())
			}
		})
	}
}
