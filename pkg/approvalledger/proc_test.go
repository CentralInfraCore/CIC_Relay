package approvalledger

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"centralrelay/pkg/approvalid"
)

const helperEnv = "APPROVALLEDGER_HELPER_DIR"

// TestHelperOpen is not a test: it is the second process. It tries to Open the ledger and prints the outcome.
func TestHelperOpen(t *testing.T) {
	dir := os.Getenv(helperEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	l, err := Open(dir)
	if err != nil {
		os.Stdout.WriteString("RESULT=" + CodeOf(err) + "\n")
		os.Exit(0)
	}
	l.Close()
	os.Stdout.WriteString("RESULT=OK\n")
	os.Exit(0)
}

func helperResult(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperOpen$")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "RESULT="); ok {
			return v
		}
	}
	t.Fatalf("no result in helper output:\n%s", out)
	return ""
}

// TestSecondProcessLocked: M42. A second OS process cannot Open the ledger directory while the first holds it.
func TestSecondProcessLocked(t *testing.T) {
	l, dir := openDir(t)
	if got := helperResult(t, dir); got != approvalid.CodeLedgerLocked {
		t.Fatalf("second process: %s", got)
	}
	// in-process second Open also fails
	if _, err := Open(dir); CodeOf(err) != approvalid.CodeLedgerLocked {
		t.Fatalf("second Open in the same process: %v", err)
	}
	l.Close()
	// positive control: once released, another process opens it
	if got := helperResult(t, dir); got != "OK" {
		t.Fatalf("after Close: %s", got)
	}
}
