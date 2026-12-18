// Command m5verify is the offline verifier of an M5 controlled-write evidence package (WP6).
//
//	m5verify --package DIR --policy FILE
//
// It reads the package directory and the operator's policy file, uses no network, no Vault and no runtime code, and prints
// the verdict as JSON. The package layout is the SCAFFOLD format of pkg/m5evidence, pending owner confirmation. Exit 0:
// ACCEPTED; 1: refused (the output names the reason); 2: a usage or policy input error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"centralrelay/pkg/m5evidence"
)

// main runs the verifier and exits with its verdict.
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run parses the arguments, verifies the package and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("m5verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("package", "", "directory of the evidence package")
	policy := fs.String("policy", "", "operator policy file (JSON)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *policy == "" {
		fmt.Fprintln(stderr, "usage: m5verify --package DIR --policy FILE")
		return 2
	}
	raw, err := os.ReadFile(*policy) // #nosec G304 -- operator-supplied policy path
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	pol, err := m5evidence.ParsePolicy(raw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	res := m5evidence.VerifyDir(*dir, pol)
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintln(stdout, string(out))
	if res.Accepted {
		return 0
	}
	return 1
}
