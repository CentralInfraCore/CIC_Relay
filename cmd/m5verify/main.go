// Command m5verify is the offline verifier of an M5 controlled-write evidence package (WP6).
//
//	m5verify [--kind update|create|resolution|delete|write-resolution|adoption|binding] [--facts] --package DIR --policy FILE
//
// It reads the package directory and the operator's policy file, uses no network, no Vault and no runtime code, and prints
// the verdict as JSON. The package layout is the SCAFFOLD format of pkg/m5evidence, pending owner confirmation. Exit 0:
// The default kind is the update package. A resolution package needs a judge of its evidence, which is code and not a file:
// this command has none, so it answers RESOLUTION_EVIDENCE_NOT_JUDGED for a resolution package that is otherwise sound.
// Exit 0: ACCEPTED; 1: refused (the output names the reason); 2: a usage or policy input error.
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
	facts := fs.Bool("facts", false, "after an accepted verdict, print the facts the package established (the approval, the target and the roles the signer expected)")
	kind := fs.String("kind", "update", "package kind: update, create, resolution, delete, write-resolution, adoption or binding")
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
	var res m5evidence.Result
	switch *kind {
	case "update":
		res = m5evidence.VerifyDir(*dir, pol)
	case "create":
		res = m5evidence.VerifyCreateDir(*dir, pol)
	case "resolution":
		res = m5evidence.VerifyResolutionDir(*dir, pol)
	case "delete":
		res = m5evidence.VerifyDeleteDir(*dir, pol)
	case "write-resolution":
		res = m5evidence.VerifyWriteResolutionDir(*dir, pol)
	case "adoption":
		res = m5evidence.VerifyAdoptionDir(*dir, pol)
	case "binding":
		res = m5evidence.VerifyBindingDir(*dir, pol)
	default:
		fmt.Fprintf(stderr, "unknown --kind %q: update, create, resolution, delete, write-resolution, adoption or binding\n", *kind)
		return 2
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintln(stdout, string(out))
	if res.Accepted {
		if *facts {
			_, f := m5evidence.VerifyFacts(*kind, os.DirFS(*dir), pol)
			if f == nil {
				fmt.Fprintln(stderr, "the package kind has no facts")
				return 2
			}
			fo, err := json.MarshalIndent(map[string]any{"approval": f.Approval, "decision": f.Decision, "target": f.Target, "roles": f.Roles}, "", "  ")
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			fmt.Fprintln(stdout, string(fo))
		}
		return 0
	}
	return 1
}
