package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"

	nexusgit "centralrelay/core/nexus/git"
)

// realGitRepo makes a repository with one commit, a configured remote "origin", and registers it as "r"
// in a real (production-constructed) ExecGitOps, so the host functions are exercised end to end.
func realGitRepo(t *testing.T) (nexusgit.GitOps, string) {
	t.Helper()
	root := t.TempDir()
	bare := filepath.Join(root, "bare.git")
	work := filepath.Join(root, "work")
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	run(root, "init", "--bare", "-b", "main", bare)
	run(root, "init", "-b", "main", work)
	require.NoError(t, os.WriteFile(filepath.Join(work, "a.txt"), []byte("a"), 0o644))
	run(work, "add", ".")
	run(work, "commit", "-m", "init")
	run(work, "remote", "add", "origin", bare)

	reg := nexusgit.NewRepoRegistry()
	reg.Register("r", work)
	return nexusgit.NewExecGitOps(reg), work
}

// A granted module under a write step leaves a real repository as it was: no commit, no other branch checked out.
func TestGitDisabled_ARealRepositoryIsLeftAsItWas(t *testing.T) {
	ops, work := realGitRepo(t)
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", work}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return string(out)
	}
	git("branch", "other")
	require.NoError(t, os.WriteFile(filepath.Join(work, "a.txt"), []byte("changed"), 0o644))
	state := func() string {
		return git("rev-parse", "HEAD") + git("symbolic-ref", "HEAD") + git("rev-list", "--all", "--count") + git("status", "--porcelain")
	}
	before := state()

	const manifest = "abi:\n  imports:\n    - module: git\n      functions: [commit, checkout, status]\ncapability_manifest:\n  git:\n    - repo: r\n      ops: [commit, checkout, status]\n      refs: [main, other]\n"
	reg := newCICFlowRegistry(nil, &stubDoer{})
	require.NoError(t, reg.publishVerified("granted@1", []byte(manifest), "art-1"))
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer rt.Close(ctx)
	require.NoError(t, registerGitHostFunctions(ctx, rt, ops, reg))
	id := instUnder("granted@1", "art-1", manifest)

	for op, request := range map[string]string{
		"commit":   `{"repo_id":"r","message":"m","paths":["a.txt"]}`,
		"checkout": `{"repo_id":"r","ref":"other"}`,
		"status":   `{"repo_id":"r"}`,
	} {
		out := runGuest(t, rt, "granted@1", &id, op, request)
		assert.Equal(t, "git: "+gitNotRecorded, out["error"], op)
	}
	assert.Equal(t, before, state())
}
