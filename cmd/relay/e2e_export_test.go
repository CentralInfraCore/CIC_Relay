// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/trustbundle"
)

// wp4ExportEnv names the directory the acceptance runs are exported to, each as a package a separate verifier process
// judges (scripts/engine_vertical_slice.sh). Only public material is written: the run's keys exist in this process alone.
const wp4ExportEnv = "CIC_WP4_EXPORT"

// exportRun writes the run as <dir>/<name>: the artifact and its records, the evidence, a trust bundle that lists the run's
// recorder key and evaluator policy, and the acceptance the separate verification has to reach.
func exportRun(t *testing.T, name string, run *e2eRun, acceptance string) {
	t.Helper()
	root := os.Getenv(wp4ExportEnv)
	if root == "" {
		return
	}
	dir := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(root, 0o755))
	require.NoError(t, os.Mkdir(dir, 0o755), "every package has its own name")
	chain := strings.TrimPrefix(run.chain, "sha256:")
	write := func(file string, b []byte) { require.NoError(t, os.WriteFile(filepath.Join(dir, file), b, 0o644)) }
	for _, part := range []string{"", ".interactions", ".decisions", ".contexts", ".persistence", ".attestation"} {
		b, err := os.ReadFile(filepath.Join(run.dir, chain+part+".json"))
		require.NoError(t, err)
		if part == "" {
			part = ".artifact"
		}
		write(strings.TrimPrefix(part, ".")+".json", b)
	}
	require.NoError(t, os.Mkdir(filepath.Join(dir, "objects"), 0o755))
	if entries, err := os.ReadDir(filepath.Join(run.dir, evidenceObjectsDir)); err == nil {
		for _, e := range entries {
			b, rerr := os.ReadFile(filepath.Join(run.dir, evidenceObjectsDir, e.Name()))
			require.NoError(t, rerr)
			write(filepath.Join("objects", e.Name()), b)
		}
	}
	bundle, err := json.Marshal(map[string]any{"kind": "CICTrustBundle", "bundle_version": 3, "issued_at": "2026-11-28T10:00:00Z",
		"authorities": []any{map[string]any{"key_id": run.rec.id, "roles": []string{"recorder:attest"}}}, "accepted_profiles": []any{},
		"accepted_evaluator_policies": run.accepted})
	require.NoError(t, err)
	write("bundle.json", bundle)
	write("bundle.pin", []byte(trustbundle.Digest(bundle)))
	write("expect", []byte(acceptance))
	if len(run.sendPolicies) > 0 {
		given := map[string]any{"send_policies": run.sendPolicies, "realization_contexts": run.realizations}
		if len(run.stepTexts) > 0 {
			given["step_texts"] = run.stepTexts
		}
		if len(run.releasePolicy) > 0 {
			write("release-policy.json", run.releasePolicy)
			given["release_policy"] = sha256Of(run.releasePolicy)
		}
		if m := run.authored; m != nil {
			write("materialization-manifest.json", m.supplied.Manifest)
			write("materialization-signature.json", m.supplied.Signature)
			write("authored-document.yaml", m.supplied.Document)
			write("materialization-trust.json", m.bundle)
			given["materialization_trust"] = sha256Of(m.bundle)
		}
		if g := run.grammar; g != nil {
			write("primitive-release.yaml", g.Record)
			write("primitive-release-policy.json", run.primitivePolicy)
			given["primitive_release_policy"] = sha256Of(run.primitivePolicy)
			for path, raw := range g.Files {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "grammar", filepath.Dir(path)), 0o755))
				write(filepath.Join("grammar", path), raw)
			}
		}
		pins, err := json.Marshal(given)
		require.NoError(t, err)
		write("pins.json", pins)
	}
}

// exportModule records the digest of the binding module the exported runs executed.
func exportModule(t *testing.T, digest string) {
	t.Helper()
	if root := os.Getenv(wp4ExportEnv); root != "" {
		require.NoError(t, os.MkdirAll(root, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "binding-module.sha256"), []byte(digest), 0o644))
	}
}
