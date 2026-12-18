package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/merkle"
)

type messageSigner struct{ messages [][]byte }

func (s *messageSigner) Sign(_ context.Context, data []byte) (string, error) {
	s.messages = append(s.messages, data)
	return "sig", nil
}

// The components the relay itself registers, asked to run on a service with no test declaration: the programs are
// refused, the computations and the signing component are not.
func TestNativeComponents_WhatTheRelayRegistersAndRuns(t *testing.T) {
	ctx := context.Background()
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), cabinet.NewMemModuleStore(), cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 10, DefaultTimeoutSeconds: 5}, cabinet.WithProtectedModules(protectedModuleIDs...))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	signer := &messageSigner{}
	require.NoError(t, registerNativeComponents(ctx, svc, &PKIAssets{}, merkle.BuildContext{}, signer, &config{SchemaBuildDir: t.TempDir()}))
	operator := cabinet.WithPrincipal(ctx, cabinet.Principal{ID: "operator-1", Method: "bearer", Type: cabinet.PrincipalTypeService})

	run := func(step string, payload map[string]any) error {
		wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"},
			cabinet.WorkflowConfig{Name: "wf.class", Steps: []string{step}}, cabinet.WorkflowSigning{})
		require.NoError(t, err)
		require.NoError(t, svc.PutWorkflow(wf))
		_, err = svc.Setx(operator, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: payload})
		return err
	}
	code := func(err error) string {
		var gate *cabinet.ProfileGateError
		if errors.As(err, &gate) {
			return gate.Code
		}
		return ""
	}
	for step, want := range map[string]string{
		"core.test@1.0.echo(input)":                 "",
		"cic.source.assert@1.0.assert(input)":       "",
		"cic.schema.build@1.0.build(input)":         "",
		"cert.selfsigned@1.0.generate(input)":       "",
		"cic.artifact.sign@1.0.sign(input)":         "",
		"ci.build@1.0.build(input)":                 cabinet.CodeNativeEffectRefused,
		"cic.pipeline.test@1.0.test(input)":         cabinet.CodeNativeEffectRefused,
		"cic.pipeline.validate@1.0.validate(input)": cabinet.CodeNativeEffectRefused,
		"cic.pipeline.release@1.0.release(input)":   cabinet.CodeNativeEffectRefused,
		"cic.repo.build@1.0.build(input)":           cabinet.CodeNativeEffectRefused,
		"cic.pipeline.start@1.0.start(input)":       cabinet.CodeNativeGitRefused,
	} {
		err := run(step, map[string]any{"raw_artifact": "any text the caller chose"})
		assert.Equal(t, want, code(err), "%s: %v", step, err)
		assert.NotErrorIs(t, err, cabinet.ErrNotFound, step)
	}

	// The signing exception: whatever the caller sends, the key is asked to sign the 71 bytes "sha256:<hex>" of it,
	// never a bare 32-byte digest such as the one the recorder signs with the same key.
	sum := sha256.Sum256([]byte("any text the caller chose"))
	require.Len(t, signer.messages, 1)
	assert.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), string(signer.messages[0]))
	assert.Len(t, signer.messages[0], 71)
}
