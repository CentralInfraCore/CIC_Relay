package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evidencestore"
)

// composedSetx runs a workflow with a composed input through the real trace source and sink.
func composedSetx(t *testing.T, dir string) (*traceSource, *cabinet.ProofArtifactV2, error) {
	t.Helper()
	ctx := context.Background()
	mod, err := cabinet.NewModuleDescriptor(ctx, cabinet.BaseBlock{Name: "e2e.echo", Version: "1.0"}, "native", nil, nil, nil)
	require.NoError(t, err)
	mod.NativeImpl = cabinet.NativeFunctions{"echo": func(_ context.Context, in interface{}) (interface{}, error) { return in, nil }}
	mods := cabinet.NewMemModuleStore()
	mods.Put(mod)
	ids := newIdentityRegistry()
	envelope := d64("12")
	ids.set(mod.ID(), mod.Checksum(), cabinet.ExecutedIdentityV2{ArtifactDigest: d64("ab"), ExecutedDigest: d64("cd"), ManifestDigest: d64("ef"), EnvelopeDigest: &envelope,
		Profile: cabinet.ProfileRefV2{ID: "cic:provider@0.1.0", Digest: d64("34")}, TrustState: cabinet.TrustStateAuthenticated})
	src := newTraceSource(ids, "prod", nil)
	sink := src.traceSink(dir, nil, logrus.New())
	var art *cabinet.ProofArtifactV2
	svc, err := cabinet.NewCabinetService(ctx, cabinet.NewMemSchemaStore(), mods, cabinet.NewMemWorkflowStore(),
		cabinet.WasmManagerConfig{LRUCacheSize: 1, DefaultTimeoutSeconds: 5},
		cabinet.WithEffectFreeNative(mod.ID()), cabinet.WithTraceV2(src, func(c context.Context, a *cabinet.ProofArtifactV2) error { art = a; return sink(c, a) }))
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close(ctx) })
	wf, err := cabinet.NewWorkflow(ctx, cabinet.WorkflowIdentity{Version: "1.0"},
		cabinet.WorkflowConfig{Name: "wf.composed", Steps: []string{"e2e.echo@1.0.echo({a=input.scope_id}) -> bound"}}, cabinet.WorkflowSigning{})
	require.NoError(t, err)
	require.NoError(t, svc.PutWorkflow(wf))
	_, err = svc.Setx(ctx, &cabinet.SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: map[string]any{"scope_id": "s-1"}})
	return src, art, err
}

// IC-7: what a composed run keeps is stored with the run, although no step touched the host or was evaluated.
func TestTheObjectsOfAComposedRunArePersisted(t *testing.T) {
	dir := t.TempDir()
	src, art, err := composedSetx(t, dir)
	require.NoError(t, err)
	require.NotNil(t, art)
	store, err := evidencestore.Open(filepath.Join(dir, evidenceObjectsDir))
	require.NoError(t, err)
	composed, err := store.Get(art.Steps[0].InputDigest)
	require.NoError(t, err)
	assert.Equal(t, `{"a":"s-1"}`, string(composed))
	original, err := store.Get(evidencestore.Digest([]byte(`{"scope_id":"s-1"}`)))
	require.NoError(t, err)
	assert.Equal(t, `{"scope_id":"s-1"}`, string(original))
	assert.Empty(t, src.runs, "nothing waits after the sink")

	t.Run("a run whose objects cannot be stored is not a successful run", func(t *testing.T) {
		blocked := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(blocked, evidenceObjectsDir), nil, 0o600))
		_, _, err := composedSetx(t, blocked)
		var required *cabinet.EvidenceRequiredError
		assert.True(t, errors.As(err, &required), "%v", err)
	})

	t.Run("an object that cannot be written fails the persistence", func(t *testing.T) {
		other := t.TempDir()
		objects := filepath.Join(other, evidenceObjectsDir)
		_, err := evidencestore.Open(objects)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(objects, 0o500))
		t.Cleanup(func() { _ = os.Chmod(objects, 0o700) })
		src.KeepRunObjects(art.ChainHash, [][]byte{[]byte(`"unwritten"`)})
		assert.ErrorContains(t, src.storeEvidence(other, art), "composed run")
	})
}
