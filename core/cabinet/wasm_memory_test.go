// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
)

// The memory bound of the manager holds for what a module declares, and for its growth in the initialization and in an
// ordinary call (WP4-LIFE-5).

// touchHost provides the import of the test modules.
func touchHost(ctx context.Context, r wazero.Runtime) error {
	_, err := r.NewHostModuleBuilder("env").NewFunctionBuilder().WithFunc(func() {}).Export("touch").Instantiate(ctx)
	return err
}

// growOrTrap grows the memory by delta pages (below 64) and traps if the runtime refuses.
func growOrTrap(delta byte) []byte {
	// i32.const delta; memory.grow; i32.const -1; i32.eq; if; unreachable; end
	return []byte{0x41, delta, 0x40, 0x00, 0x41, 0x7f, 0x46, 0x04, 0x40, 0x00, 0x0b}
}

func managerFor(t *testing.T, pages uint32, wasm []byte) *WasmManager {
	t.Helper()
	ctx := context.Background()
	mods := NewMemModuleStore()
	mod, err := NewModuleDescriptor(ctx, BaseBlock{Name: "mem", Version: "1.0"}, "wasm", nil, nil, wasm)
	require.NoError(t, err)
	mods.Put(mod)
	m, err := NewWasmManager(ctx, mods, WasmManagerConfig{LRUCacheSize: 2, DefaultTimeoutSeconds: 5, DefaultMemoryPages: pages,
		HostSetupFn: touchHost})
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close(ctx) })
	return m
}

func TestTheInitializationCanNotGrowBeyondTheBound(t *testing.T) {
	ctx := context.Background()
	for pages, fails := range map[uint32]bool{4: false, 3: true} {
		// the module starts with one page and asks for three more
		h, err := managerFor(t, pages, lifecycleWasm(0, growOrTrap(3)...)).NewHostInstance(ctx, "mem@1.0")
		require.NoError(t, err)
		err = h.(*CicWasmHost).Initialize(ctx, 0)
		if fails {
			assert.Equal(t, CodeInitializeFailed, initCode(t, err), "%d pages", pages)
		} else {
			assert.NoError(t, err, "%d pages", pages)
		}
		require.NoError(t, h.Close(ctx))
	}
}

func TestACallCanNotGrowBeyondTheBound(t *testing.T) {
	ctx := context.Background()
	for pages, fails := range map[uint32]bool{4: false, 3: true} {
		h, err := managerFor(t, pages, abiWasm(1, -1, nil, growOrTrap(3))).NewHostInstance(ctx, "mem@1.0")
		require.NoError(t, err)
		_, errJSON := h.Call(ctx, "op", "a", "{}")
		assert.Equal(t, fails, errJSON != "null", "%d pages: %q", pages, errJSON)
		require.NoError(t, h.Close(ctx))
	}
}

func TestAModuleDeclaringMoreThanTheBoundIsRefused(t *testing.T) {
	ctx := context.Background()
	big := abiWasm(5, -1, nil, nil)
	_, err := managerFor(t, 4, big).NewHostInstance(ctx, "mem@1.0")
	require.ErrorContains(t, err, "pages")
	h, err := managerFor(t, 5, big).NewHostInstance(ctx, "mem@1.0")
	require.NoError(t, err)
	require.NoError(t, h.Close(ctx))
}

func TestTheBoundHasADefaultAndALimit(t *testing.T) {
	ctx := context.Background()
	over := abiWasm(int(DefaultWasmMemoryPages)+1, -1, nil, nil)
	_, err := managerFor(t, 0, over).NewHostInstance(ctx, "mem@1.0")
	require.ErrorContains(t, err, "pages", "no configuration is not no bound")
	for pages, ok := range map[uint32]bool{65536: true, 65537: false} {
		_, err := runtimeConfigFor(WasmManagerConfig{DefaultMemoryPages: pages})
		assert.Equal(t, ok, err == nil, "%d", pages)
	}
	_, err = NewWasmManager(ctx, NewMemModuleStore(), WasmManagerConfig{LRUCacheSize: 1, DefaultMemoryPages: 65537})
	assert.ErrorContains(t, err, "default_memory_pages")
}
