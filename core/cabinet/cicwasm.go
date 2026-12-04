package cabinet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"golang.org/x/sync/singleflight"

	"centralrelay/pkg/obs"
)

// --- Configurable Parameters ---

// WasmManagerConfig defines the configurable parameters for the WasmManager.
type WasmManagerConfig struct {
	DefaultTimeoutSeconds uint32 `yaml:"default_timeout_seconds"`
	DefaultMemoryPages    uint32 `yaml:"default_memory_pages"`
	LRUCacheSize          int    `yaml:"lru_cache_size"`
	// HostSetupFn, if non-nil, is called once after WASI instantiation to register
	// additional host modules (e.g., typed git host functions for WASM modules).
	// It receives the wazero runtime so it can instantiate host module builders.
	HostSetupFn func(ctx context.Context, r wazero.Runtime) error `yaml:"-"`
	// InstanceBinding, if non-nil, is called when an instance is created and its result is carried in the
	// instance's identity (InstanceIdentity.Binding).
	InstanceBinding func(moduleID string) string `yaml:"-"`
}

// The memory bound of an instance, in 64 KiB pages (WP4-LIFE-5).
const (
	// DefaultWasmMemoryPages is the bound of a manager configured with none: 256 MiB.
	DefaultWasmMemoryPages uint32 = 4096
	// maxWasmMemoryPages is all a 32 bit memory can address.
	maxWasmMemoryPages uint32 = 65536
)

// runtimeConfigFor is the runtime configuration of the manager: calls end with their context, and no memory grows beyond
// the configured pages, in the initialization or after it.
func runtimeConfigFor(config WasmManagerConfig) (wazero.RuntimeConfig, error) {
	pages := config.DefaultMemoryPages
	if pages == 0 {
		pages = DefaultWasmMemoryPages
	}
	if pages > maxWasmMemoryPages {
		return nil, fmt.Errorf("default_memory_pages %d is above %d", pages, maxWasmMemoryPages)
	}
	return wazero.NewRuntimeConfig().WithCloseOnContextDone(true).WithMemoryLimitPages(pages), nil
}

// --- WasmManager: The Caching Compiler and Instance Factory ---

// WasmManager is responsible for the entire WASM lifecycle management including compilation caching,
// instance instantiation, and resource cleanup using LRU eviction and singleflight deduplication.
type WasmManager struct {
	runtime         wazero.Runtime
	modules         ModuleStore
	config          WasmManagerConfig
	compiledModules *lru.Cache[string, wazero.CompiledModule]
	sf              singleflight.Group
	closed          atomic.Bool
	serial          atomic.Uint64 // source of InstanceIdentity.Serial
	logSink         obs.LogSink
	metricSink      obs.MetricSink
}

// SetObsSinks wires the observability sinks into the WasmManager.
// Both sinks are nil-safe: passing nil disables the corresponding emissions.
func (m *WasmManager) SetObsSinks(logSink obs.LogSink, metricSink obs.MetricSink) {
	m.logSink = logSink
	m.metricSink = metricSink
}

// NewWasmManager creates a new central WASM manager with the given configuration.
func NewWasmManager(ctx context.Context, modules ModuleStore, config WasmManagerConfig) (*WasmManager, error) {
	// Fail fast if the context is already canceled.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("cannot create WasmManager with a canceled context: %w", err)
	}

	runtimeConfig, err := runtimeConfigFor(config)
	if err != nil {
		return nil, err
	}
	r := wazero.NewRuntimeWithConfig(ctx, runtimeConfig)

	// Instantiate the WASI module, which is required for WASM modules compiled from Go.
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, r); err != nil {
		r.Close(context.Background()) // Use background context for cleanup on failure.
		return nil, fmt.Errorf("failed to instantiate wasi: %w", err)
	}

	// Register additional host modules (e.g., typed git host functions) if configured.
	if config.HostSetupFn != nil {
		if err := config.HostSetupFn(ctx, r); err != nil {
			r.Close(context.Background())
			return nil, fmt.Errorf("host module setup failed: %w", err)
		}
	}

	// Allocate the manager first so the eviction closure can capture it.
	m := &WasmManager{
		runtime: r,
		modules: modules,
		config:  config,
	}

	onEvict := func(key string, mod wazero.CompiledModule) {
		// When a module is evicted from the cache, ensure its native resources are freed.
		// Using context.Background() as this happens asynchronously.
		if err := mod.Close(context.Background()); err != nil {
			if m.logSink != nil {
				m.logSink.RecordLog(obs.LogRecord{
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Level:     "WARN",
					Message:   "wasm module eviction close failed",
					Resource:  obs.Resource{Component: "cicwasm"},
					Attrs:     map[string]string{"module_key": key, "error": err.Error()},
				})
			}
		}
	}

	lruCache, err := lru.NewWithEvict[string, wazero.CompiledModule](config.LRUCacheSize, onEvict)
	if err != nil {
		r.Close(context.Background()) // Use background context for cleanup on failure.
		return nil, fmt.Errorf("failed to create LRU cache: %w", err)
	}

	m.compiledModules = lruCache
	return m, nil
}

// PreCompileModule compiles a module from the ModuleStore using the module ID and checksum as a cache key,
// with deduplication via singleflight to avoid redundant compilations.
func (m *WasmManager) PreCompileModule(ctx context.Context, moduleID string) (wazero.CompiledModule, error) {
	compiled, _, err := m.compile(ctx, moduleID)
	return compiled, err
}

// compile is PreCompileModule that also returns the checksum of the descriptor it compiled, read from the
// same descriptor, so the checksum names exactly the artifact the compiled module came from.
func (m *WasmManager) compile(ctx context.Context, moduleID string) (wazero.CompiledModule, string, error) {
	if m.closed.Load() {
		return nil, "", errors.New("WasmManager is closed")
	}

	moduleDesc, ok := m.modules.Get(moduleID)
	if !ok {
		return nil, "", fmt.Errorf("module '%s' not found", moduleID)
	}

	// Use the module's pre-computed checksum for content-addressable caching.
	cacheKey := moduleID + ":" + moduleDesc.Checksum()

	if mod, ok := m.compiledModules.Get(cacheKey); ok {
		return mod, moduleDesc.Checksum(), nil
	}

	res, err, _ := m.sf.Do(cacheKey, func() (interface{}, error) {
		if mod, ok := m.compiledModules.Get(cacheKey); ok {
			return mod, nil
		}

		if moduleDesc.WasmCode == nil {
			return nil, fmt.Errorf("module '%s' has no WASM code", moduleID)
		}

		start := time.Now()
		compiled, err := m.runtime.CompileModule(ctx, moduleDesc.WasmCode)
		if err != nil {
			return nil, fmt.Errorf("failed to compile module '%s': %w", moduleID, err)
		}
		if m.metricSink != nil {
			m.metricSink.RecordHistogram(obs.HistogramPoint{
				Name:      "relay.wasm.compile_duration_ms",
				Sum:       float64(time.Since(start).Milliseconds()),
				Count:     1,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Resource:  obs.Resource{Component: "cicwasm"},
				Attrs:     map[string]string{"module_id": moduleID},
			})
		}

		m.compiledModules.Add(cacheKey, compiled)
		return compiled, nil
	})

	if err != nil {
		return nil, "", err
	}

	return res.(wazero.CompiledModule), moduleDesc.Checksum(), nil
}

// NewHostInstance creates a new, live instance of a compiled module with the configured timeout and observability sinks.
func (m *WasmManager) NewHostInstance(ctx context.Context, moduleID string) (cicWasmHost, error) {
	if m.closed.Load() {
		return nil, errors.New("WasmManager is closed")
	}

	compiledMod, artifact, err := m.compile(ctx, moduleID)
	if err != nil {
		return nil, err
	}

	// The identity exists before the instance does and is on the context of the instantiation itself, so
	// anything a start section does is already attributed to this instance and this artifact.
	identity := InstanceIdentity{Name: moduleID, Artifact: artifact, Serial: m.serial.Add(1)}
	if m.config.InstanceBinding != nil {
		identity.Binding = m.config.InstanceBinding(moduleID)
	}
	ctx = WithInstanceIdentity(ctx, identity)

	// Don't call the _start function, as these are libraries, not applications.
	moduleConfig := wazero.NewModuleConfig().WithName(moduleID).WithStartFunctions()

	startInstantiation := time.Now()
	instance, err := m.runtime.InstantiateModule(ctx, compiledMod, moduleConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate module '%s': %w", moduleID, err)
	}
	if m.metricSink != nil {
		m.metricSink.RecordHistogram(obs.HistogramPoint{
			Name:      "relay.wasm.instantiate_duration_ms",
			Sum:       float64(time.Since(startInstantiation).Milliseconds()),
			Count:     1,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Resource:  obs.Resource{Component: "cicwasm"},
			Attrs:     map[string]string{"module_id": moduleID},
		})
	}

	timeout := time.Duration(m.config.DefaultTimeoutSeconds) * time.Second
	h, err := newCicWasmHost(ctx, instance, timeout, m.logSink)
	if err == nil {
		h.identity = identity
	}
	if err != nil {
		instance.Close(ctx)
		return nil, err
	}
	return h, nil
}

// EvictModule removes all compiled versions of a module from the LRU cache by moduleID prefix matching.
func (m *WasmManager) EvictModule(ctx context.Context, moduleID string) {
	if m.closed.Load() {
		return
	}

	keysToRemove := []string{}
	for _, key := range m.compiledModules.Keys() {
		if strings.HasPrefix(key, moduleID) {
			keysToRemove = append(keysToRemove, key)
		}
	}

	for _, key := range keysToRemove {
		m.compiledModules.Remove(key)
	}
}

// Close shuts down the entire WASM runtime and purges the compiled module cache, invoking eviction callbacks.
func (m *WasmManager) Close(ctx context.Context) error {
	m.closed.Store(true)
	// Purging will call the onEvict callback for all items, closing them.
	m.compiledModules.Purge()
	return m.runtime.Close(ctx)
}

// --- CicWasmHost: A Handle to a Single Live WASM Instance ---

// CicWasmHost provides a handle to a single live WASM module instance and manages the CIC WASM ABI
// including memory allocation, function calls, and timeout handling.
type CicWasmHost struct {
	instance     api.Module
	callFn       api.Function
	allocateFn   api.Function
	deallocateFn api.Function
	timeout      time.Duration
	logSink      obs.LogSink
	identity     InstanceIdentity // carried on every call into the instance; zero for a host built outside the manager
	initialized  bool             // Initialize succeeded (WP4-LIFE)
	unusable     bool             // Initialize was refused or failed: nothing runs in the instance any more
}

// newCicWasmHost creates a CicWasmHost from a wazero module instance after verifying that required ABI functions
// (Call, allocate, deallocate) are exported.
func newCicWasmHost(ctx context.Context, instance api.Module, timeout time.Duration, logSink obs.LogSink) (*CicWasmHost, error) {
	callFn := instance.ExportedFunction("Call")
	allocateFn := instance.ExportedFunction("allocate")
	deallocateFn := instance.ExportedFunction("deallocate")
	if callFn == nil || allocateFn == nil || deallocateFn == nil {
		return nil, fmt.Errorf("module '%s' does not export required ABI functions", instance.Name())
	}

	return &CicWasmHost{
		instance:     instance,
		callFn:       callFn,
		allocateFn:   allocateFn,
		deallocateFn: deallocateFn,
		timeout:      timeout,
		logSink:      logSink,
	}, nil
}

// Close releases the underlying WASM module instance and its memory resources.
func (h *CicWasmHost) Close(ctx context.Context) error {
	if h.instance != nil {
		return h.instance.Close(ctx)
	}
	return nil
}

// Process invokes the "process" guest function with the given auth context and input JSON,
// returning the result data and error JSON as strings.
func (h *CicWasmHost) Process(ctx context.Context, authContextJson, inputJson string) (string, string) {
	return h.callGuest(ctx, "process", authContextJson, inputJson)
}

// Get invokes the "get" guest function with the given auth context and query JSON,
// returning the result data and error JSON as strings.
func (h *CicWasmHost) Get(ctx context.Context, authContextJson, queryJson string) (string, string) {
	return h.callGuest(ctx, "get", authContextJson, queryJson)
}

// Init invokes the "init" guest function with the given auth context and configuration JSON,
// returning the result data and error JSON as strings.
func (h *CicWasmHost) Init(ctx context.Context, authContextJson, configJson string) (string, string) {
	return h.callGuest(ctx, "init", authContextJson, configJson)
}

// Notify invokes the "notify" guest function with the given auth context and event JSON,
// returning the result data and error JSON as strings.
func (h *CicWasmHost) Notify(ctx context.Context, authContextJson, eventJson string) (string, string) {
	return h.callGuest(ctx, "notify", authContextJson, eventJson)
}

// Call invokes the named guest function with the given auth context and input
// JSON, returning the result data and error JSON as strings. It is the
// profile-driven dispatch path's entry point (WP-03): Process/Get/Init/Notify
// above are all callGuest with one of four fixed op names; Call is the same
// mechanism with the op name taken from an AbiProfile operation instead of
// being one of those four. The guest-side ABI (the exported "Call" wazero
// function, see newCicWasmHost) was already op-name-generic before this job;
// this method only exposes that genericity on the Go side.
func (h *CicWasmHost) Call(ctx context.Context, op, authContextJson, inputJson string) (string, string) {
	return h.callGuest(ctx, op, authContextJson, inputJson)
}

// callGuest invokes a named guest function with auth context and input JSON, handling memory allocation,
// timeout enforcement, and response parsing. It returns data and error JSON strings.
func (h *CicWasmHost) callGuest(ctx context.Context, op, authContextJson, inputJson string) (string, string) {
	if h.unusable {
		return "", formatErrorJson("HOST_ERROR", "the instance failed its initialization and can not be used", nil)
	}
	callCtx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	// Whatever the caller put on ctx, host functions called from inside this instance see this instance's
	// identity, not one the caller chose.
	if h.identity.Serial != 0 {
		callCtx = WithInstanceIdentity(callCtx, h.identity)
	}

	opPtr, opLen, err := h.writeStringToWasm(callCtx, op)
	if err != nil {
		return "", formatErrorJson("HOST_ERROR", fmt.Sprintf("failed to write 'op' to wasm memory: %v", err), nil)
	}
	defer func() {
		if _, err := h.deallocateFn.Call(callCtx, uint64(opPtr), uint64(opLen)); err != nil {
			h.emitDeallocWarn("op", err)
		}
	}()

	authPtr, authLen, err := h.writeStringToWasm(callCtx, authContextJson)
	if err != nil {
		return "", formatErrorJson("HOST_ERROR", fmt.Sprintf("failed to write 'auth_context' to wasm memory: %v", err), nil)
	}
	defer func() {
		if _, err := h.deallocateFn.Call(callCtx, uint64(authPtr), uint64(authLen)); err != nil {
			h.emitDeallocWarn("auth", err)
		}
	}()

	dataPtr, dataLen, err := h.writeStringToWasm(callCtx, inputJson)
	if err != nil {
		return "", formatErrorJson("HOST_ERROR", fmt.Sprintf("failed to write 'input_json' to wasm memory: %v", err), nil)
	}
	defer func() {
		if _, err := h.deallocateFn.Call(callCtx, uint64(dataPtr), uint64(dataLen)); err != nil {
			h.emitDeallocWarn("input", err)
		}
	}()

	results, err := h.callFn.Call(callCtx, uint64(opPtr), uint64(opLen), uint64(authPtr), uint64(authLen), uint64(dataPtr), uint64(dataLen))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", formatErrorJson("TIMEOUT", "wasm module execution timed out", nil)
		}
		return "", formatErrorJson("RUNTIME", fmt.Sprintf("wasm module execution failed: %v", err), nil)
	}

	// The guest packs the result as (size << 32) | pointer.
	packedResult := results[0]
	resultLen := uint32(packedResult >> 32)
	resultPtr := uint32(packedResult)

	defer func() {
		if _, err := h.deallocateFn.Call(callCtx, uint64(resultPtr), uint64(resultLen)); err != nil {
			h.emitDeallocWarn("result", err)
		}
	}()

	// Handle the case where the guest returns a packed 0 (ptr=0, len=0), which means null/empty.
	if packedResult == 0 {
		return "null", "null"
	}

	resultBytes, ok := h.instance.Memory().Read(resultPtr, resultLen)
	if !ok {
		return "", formatErrorJson("HOST_ERROR", fmt.Sprintf("failed to read result from wasm memory at ptr=%d, len=%d", resultPtr, resultLen), nil)
	}

	type GuestResult struct {
		Data  json.RawMessage `json:"data"`
		Error json.RawMessage `json:"error"`
	}

	var guestResult GuestResult
	if err := json.Unmarshal(resultBytes, &guestResult); err != nil {
		return "", formatErrorJson("HOST_ERROR", fmt.Sprintf("failed to unmarshal guest result JSON: %v", err), nil)
	}

	dataJsonResult := guestResult.Data
	if dataJsonResult == nil {
		dataJsonResult = []byte("null")
	}

	errorJsonResult := guestResult.Error
	if errorJsonResult == nil {
		errorJsonResult = []byte("null")
	}

	return string(dataJsonResult), string(errorJsonResult)
}

// writeStringToWasm allocates memory in the WASM module, writes the string bytes, and returns
// the pointer and length; the caller is responsible for deallocation.
func (h *CicWasmHost) writeStringToWasm(ctx context.Context, s string) (uint32, uint32, error) {
	data := []byte(s)
	dataLen := uint32(len(data))

	results, err := h.allocateFn.Call(ctx, uint64(dataLen))
	if err != nil {
		return 0, 0, err
	}
	ptr64 := results[0]
	ptr := uint32(ptr64)

	if !h.instance.Memory().Write(ptr, data) {
		return 0, 0, fmt.Errorf("Memory.Write failed for length %d", dataLen)
	}

	return ptr, dataLen, nil
}

// emitDeallocWarn emits a WARN log record when a WASM memory deallocation fails.
// It is a no-op if logSink is nil.
func (h *CicWasmHost) emitDeallocWarn(ptrType string, err error) {
	if h.logSink == nil {
		return
	}
	h.logSink.RecordLog(obs.LogRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Level:     "WARN",
		Message:   "wasm memory deallocation failed",
		Resource:  obs.Resource{Component: "cicwasm"},
		Attrs:     map[string]string{"ptr_type": ptrType, "error": err.Error()},
	})
}

// formatErrorJson constructs a JSON error object with code, message, and optional details fields.
func formatErrorJson(code, message string, details interface{}) string {
	errorObj := map[string]interface{}{
		"code":    code,
		"message": message,
	}
	if details != nil {
		errorObj["details"] = details
	}

	bytes, err := json.Marshal(errorObj)
	if err != nil {
		return `{"code":"HOST_INTERNAL", "message":"failed to marshal error object"}`
	}
	return string(bytes)
}
