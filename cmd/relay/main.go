// Command relay is the CIC relay (cic-relay): the HTTP control-plane server that hosts the Cabinet
// (schema, module and workflow stores plus the wazero WASM runtime) and runs workflows through it.
//
// At start-up it loads its configuration from the environment, bootstraps PKI trust
// (CIC_TRUST_MODE), registers the native modules, loads the embedded components and those installed
// under /etc/cic-relay/components.d, wires the "git" and "cic-flow" host modules with per-module
// capability grants taken from each verified module manifest, optionally starts the IaC operator,
// and serves the API on :8080 (routes and their protection: apiRoutes). Started with
// --mode=module-worker it instead runs the subprocess isolation worker loop on stdin/stdout.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus" // Import logrus
	"github.com/tetratelabs/wazero"

	"centralrelay/core/cabinet"
	"centralrelay/core/modules/schemacompile"
	"centralrelay/core/nexus/crypto"
	"centralrelay/core/nexus/git"
	"centralrelay/core/nexus/iac"
	"centralrelay/core/nexus/isolation"
	"centralrelay/core/nexus/operator"
	"centralrelay/core/nexus/recorder"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/merkle"
	"centralrelay/pkg/obs"
)

// Build metadata — injected by Makefile ldflags:
//
//	-X main.BuildID=$(VERSION)-$(COMMIT)
//	-X main.CommitHash=$(COMMIT)
//	-X main.Timestamp=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
//	-X main.SourceTreeHash=$(shell go run ./tools/sourcehash .)  [release/build targets]
//	-X main.BuilderImageDigest=sha256:<digest>                   [release/build targets]
var (
	// BuildID identifies the build ("<version>-<commit>"); "dev" when not injected.
	BuildID = "dev"
	// CommitHash is the source commit; it is the SourceRef of the Merkle build context.
	CommitHash = "unknown"
	// Timestamp is the build time (UTC, RFC 3339); dev/debug builds only, not release builds.
	Timestamp = "unknown"
	// SourceTreeHash is the digest of all tracked source files (tools/sourcehash, pkg/sourcedigest).
	// It is the Merkle build context's SourceTreeDigest and the default SourceDigest of a /set request
	// that names none; builds without it fall back to CommitHash there.
	SourceTreeHash = "unknown"
	// BuilderImageDigest is the digest of the pinned builder image; it becomes the
	// DockerImageChecksum of the Merkle build context.
	BuilderImageDigest = "unknown" // pinned builder docker image digest (docker-compose.yaml)
)

// test seam: can be overridden in unit tests
var listenAndServe = func(srv *http.Server) error {
	return srv.ListenAndServe()
}

// newVaultCryptoSvc and newGitStateRecorder are injectable seams for testability.
var newVaultCryptoSvc = func(mount, key string) (crypto.CryptoService, error) {
	return crypto.NewVaultCryptoService(mount, key)
}

// newGitStateRecorder opens the git-backed audit recorder (recorder.NewGitStateRecorder) at path;
// tests replace it.
var newGitStateRecorder = func(path string, svc crypto.CryptoService) (*recorder.GitStateRecorder, error) {
	return recorder.NewGitStateRecorder(path, svc)
}

// config holds the application's configuration.
type config struct {
	MaxJSONInputSize       int64
	MaxWASMModuleSize      int64
	HashingTimeout         time.Duration
	WasmExecTimeoutSeconds int
	RateLimitRPS           int
	MaxConcurrentRequests  int

	// Schema pipeline: CIC-Schemas build env wiring.
	SchemaBuildDir         string // shared volume path where schemas are cloned+built
	SchemaBuilderContainer string // Docker container running the CIC-Schemas build env
}

// loadConfig loads the relay configuration from environment variables, with sensible defaults.
func loadConfig() (*config, error) {
	cfg := &config{
		MaxJSONInputSize:       4 * 1024 * 1024,           // Default to 4 MB
		MaxWASMModuleSize:      cabinet.MaxWASMModuleSize, // Single source: cabinet package constant
		HashingTimeout:         5 * time.Second,           // Default to 5 seconds
		WasmExecTimeoutSeconds: 30,                        // Default WASM execution timeout
		RateLimitRPS:           100,                       // Default rate limit
		MaxConcurrentRequests:  50,                        // Default concurrent cap
	}

	if val := os.Getenv("CIC_MAX_JSON_INPUT_SIZE"); val != "" {
		size, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_MAX_JSON_INPUT_SIZE: %w", err)
		}
		cfg.MaxJSONInputSize = size
	}

	if val := os.Getenv("CIC_MAX_WASM_MODULE_SIZE"); val != "" {
		size, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_MAX_WASM_MODULE_SIZE: %w", err)
		}
		cfg.MaxWASMModuleSize = size
	}

	if val := os.Getenv("CIC_HASHING_TIMEOUT"); val != "" {
		timeout, err := time.ParseDuration(val)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_HASHING_TIMEOUT: %w", err)
		}
		cfg.HashingTimeout = timeout
	}

	if val := os.Getenv("CIC_WASM_EXEC_TIMEOUT_SECONDS"); val != "" {
		secs, err := strconv.Atoi(val)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_WASM_EXEC_TIMEOUT_SECONDS: %w", err)
		}
		if secs < 1 {
			return nil, fmt.Errorf("invalid value for CIC_WASM_EXEC_TIMEOUT_SECONDS: must be >= 1, got %d", secs)
		}
		cfg.WasmExecTimeoutSeconds = secs
	}

	if val := os.Getenv("CIC_RATE_LIMIT_RPS"); val != "" {
		rps, err := strconv.Atoi(val)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_RATE_LIMIT_RPS: %w", err)
		}
		if rps < 1 {
			return nil, fmt.Errorf("invalid value for CIC_RATE_LIMIT_RPS: must be >= 1, got %d", rps)
		}
		cfg.RateLimitRPS = rps
	}

	if val := os.Getenv("CIC_MAX_CONCURRENT_REQUESTS"); val != "" {
		max, err := strconv.Atoi(val)
		if err != nil {
			return nil, fmt.Errorf("invalid value for CIC_MAX_CONCURRENT_REQUESTS: %w", err)
		}
		if max < 1 {
			return nil, fmt.Errorf("invalid value for CIC_MAX_CONCURRENT_REQUESTS: must be >= 1, got %d", max)
		}
		cfg.MaxConcurrentRequests = max
	}

	cfg.SchemaBuildDir = os.Getenv("CIC_SCHEMA_BUILD_DIR")                 // e.g. /build
	cfg.SchemaBuilderContainer = os.Getenv("CIC_SCHEMA_BUILDER_CONTAINER") // e.g. cic-schemas-builder

	return cfg, nil
}

// relayServer holds the dependencies for our HTTP handlers.
type relayServer struct {
	api    cabinet.Cabinet // Use the interface type
	config *config
	logger *logrus.Logger // Use logrus logger
	// obs sinks — nil-safe: handlers use emitTrace/emitLog/emitCounter helpers.
	// Inject obs.NoopSink{} in production; obs.CaptureSink in tests.
	traceSink   obs.TraceSink
	logSink     obs.LogSink
	metricSink  obs.MetricSink
	obsResource obs.Resource // self-identification for obs records
	// promSink backs the /metrics endpoint. Optional — nil means /metrics
	// responds 503 (e.g. handler unit tests that build a bare relayServer).
	promSink *obs.PrometheusSink
	// apiToken is CIC_API_TOKEN: the bearer token of the authenticated routes. Empty
	// means not configured, and those routes refuse every request.
	apiToken string
}

// emitTrace emits a TraceFrame if a TraceSink is configured.
func (s *relayServer) emitTrace(f obs.TraceFrame) {
	if s.traceSink != nil {
		s.traceSink.RecordTrace(f)
	}
}

// emitLog emits a LogRecord if a LogSink is configured.
func (s *relayServer) emitLog(r obs.LogRecord) {
	if s.logSink != nil {
		s.logSink.RecordLog(r)
	}
}

// emitCounter emits a CounterPoint if a MetricSink is configured.
func (s *relayServer) emitCounter(p obs.CounterPoint) {
	if s.metricSink != nil {
		s.metricSink.RecordCounter(p)
	}
}

// writeError writes a uniform JSON error response with the specified HTTP status code.
// Response format: {"error":"<msg>","code":"<code>"}.
func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": code})
}

// writeEvidenceRequired answers 503 for a workflow whose proof was not persisted although it had to be. It states
// structurally whether the execution completed or its outcome is indeterminate, and in both cases that a retry is not
// safe: the external operation may already have happened. It returns the chain hash where one exists.
func writeEvidenceRequired(w http.ResponseWriter, err error) {
	body := map[string]any{
		"error":      err.Error(),
		"code":       "evidence_required",
		"execution":  "completed",
		"retry_safe": false,
		"proof":      cabinet.ProofStatus{Persisted: false},
	}
	var evErr *cabinet.EvidenceRequiredError
	known := errors.As(err, &evErr)
	if known && evErr.Indeterminate {
		body["execution"] = "indeterminate" // neither completed nor not executed is claimed
	} else {
		body["execution_completed"] = true
	}
	if known {
		body["chain_hash"] = evErr.ChainHash
		body["proof"] = cabinet.ProofStatus{Persisted: false, ErrorCode: evErr.ErrorCode}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	json.NewEncoder(w).Encode(body)
}

// newMux creates a new HTTP multiplexer and registers all relay API routes.
func newMux(s *relayServer) *http.ServeMux {
	mux := http.NewServeMux()
	for _, rt := range apiRoutes(s) {
		mux.HandleFunc(rt.path, s.protectRoute(rt))
	}
	return mux
}

// rootHandler serves the root path.
func (s *relayServer) rootHandler(w http.ResponseWriter, r *http.Request) {
	reqID := uuid.New().String()
	logEntry := s.logger.WithFields(logrus.Fields{
		"req-id": reqID,
		"path":   r.URL.Path,
		"method": r.Method,
	})
	logEntry.Info("Handling root request")

	w.Header().Set("Content-Type", "application/json")
	response := `{"status": "ok", "message": "central relay responding"}`
	fmt.Fprintln(w, response)
}

// healthzHandler serves the health check endpoint.
func (s *relayServer) healthzHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// readyzHandler serves the readiness check endpoint.
func (s *relayServer) readyzHandler(w http.ResponseWriter, r *http.Request) {
	// For now, readiness is the same as liveness.
	// This can be expanded to check dependencies like the cabinet service.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// metricsHandler serves the in-process aggregated metrics (relay.requests.total,
// relay.wasm.*_duration_ms, relay.git.op_duration_ms, …) in Prometheus text
// exposition format. Responds 503 if no PrometheusSink is configured.
func (s *relayServer) metricsHandler(w http.ResponseWriter, r *http.Request) {
	if s.promSink == nil {
		writeError(w, http.StatusServiceUnavailable, "metrics_unavailable", "metrics sink not configured")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := s.promSink.WritePrometheus(w); err != nil {
		s.logger.WithError(err).Error("failed to write metrics response")
	}
}

// setHandler processes incoming SetPayload requests.
func (s *relayServer) setHandler(w http.ResponseWriter, r *http.Request) {
	reqID := uuid.New().String()
	start := time.Now()
	traceStatus := "ok"
	var workflowID string
	var chainAnchor string // M32: links TraceFrame back to ProofTrace audit chain

	defer func() {
		endTS := time.Now().UTC().Format(time.RFC3339Nano)
		traceAttrs := map[string]string{"status": traceStatus, "workflow_id": workflowID}
		if chainAnchor != "" {
			traceAttrs["chain_anchor"] = chainAnchor
		}
		s.emitTrace(obs.TraceFrame{
			TraceID:   reqID,
			SpanID:    reqID,
			Name:      "relay.set",
			StartTime: start.UTC().Format(time.RFC3339Nano),
			EndTime:   endTS,
			Resource:  s.obsResource,
			Attrs:     traceAttrs,
		})
		s.emitCounter(obs.CounterPoint{
			Name:      "relay.requests.total",
			Value:     1,
			Timestamp: endTS,
			Resource:  s.obsResource,
			Attrs:     map[string]string{"handler": "set", "status": traceStatus},
		})
	}()

	logEntry := s.logger.WithFields(logrus.Fields{
		"req-id": reqID,
		"path":   r.URL.Path,
		"method": r.Method,
	})
	logEntry.Info("Handling set request")

	if r.Method != http.MethodPost {
		traceStatus = "rejected"
		logEntry.WithField("outcome", "method_not_allowed").Warn("Only POST method is allowed")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST method is allowed")
		return
	}

	// Limit the size of the request body to prevent abuse.
	// We add 1 to the limit to detect if the body is *exactly* at the limit or exceeds it.
	limitedReader := io.LimitReader(r.Body, s.config.MaxJSONInputSize+1)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		traceStatus = "error"
		logEntry.WithField("outcome", "read_error").WithError(err).Error("Failed to read request body")
		writeError(w, http.StatusInternalServerError, "read_error", "Failed to read request")
		return
	}
	defer r.Body.Close() // Ensure the original body is closed

	// If the body length is greater than the allowed size, return 413.
	if int64(len(body)) > s.config.MaxJSONInputSize {
		traceStatus = "rejected"
		logEntry.WithFields(logrus.Fields{
			"outcome": "body_too_large",
			"size":    len(body),
			"limit":   s.config.MaxJSONInputSize,
		}).Warn("Request body too large")
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large",
			fmt.Sprintf("Request body too large, exceeds %d bytes", s.config.MaxJSONInputSize))
		return
	}

	var payload cabinet.SetPayload
	if err := decodeClientBody(body, &payload); err != nil {
		traceStatus = "rejected"
		logEntry.WithField("outcome", "invalid_json").WithError(err).Warn("Invalid JSON payload")
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON payload: "+err.Error())
		return
	}
	workflowID = payload.WorkflowID

	// Pin the chain to the build-time source tree hash so the ProofTrace is
	// anchored to the full build-input boundary, not just the commit pointer.
	// SourceTreeHash covers all tracked source files (pkg/sourcedigest) and is
	// injected at build time via -X main.SourceTreeHash.  Falls back to
	// CommitHash in dev builds where the ldflag was not applied.
	if payload.SourceDigest == "" {
		if SourceTreeHash != "unknown" {
			payload.SourceDigest = SourceTreeHash
		} else {
			payload.SourceDigest = CommitHash
		}
	}

	// Route through API.Set() to enforce ValidateSet (workflow exists, modules resolvable,
	// options.priority valid) before delegating to Cabinet.Setx().
	resp, err := cabinet.NewAPI(s.api).Set(r.Context(), &payload)
	if err != nil {
		traceStatus = writeExecutionError(w, logEntry, "Workflow execution", err)
		return
	}

	// M32: anchor TraceFrame to the ProofTrace audit chain.
	if resp.Trace != nil {
		chainAnchor = resp.Trace.ChainHash
	}

	s.emitLog(obs.LogRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     "info",
		Message:   "relay.set.completed",
		Resource:  s.obsResource,
		ExecCtx:   &obs.ExecutionContext{WorkflowID: workflowID, SourceDigest: payload.SourceDigest},
		Attrs:     map[string]string{"req_id": reqID},
	})

	logEntry.WithField("outcome", "success").Info("Set operation successful")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// validateConfig validates the loaded configuration using the cabinet schema engine.
// This is "dogfooding": the relay validates its own config with the same mechanism
// it uses to validate workflow inputs (cabinet.ValidateSchema / $schema key check).
// Range constraints are also enforced directly before the schema ID check.
func validateConfig(cfg *config) error {
	if cfg.MaxJSONInputSize < 1 {
		return fmt.Errorf("max_json_input_size must be >= 1, got %d", cfg.MaxJSONInputSize)
	}
	if cfg.MaxWASMModuleSize < 1 {
		return fmt.Errorf("max_wasm_module_size must be >= 1, got %d", cfg.MaxWASMModuleSize)
	}
	if cfg.HashingTimeout < time.Second {
		return fmt.Errorf("hashing_timeout must be >= 1s, got %s", cfg.HashingTimeout)
	}
	if cfg.WasmExecTimeoutSeconds < 1 {
		return fmt.Errorf("wasm_exec_timeout_seconds must be >= 1, got %d", cfg.WasmExecTimeoutSeconds)
	}
	if cfg.RateLimitRPS < 1 {
		return fmt.Errorf("rate_limit_rps must be >= 1, got %d", cfg.RateLimitRPS)
	}
	if cfg.MaxConcurrentRequests < 1 {
		return fmt.Errorf("max_concurrent_requests must be >= 1, got %d", cfg.MaxConcurrentRequests)
	}
	configMap := map[string]interface{}{
		"$schema":                   "relay.config@1.0",
		"max_json_input_size":       cfg.MaxJSONInputSize,
		"max_wasm_module_size":      cfg.MaxWASMModuleSize,
		"hashing_timeout":           cfg.HashingTimeout.String(),
		"wasm_exec_timeout_seconds": cfg.WasmExecTimeoutSeconds,
		"rate_limit_rps":            cfg.RateLimitRPS,
		"max_concurrent_requests":   cfg.MaxConcurrentRequests,
	}
	return cabinet.ValidateSchema([]string{"relay.config@1.0"}, configMap)
}

// VaultSecrets holds Vault connection parameters loaded from the environment.
type VaultSecrets struct {
	Token         string
	MountPath     string
	KeyName       string
	AuditRepoPath string
}

// loadSecretsFromVault reads Vault-related parameters from environment variables.
// Returns nil if VAULT_TOKEN is not set — Vault is not configured, recording disabled (non-fatal).
// Required env: VAULT_TOKEN (also used by the Vault SDK), VAULT_ADDR (Vault SDK).
// Optional env: CIC_VAULT_MOUNT (default "transit"), CIC_VAULT_KEY (default "cic-dev-sign-key"),
//
//	CIC_AUDIT_REPO_PATH (default "/var/lib/cic-relay/audit").
func loadSecretsFromVault(logger *logrus.Logger) *VaultSecrets {
	token := os.Getenv("VAULT_TOKEN")
	if token == "" {
		logger.Warn("VAULT_TOKEN not set — ProofTrace recording disabled")
		return nil
	}

	mountPath := os.Getenv("CIC_VAULT_MOUNT")
	if mountPath == "" {
		mountPath = "transit"
	}
	keyName := os.Getenv("CIC_VAULT_KEY")
	if keyName == "" {
		keyName = "cic-dev-sign-key"
	}
	auditRepoPath := os.Getenv("CIC_AUDIT_REPO_PATH")
	if auditRepoPath == "" {
		auditRepoPath = "/var/lib/cic-relay/audit"
	}

	return &VaultSecrets{
		Token:         token,
		MountPath:     mountPath,
		KeyName:       keyName,
		AuditRepoPath: auditRepoPath,
	}
}

// evidenceRequiredFromEnv reads CIC_EVIDENCE_REQUIRED. Unset or empty means false; only
// "true" and "false" are accepted, so a typo cannot silently switch a required mode off.
func evidenceRequiredFromEnv() (bool, error) {
	switch v := strings.TrimSpace(os.Getenv("CIC_EVIDENCE_REQUIRED")); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("invalid CIC_EVIDENCE_REQUIRED %q (valid: \"true\", \"false\")", v)
	}
}

// genericDispatchFromEnv reads CIC_ABI_GENERIC_DISPATCH. Unset or empty means
// false — Setx keeps using only the legacy built-in four-op dispatch
// (init/process/get/notify), today's behavior (WP-03, AC-03-5). Only "true" and
// "false" are accepted, so a typo cannot silently turn it on.
func genericDispatchFromEnv() (bool, error) {
	switch v := strings.TrimSpace(os.Getenv("CIC_ABI_GENERIC_DISPATCH")); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("invalid CIC_ABI_GENERIC_DISPATCH %q (valid: \"true\", \"false\")", v)
	}
}

// buildRecorderOption constructs a cabinet.WithRecorder option from the provided VaultSecrets.
// If secrets is nil (Vault not configured), returns a no-op option.
func buildRecorderOption(logger *logrus.Logger, secrets *VaultSecrets) cabinet.CabinetOption {
	if secrets == nil {
		return cabinet.WithRecorder(nil)
	}

	cryptoSvc, err := newVaultCryptoSvc(secrets.MountPath, secrets.KeyName)
	if err != nil {
		logger.WithError(err).Warn("Failed to init Vault crypto service — ProofTrace recording disabled")
		return cabinet.WithRecorder(nil)
	}

	gitRecorder, err := newGitStateRecorder(secrets.AuditRepoPath, cryptoSvc)
	if err != nil {
		logger.WithError(err).Warn("Failed to init audit git recorder — ProofTrace recording disabled")
		return cabinet.WithRecorder(nil)
	}

	wr := recorder.NewWorkflowRecorder(gitRecorder)
	logger.WithFields(logrus.Fields{
		"vault_mount":     secrets.MountPath,
		"vault_key":       secrets.KeyName,
		"audit_repo_path": secrets.AuditRepoPath,
	}).Info("ProofTrace recording enabled")
	return cabinet.WithRecorder(wr)
}

// buildOperatorIfConfigured constructs and returns an Operator if CIC_INFRA_REPO_PATH is set.
// Returns nil if CIC_INFRA_REPO_PATH is not set (operator is optional).
// Calls logger.Fatal if CIC_INFRA_REPO_PATH is set but CIC_OPERATOR_SECRET is missing.
//
// The operator is fully wired:
//   - IaCValidator → Cabinet.GetSchema (schema-bound resource validation)
//   - CabinetActivator → Cabinet.Setx (execution bridge)
//   - IaC graph loaded upfront for dependency gating (WithGraph)
func buildOperatorIfConfigured(ctx context.Context, cabinetSvc cabinet.Cabinet, logger *logrus.Logger) *operator.Operator {
	infraPath := os.Getenv("CIC_INFRA_REPO_PATH")
	if infraPath == "" {
		logger.Warn("CIC_INFRA_REPO_PATH not set — Operator not started")
		return nil
	}

	secret := os.Getenv("CIC_OPERATOR_SECRET")
	if secret == "" {
		logger.Fatal("FATAL: CIC_INFRA_REPO_PATH is set but CIC_OPERATOR_SECRET is missing — cannot generate bootstrap tokens")
		return nil // unreachable in production (Fatal calls os.Exit); enables testing via logger.ExitFunc
	}

	// Select IaC source: GitSource → UpstreamSource → FileSource (priority order).
	var iacSource iac.IaCSource
	if gitURL := os.Getenv("CIC_GIT_SOURCE_URL"); gitURL != "" {
		localPath := os.Getenv("CIC_GIT_SOURCE_LOCAL_PATH")
		if localPath == "" {
			logger.Fatal("FATAL: CIC_GIT_SOURCE_URL is set but CIC_GIT_SOURCE_LOCAL_PATH is missing")
			return nil // unreachable in production; enables testing via logger.ExitFunc
		}
		branch := os.Getenv("CIC_GIT_SOURCE_BRANCH")
		if branch == "" {
			branch = "main"
		}
		iacSource = iac.NewGitSource(iac.GitSourceConfig{
			URL:       gitURL,
			Branch:    branch,
			LocalPath: localPath,
		})
	} else if upstream, err := iac.NewUpstreamSourceFromEnv(logger); err != nil {
		logger.WithError(err).Fatal("FATAL: invalid CIC_UPSTREAM_FETCH_TIMEOUT")
		return nil // unreachable in production; enables testing via logger.ExitFunc
	} else if upstream != nil {
		iacSource = upstream
	} else {
		iacSource = iac.NewFileSource(infraPath)
	}

	// Load the full IaC graph for dependency gating.
	graph, err := iac.NewLoader(iacSource).Load(ctx)
	if err != nil {
		logger.WithError(err).Warn("IaC graph load failed — operator will run without dependency gating")
		graph = nil
	}

	watcher := operator.NewPollingWatcher(infraPath, 30*time.Second)
	b := operator.NewBootstrapper([]byte(secret), nil, logger)
	reg := operator.NewHostRegistry()
	lm := operator.NewLifecycleManager(b, reg, nil, logger)

	op := operator.NewOperatorWithLifecycle(watcher, b, lm, logger).
		WithValidator(iac.NewIaCValidator(cabinetSvc)).
		WithActivator(NewCabinetActivator(cabinetSvc, logger))

	if graph != nil {
		op = op.WithGraph(graph)
	}

	logger.WithFields(logrus.Fields{
		"infra_repo_path": infraPath,
		"graph_loaded":    graph != nil,
	}).Info("Operator configured")
	return op
}

// run is a separate function to avoid calling main() in unit tests
func run(port string, logger *logrus.Logger, s *relayServer) error {
	logger.Printf("✅ Central relay API started on %s", port)
	srv := &http.Server{
		Addr:              port,
		Handler:           buildHandler(s),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return listenAndServe(srv)
}

// main starts the relay as described in the package documentation. Every start-up failure
// (configuration, trust bootstrap, component loading, an invalid CIC_API_TOKEN) is fatal.
func main() {
	// Worker mode: subprocess IPC loop (CIC_ISOLATION_MODE=subprocess).
	// When the relay is spawned as a worker by SubprocessWorker it receives
	// --mode=module-worker and runs the IPC loop instead of the HTTP server.
	for _, arg := range os.Args[1:] {
		if arg == "--mode=module-worker" {
			isolation.RunWorkerLoop(context.Background(), os.Stdin, os.Stdout, nil)
			return
		}
	}

	logger := logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{}) // Structured logging in JSON format

	logger.WithFields(logrus.Fields{
		"build_id":         BuildID,
		"commit":           CommitHash,
		"build_time":       Timestamp,
		"source_tree_hash": SourceTreeHash,
	}).Info("Starting cic-relay")

	cfg, err := loadConfig()
	if err != nil {
		logger.WithField("error", err).Fatal("FATAL: Failed to load configuration")
	}
	logger.WithFields(logrus.Fields{
		"MaxJSONInputSize":  cfg.MaxJSONInputSize,
		"MaxWASMModuleSize": cfg.MaxWASMModuleSize,
		"HashingTimeout":    cfg.HashingTimeout,
	}).Info("Loaded configuration")

	if err := validateConfig(cfg); err != nil {
		logger.WithError(err).Fatal("FATAL: Configuration validation failed")
	}
	logger.Info("Configuration validated (relay.config@1.0)")

	// --- Cabinet Service Initialization ---
	instanceID := uuid.New().String()
	logger.WithField("instance_id", instanceID).Info("Instance ID")

	logger.Info("Initializing cabinet stores...")
	schemaStore := cabinet.NewMemSchemaStore()
	workflowStore := cabinet.NewMemWorkflowStore()
	moduleStore := cabinet.NewMemModuleStore()

	wasmConfig := cabinet.WasmManagerConfig{
		LRUCacheSize:          100,
		DefaultTimeoutSeconds: uint32(cfg.WasmExecTimeoutSeconds),
	}
	secrets := loadSecretsFromVault(logger)
	recorderOpt := buildRecorderOption(logger, secrets)
	evidenceRequired, err := evidenceRequiredFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid evidence configuration")
	}
	if evidenceRequired {
		logger.Info("Evidence required: a workflow whose ProofTrace is not persisted fails with 503 evidence_required")
	}
	genericDispatch, err := genericDispatchFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid generic-dispatch configuration")
	}
	if genericDispatch {
		// A module admitted with an ABI-profile binding (bootstrap registers it at load) runs through the profile gate.
		logger.Warn("Generic ABI-profile dispatch enabled: modules admitted with an ABI profile run through the profile gate and can be authorized for an external effect; a workflow with such a step is refused unless ProofTrace V2 recording is on (" + traceV2DirEnv + ")")
	}

	// Build artifact signer for cic.artifact.sign — uses the same Vault key as the recorder.
	// Nil if Vault is not configured; cic_sign will be "unavailable" in that case (non-fatal).
	var artifactSigner schemacompile.ArtifactSigner
	if secrets != nil {
		if cs, csErr := crypto.NewVaultCryptoService(secrets.MountPath, secrets.KeyName); csErr == nil {
			artifactSigner = cs
		} else {
			logger.WithError(csErr).Warn("cic.artifact.sign: Vault init failed — cic_sign will be unavailable")
		}
	}

	// Wire typed git host functions into the WASM runtime so WASM modules can
	// perform git operations through a capability-bounded API.
	gitRegistry := git.NewRepoRegistry()
	// Auto-register well-known repos so WASM modules can reference them by stable IDs.
	// Only env-configured paths are admitted — the whitelist principle is preserved.
	if infraPath := os.Getenv("CIC_INFRA_REPO_PATH"); infraPath != "" {
		gitRegistry.Register("infra", infraPath)
		logger.WithField("repo_id", "infra").Debug("git: registered infra repo")
	}
	if iacPath := os.Getenv("CIC_GIT_SOURCE_LOCAL_PATH"); iacPath != "" {
		gitRegistry.Register("iac-config", iacPath)
		logger.WithField("repo_id", "iac-config").Debug("git: registered iac-config repo")
	}
	gitOps := git.NewExecGitOps(gitRegistry)
	// Register the "git" host module and the "cic-flow" host module (feature-011:
	// the decomposed sign-then-send provider capability). cic-flow deps are bound
	// per-module from each module's verified manifest at load
	// (loadModule, on the embedded and the installed path alike, against the one
	// shared trust context); a module with no verified
	// capability is denied — fail-closed. `resolve` is nil for now: egress binds
	// per-module, but the signer stays inert until the OCI-key provisioning path
	// wires a resolver (r3-plan.md).
	// resolve maps a module's oci/... handle to a SignOCI signer over the
	// relay-provisioned Vault key when CIC_OCI_SIGN_MOUNT/_KEY are set; nil (sign
	// inert) otherwise.
	cicFlowReg := newCICFlowRegistry(buildOCIKeyResolver(), nil)
	// cic-flow.send: the operator deployment policy (CIC_HOSTSIGN_POLICY) + provider key identifier
	// (CIC_OCI_SIGN_KEY_ID). Unset → modules importing cic-flow.send are rejected at load (fail-closed).
	if sendCfg, err := sendConfigFromEnv(); err != nil {
		logger.WithField("error", err).Fatal("FATAL: invalid cic-flow.send configuration")
	} else if sendCfg != nil {
		cicFlowReg.configureSend(sendCfg)
	}
	// loadModule binds each verified module's cic-flow capability into this
	// registry via the package-level hook (fail-closed: only verified modules).
	registerModuleCapability = cicFlowReg.stageVerified
	commitModuleCapability = cicFlowReg.commitGrant
	wasmConfig.InstanceBinding = cicFlowReg.bindingFor
	revokeModuleCapability = cicFlowReg.revoke
	// cic-eval: the evaluator host; without a configured executable it refuses every contract.
	evalHost, err := evalHostFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid evaluator configuration")
	}
	wasmConfig.HostSetupFn = productionHostSetup(gitOps, cicFlowReg, evalHost)

	logrusSink := obs.NewLogrusSink(logger)
	// promSink aggregates the same metric points for the /metrics endpoint,
	// alongside logrusSink's structured-log emission — metricSink fans out to both.
	promSink := obs.NewPrometheusSink()
	metricSink := obs.NewMultiMetricSink(logrusSink, promSink)
	gitOps.SetObsSinks(logrusSink, metricSink) // relay.git.op_duration_ms + WARN logok
	obsOpt := cabinet.WithObsSinks(logrusSink, metricSink)
	traceOpts, err := traceV2OptionsFromEnv(logger, protectedModuleIDs)
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid ProofTrace V2 configuration")
	}
	effectOpts, err := effectPolicyOptionFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid ABI effect policy")
	}
	traceOpts = append(traceOpts, effectOpts...)
	nativeOpts, err := nativeHTTPOptionFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid native HTTP permission")
	}
	traceOpts = append(traceOpts, nativeOpts...)
	traceOpts = append(traceOpts, cabinet.WithRealizationContext(realizationDigest))
	traceOpts = append(traceOpts, cabinet.WithPayloadValidator(operatorValidator{})) // INT-07: payloads are validated against the pinned schema bodies
	cabinetSvc, err := cabinet.NewCabinetService(context.Background(), schemaStore, moduleStore, workflowStore, wasmConfig, append(traceOpts, recorderOpt, cabinet.WithEvidenceRequired(evidenceRequired), cabinet.WithProtectedModules(protectedModuleIDs...), cabinet.WithGenericDispatch(genericDispatch), obsOpt)...)
	if err != nil {
		logger.WithField("error", err).Fatal("FATAL: Failed to create cabinet service")
	}
	defer cabinetSvc.Close(context.Background()) // Ensure WASM runtime is closed
	// the controlled write asks the cabinet, by the rules of the profile gate, whether a module may write or observe
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		return cabinet.AuthorizeOperation(cabinetSvc, moduleID, operation, effect)
	}
	// and runs the module's write operation as a proposal, under the same gate: the request of a create is what the module builds
	controlledWriteProposer = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error) {
		return cabinet.ProposeOperation(ctx, cabinetSvc, moduleID, operation, input)
	}
	// and the module's local plan, which is the input of that proposal and sends nothing
	controlledWritePlanner = func(ctx context.Context, moduleID, operation string, input []byte) (*cabinet.LocalResult, error) {
		return cabinet.RunLocalOperation(ctx, cabinetSvc, moduleID, operation, input)
	}
	logger.Info("Cabinet service initialized.")

	// --- Component Loading ---
	// Create a context with a timeout for all loading/hashing operations.
	loadCtx, cancel := context.WithTimeout(context.Background(), cfg.HashingTimeout)
	defer cancel()

	// --- PKI Trust Bootstrap ---
	trustMode, pkiAssets, err := bootstrapTrust(embeddedFS, logger)
	if err != nil {
		logger.WithError(err).Fatal("FATAL: PKI bootstrap failed")
	}
	logger.WithFields(logrus.Fields{
		"trust_mode":         trustMode,
		"trust_store_loaded": pkiAssets.TrustStoreLoaded,
	}).Info("PKI trust store ready")

	// R3b: load the detached cic-flow provenance/entitlement anchors (CICSourceCA
	// beside the binary, CICLicenseCA from the license). Absent → cic-flow
	// fail-closed. A configured-but-unreadable bundle is fatal.
	if err := loadProvenanceAnchors(pkiAssets, logger); err != nil {
		logger.WithError(err).Fatal("FATAL: cic-flow trust anchor load failed")
	}
	// INT-12: the operator-pinned trust bundle, when configured, is the one source of the authority bindings.
	if err := loadTrustBundle(pkiAssets, logger, time.Now()); err != nil {
		logger.WithError(err).Fatal("FATAL: trust bundle admission failed")
	}
	// G-3: the operator's pinned realization context (absent: the records say none). Before the controlled write, whose sender is
	// bound to the host and base path it names.
	if err := loadRealizationContext(); err != nil {
		logger.WithError(err).Fatal("FATAL: realization context admission failed")
	}
	// M5 WP5: the controlled write, when configured, verifies Approvals against the bundle admitted just above.
	if err := loadControlledWrite(logger, time.Now); err != nil {
		logger.WithError(err).Fatal("FATAL: controlled write configuration failed")
	}
	defer closeControlledWrite()
	// WP4: the evaluator policy, accepted only if the pinned trust bundle lists it. Before any module is loaded.
	if p, err := installEvaluatorPolicy(cabinetSvc, pkiAssets.EvaluatorPolicies); err != nil {
		logger.WithError(err).Fatal("FATAL: evaluator policy admission failed")
	} else if p != nil {
		logger.WithField("digest", p.Digest()).Info("evaluator policy admitted")
	}
	// INT-05: the operator's schema registry and limit caps for ABI-profile admission (absent: profile admission fails closed).
	if err := loadProfileOperatorConfig(); err != nil {
		logger.WithError(err).Fatal("FATAL: ABI operator config load failed")
	}
	// #162 V2b: the pinned module-sign authority bindings. Absent → no envelope is authenticated (fail-closed).
	if err := loadModuleSignAuthorities(pkiAssets, logger); err != nil {
		logger.WithError(err).Fatal("FATAL: module-sign authority load failed")
	}

	// M34+M36: build context for Merkle-root verification hash.
	// ToolchainDigest: sha256 of the Go runtime version string (stable, no external dep).
	// DockerImageChecksum: injected via -X main.BuilderImageDigest at build time.
	// CAFingerprint/CertChainHash: from loaded PKI trust store (Layer 2 wiring).
	bctx := merkle.BuildContext{
		SourceRef:            CommitHash,
		SourceTreeDigest:     SourceTreeHash,
		DependencyLockDigest: merkle.GoSumDigest("go.sum"),
		ToolchainDigest:      merkle.GoRuntimeDigest(),
		DockerImageChecksum:  BuilderImageDigest,
		CAFingerprint:        pkiAssets.CAFingerprint,
		CertChainHash:        pkiAssets.CertChainHash,
	}

	// Register built-in native modules first (core.test, ci.build, …).
	if err := registerNativeComponents(loadCtx, cabinetSvc, pkiAssets, bctx, artifactSigner, cfg); err != nil {
		logger.WithField("error", err).Fatal("FATAL: Failed to register native components")
	}
	logger.Info("Native components registered.")

	// Load embedded schemas and workflows.
	if err := loadEmbeddedComponents(loadCtx, cabinetSvc, embeddedFS, embeddedFS, pkiAssets, cfg.MaxWASMModuleSize, logger); err != nil {
		logger.WithField("error", err).Fatal("FATAL: Failed to load embedded components")
	}

	// The path for installed components can be made configurable later (e.g., via flags or env vars)
	// For now, it's hardcoded to /etc/cic-relay/components.d
	if err := loadInstalledComponents(loadCtx, cabinetSvc, "/etc/cic-relay/components.d", pkiAssets, cfg.MaxWASMModuleSize, logger); err != nil {
		logger.WithField("error", err).Fatal("FATAL: Failed to load installed components")
	}

	// --- Operator Initialization (optional) ---
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if op := buildOperatorIfConfigured(ctx, cabinetSvc, logger); op != nil {
		go func() {
			if err := op.Run(ctx); err != nil {
				logger.WithError(err).Warn("operator exited with error")
			}
		}()
	}

	// --- HTTP Server Initialization ---
	// logrusSink/metricSink/promSink are already declared above (wired into
	// cabinetSvc + gitOps via WithObsSinks/SetObsSinks). Reuse them here so
	// /metrics aggregates across every component, not just cmd/relay.
	if apiPrincipal, err = apiPrincipalFromEnv(); err != nil {
		logger.WithError(err).Fatal("FATAL: invalid API principal configuration")
	}
	apiToken, err := apiTokenFromEnv()
	if err != nil {
		logger.WithError(err).Fatal("FATAL: invalid API token configuration")
	}
	if apiToken == "" {
		logger.Warn("CIC_API_TOKEN is not set: /v1/schema/compile refuses every request until it is")
	}
	server := &relayServer{
		apiToken:   apiToken,
		api:        cabinetSvc,
		config:     cfg,
		logger:     logger,
		traceSink:  logrusSink,
		logSink:    logrusSink,
		metricSink: metricSink,
		promSink:   promSink,
		obsResource: obs.Resource{
			RelayID:   instanceID,
			Component: "cmd/relay",
		},
	}

	port := ":8080"
	logger.Fatal(run(port, logger, server)) // Pass logrus logger to run function
}

// productionHostSetup is the one place that decides which host modules a guest can import besides WASI:
// "git", "cic-flow" and "cic-eval". main uses it, and the host-function enumeration test runs the very same function,
// so a host module added here is seen by that test and must be classified there.
func productionHostSetup(gitOps git.GitOps, reg *cicFlowRegistry, eval *evalhost.Host) func(context.Context, wazero.Runtime) error {
	return combineHostSetups(
		makeGitHostSetupFn(gitOps, reg),
		makeCICFlowHostSetupFn(reg),
		makeCICEvalHostSetupFn(eval),
	)
}
