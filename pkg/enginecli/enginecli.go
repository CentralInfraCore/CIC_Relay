// Package enginecli is the Relay's client of the evaluator process (protocol cic-engine-eval/1, the Engine repository's
// docs/EVAL-CLI.md). The Relay is the ORCHESTRATION authority: it decides which binary runs, with what limits, on what bytes, and
// whether the answer is bound to the question. The Engine is the SEMANTIC authority: the verdict comes from it and from nowhere else.
// This package therefore does no evaluation; it only runs the process and refuses anything it cannot bind.
//
// What it enforces: the executable is pinned by the sha256 of its bytes and the bytes that were hashed are the bytes that run (the
// verified copy is executed, not the path); the process gets an empty environment, no inherited descriptors and its own process
// group, which is killed on timeout; request and response are size-bounded; the response is read strictly (no unknown or repeated
// keys); the protocol number, the request digest and the verdict digest must all match what this client computed itself.
package enginecli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"centralrelay/pkg/strictjson"
)

// waitDelay is how long the client waits for the engine's pipes after it was told to stop.
const waitDelay = 2 * time.Second

// Protocol is the protocol number this client speaks.
const Protocol = 1

// Codes of every refusal, stable for callers and for the audit trail.
const (
	// CodeConfig: the client is not configured safely (no pin, no limits).
	CodeConfig = "ENGINE_CONFIG_INVALID"
	// CodeBinaryNotPinned: the executable's bytes are not the pinned ones, or cannot be read.
	CodeBinaryNotPinned = "ENGINE_BINARY_NOT_PINNED"
	// CodeRequestTooLarge: the request exceeds the configured limit.
	CodeRequestTooLarge = "ENGINE_REQUEST_TOO_LARGE"
	// CodeTimeout: the process did not finish in time and was killed.
	CodeTimeout = "ENGINE_TIMEOUT"
	// CodeResponseTooLarge: the process wrote more than the limit and was killed.
	CodeResponseTooLarge = "ENGINE_RESPONSE_TOO_LARGE"
	// CodeStart: the process could not be started.
	CodeStart = "ENGINE_START_FAILED"
	// CodeFailed: the process crashed, was killed by a signal or exited with an unknown code.
	CodeFailed = "ENGINE_FAILED"
	// CodeProtocol: the process speaks another protocol, or exited 2.
	CodeProtocol = "ENGINE_PROTOCOL_MISMATCH"
	// CodeRejected: the process understood and rejected the request (exit 3); Error.EngineCode carries its code.
	CodeRejected = "ENGINE_REJECTED_REQUEST"
	// CodeMalformed: the response is not the documented document.
	CodeMalformed = "ENGINE_RESPONSE_MALFORMED"
	// CodeDigestMismatch: the response is not bound to the request sent, or its verdict digest does not cover its verdict.
	CodeDigestMismatch = "ENGINE_DIGEST_MISMATCH"
	// CodeIdentity: the process is not the engine program the operator expects.
	CodeIdentity = "ENGINE_IDENTITY_MISMATCH"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// EngineCode is the engine's own rejection code, for CodeRejected.
	EngineCode string
	// Detail is a human-readable explanation; it carries no engine-controlled data beyond a clipped message.
	Detail string
}

// Error renders the refusal.
func (e *Error) Error() string {
	if e.EngineCode != "" {
		return e.Code + " (" + e.EngineCode + "): " + e.Detail
	}
	return e.Code + ": " + e.Detail
}

// fail builds a refusal with its code and a formatted detail.
func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Config is everything the operator decides; nothing is read from the engine or the environment.
type Config struct {
	// Path is the executable to run.
	Path string
	// PinnedSHA256 is "sha256:<hex>" of the executable's bytes; required.
	PinnedSHA256 string
	// ExpectedName is the engine program name the response must carry; "" disables the check.
	ExpectedName string
	// Timeout bounds the whole run; required.
	Timeout time.Duration
	// MaxRequestBytes and MaxResponseBytes bound the two directions; both required.
	MaxRequestBytes, MaxResponseBytes int64
}

// Client runs the evaluator.
type Client struct{ cfg Config }

// New validates the configuration: an unpinned, unbounded or untimed engine is a configuration error, not a default.
func New(cfg Config) (*Client, error) {
	if cfg.Path == "" {
		return nil, fail(CodeConfig, "no executable path")
	}
	if len(cfg.PinnedSHA256) != len("sha256:")+64 || cfg.PinnedSHA256[:7] != "sha256:" {
		return nil, fail(CodeConfig, "the executable must be pinned as sha256:<64 hex>")
	}
	if cfg.Timeout <= 0 {
		return nil, fail(CodeConfig, "a timeout is required")
	}
	if cfg.MaxRequestBytes <= 0 || cfg.MaxResponseBytes <= 0 {
		return nil, fail(CodeConfig, "request and response limits are required")
	}
	return &Client{cfg: cfg}, nil
}

// Identity is what the engine says about itself; it is informational, the pin is the identity.
type Identity struct {
	// Name is the program name.
	Name string `json:"name"`
	// Version is the adapter version.
	Version string `json:"version"`
	// Source is the VCS revision the binary was built from.
	Source string `json:"source"`
}

// Result is an accepted evaluation.
type Result struct {
	// Verdict is the engine's canonical verdict bytes, exactly as delivered.
	Verdict []byte
	// VerdictDigest is the sha256:<hex> of Verdict, computed here.
	VerdictDigest string
	// RequestDigest is the sha256:<hex> of the request this client sent, computed here.
	RequestDigest string
	// BinaryDigest is the digest of the executable that ran (the pin).
	BinaryDigest string
	// Engine is the identity the process reported.
	Engine Identity
}

// envelope is the response document.
type envelope struct {
	Protocol      int             `json:"protocol"`
	Engine        Identity        `json:"engine"`
	RequestDigest string          `json:"request_digest"`
	Verdict       json.RawMessage `json:"verdict"`
	VerdictDigest string          `json:"verdict_digest"`
	Error         *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// envelopeShape is the exact wire shape of the response.
var envelopeShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"protocol": nil, "request_digest": nil, "verdict": nil, "verdict_digest": nil,
		"engine": {Keys: map[string]*strictjson.Shape{"name": nil, "version": nil, "source": nil}, Required: []string{"name", "version", "source"}},
		"error":  {Keys: map[string]*strictjson.Shape{"code": nil, "message": nil}, Required: []string{"code", "message"}},
	},
	Required: []string{"protocol", "engine"},
}

// digest is the sha256:<hex> of bytes.
func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// limitedBuffer collects at most max bytes and records whether more was offered.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int64
	exceeded bool
	onExceed func()
}

// Write stores what fits and, on the first overflow, asks for the process to be stopped.
func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := l.max - int64(l.buf.Len())
	if int64(len(p)) > room {
		if !l.exceeded {
			l.exceeded = true
			l.onExceed()
		}
		l.buf.Write(p[:room]) // room is never negative: the buffer never holds more than max
		return len(p), nil    // swallow: the process is being killed, a write error would only change its exit code
	}
	return l.buf.Write(p)
}

// stage copies the verified bytes of the executable into a private directory and returns the copy's path.
func (c *Client) stage() (path, dir string, err *Error) {
	raw, rerr := os.ReadFile(c.cfg.Path)
	if rerr != nil {
		return "", "", fail(CodeBinaryNotPinned, "cannot read the executable: %v", rerr)
	}
	if got := digest(raw); got != c.cfg.PinnedSHA256 {
		return "", "", fail(CodeBinaryNotPinned, "the executable is %s, the operator pinned %s", got, c.cfg.PinnedSHA256)
	}
	d, merr := os.MkdirTemp("", "cic-engine-*")
	if merr != nil {
		return "", "", fail(CodeStart, "no private directory: %v", merr)
	}
	p := filepath.Join(d, "engine")
	if werr := os.WriteFile(p, raw, 0o500); werr != nil { // #nosec G306 -- executable copy in a private directory
		_ = os.RemoveAll(d)
		return "", "", fail(CodeStart, "cannot stage the executable: %v", werr)
	}
	return p, d, nil
}

// Evaluate sends one request and returns the engine's verdict if, and only if, every binding holds.
func (c *Client) Evaluate(ctx context.Context, request []byte) (*Result, error) {
	if int64(len(request)) > c.cfg.MaxRequestBytes {
		return nil, fail(CodeRequestTooLarge, "the request is %d bytes, the limit is %d", len(request), c.cfg.MaxRequestBytes)
	}
	path, dir, serr := c.stage()
	if serr != nil {
		return nil, serr
	}
	defer func() { _ = os.RemoveAll(dir) }()

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path) // #nosec G204 -- the path is the staged, digest-verified copy
	cmd.Env = []string{}
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(request)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = waitDelay
	out := &limitedBuffer{max: c.cfg.MaxResponseBytes}
	out.onExceed = func() { cancel() }
	cmd.Stdout = out
	cmd.Stderr = &limitedBuffer{max: 4096, onExceed: func() {}}

	if err := cmd.Start(); err != nil {
		return nil, fail(CodeStart, "%v", err)
	}
	werr := cmd.Wait()
	// a leftover child of the engine must not survive it
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if out.exceeded {
		return nil, fail(CodeResponseTooLarge, "the engine wrote more than %d bytes", c.cfg.MaxResponseBytes)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fail(CodeTimeout, "the engine did not finish within %s", c.cfg.Timeout)
	}
	exit := 0
	if werr != nil {
		var ee *exec.ExitError
		if !errors.As(werr, &ee) {
			return nil, fail(CodeFailed, "the engine did not exit normally: %v", werr)
		}
		exit = ee.ExitCode()
	}
	return c.accept(request, out.buf.Bytes(), exit)
}

// accept reads the response strictly and checks every binding.
func (c *Client) accept(request, raw []byte, exit int) (*Result, error) {
	if exit != 0 && exit != 2 && exit != 3 {
		return nil, fail(CodeFailed, "the engine exited with code %d", exit)
	}
	if err := strictjson.Scan(bytes.TrimRight(raw, "\n"), envelopeShape); err != nil {
		return nil, fail(CodeMalformed, "%v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fail(CodeMalformed, "%v", err)
	}
	if env.Protocol != Protocol {
		return nil, fail(CodeProtocol, "the engine speaks protocol %d, this client speaks %d", env.Protocol, Protocol)
	}
	if exit == 2 {
		return nil, fail(CodeProtocol, "the engine exited with the usage/protocol code")
	}
	if c.cfg.ExpectedName != "" && env.Engine.Name != c.cfg.ExpectedName {
		return nil, fail(CodeIdentity, "the engine calls itself %q, expected %q", env.Engine.Name, c.cfg.ExpectedName)
	}
	if exit == 3 {
		if env.Error == nil {
			return nil, fail(CodeMalformed, "exit code 3 without an error")
		}
		return nil, &Error{Code: CodeRejected, EngineCode: clip(env.Error.Code), Detail: clip(env.Error.Message)}
	}
	sent := digest(request)
	if env.Error != nil || env.Verdict == nil {
		return nil, fail(CodeMalformed, "exit code 0 without a verdict, or with an error")
	}
	if env.RequestDigest != sent {
		return nil, fail(CodeDigestMismatch, "the answer is bound to %s, the request sent is %s", env.RequestDigest, sent)
	}
	if env.VerdictDigest != digest(env.Verdict) {
		return nil, fail(CodeDigestMismatch, "the verdict digest does not cover the verdict delivered")
	}
	return &Result{Verdict: []byte(env.Verdict), VerdictDigest: env.VerdictDigest, RequestDigest: sent, BinaryDigest: c.cfg.PinnedSHA256, Engine: env.Engine}, nil
}

// clip bounds an engine-controlled string before it is repeated in an error.
func clip(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
