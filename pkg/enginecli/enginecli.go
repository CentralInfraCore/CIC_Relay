// Package enginecli is the Relay's client of the evaluator process (protocol cic-engine-eval/1, the Engine repository's
// docs/EVAL-CLI.md). The Relay is the ORCHESTRATION authority: it decides which binary runs, with what limits, on what bytes, and
// whether the answer is bound to the question. The Engine is the SEMANTIC authority: the verdict comes from it and from nowhere else.
// This package therefore does no evaluation; it only runs the process and refuses anything it cannot bind.
//
// What it enforces: the executable is pinned by the sha256 of its bytes and the bytes that were hashed are the bytes that run (they
// are copied into a write-sealed memory object, digested after sealing and executed from it, never from a path); the process gets an empty environment, no inherited descriptors and its own process
// group, which is killed on timeout; request and response are size-bounded; the response is read strictly (no unknown or repeated
// keys); the protocol number, the request digest and the verdict digest must all match what this client computed itself.
package enginecli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"centralrelay/pkg/strictjson"
)

// waitDelay is how long the client waits for the engine's pipes after it was told to stop.
const waitDelay = 2 * time.Second

// The protocol numbers of the evaluator process. Protocol 1 is the LEGACY protocol (engine-path/0, engine-elemkey/0): a client may
// speak it only when the operator says AllowLegacy, and the PoC never does. Protocol 2 is cic-path/1 with cic-elemid/1.
const (
	// ProtocolLegacy is protocol 1.
	ProtocolLegacy = 1
	// ProtocolV2 is protocol 2.
	ProtocolV2 = 2
	// PathSchemeV2 is the path grammar a protocol 2 answer must echo.
	PathSchemeV2 = "cic-path/1"
	// IdentitySchemeV2 is the element identity a protocol 2 answer must echo.
	IdentitySchemeV2 = "cic-elemid/1"
	// ProfilePoC is the numeric profile a protocol 2 answer must echo.
	ProfilePoC = "cic-poc-numeric/1"
	// VerdictSchemaVersion is the one protocol 2 verdict contract that is accepted, of a run and of a recorded answer alike
	// (evaluator 0.3.0). Evidence of an earlier contract is not accepted by this code: it is verified with the verifier of its
	// time. There is no fallback to another version.
	VerdictSchemaVersion = 4
)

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
	// CodeNotSelfContained: a self-contained executable was required and this one needs a loader or a shared library.
	CodeNotSelfContained = "ENGINE_NOT_SELF_CONTAINED"
	// CodeIdentity: the process is not the engine program the operator expects.
	CodeIdentity = "ENGINE_IDENTITY_MISMATCH"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// EngineCode is the engine's own rejection code, for CodeRejected.
	EngineCode string
	// Side is the list ("intent" or "observed") an identity refusal of protocol 2 is about.
	Side string
	// Detail is a human-readable explanation; it carries no engine-controlled data beyond a clipped message.
	Detail string
	// Response is the raw answer that was refused; nil when the process did not finish with one.
	Response []byte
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
	// Protocol is the protocol this client speaks: 1 (legacy, needs AllowLegacy) or 2. There is no default and no fallback: a
	// request that names another protocol is refused before the process starts, and an answer in another protocol is refused.
	Protocol int
	// AllowLegacy permits Protocol 1, for historical reproduction only; it must stay false for the PoC.
	AllowLegacy bool
	// Profile is the numeric profile a protocol 2 answer must echo (cic-poc-numeric/1).
	Profile string
	// RequireSelfContained refuses an executable that is not a statically linked ELF: the pin would not cover its loader and
	// libraries (evaluator contract cic-eval/engine-process@2).
	RequireSelfContained bool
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
	if cfg.Protocol != ProtocolLegacy && cfg.Protocol != ProtocolV2 {
		return nil, fail(CodeConfig, "the protocol must be named, 1 or 2: there is no default")
	}
	if cfg.Protocol == ProtocolLegacy && !cfg.AllowLegacy {
		return nil, fail(CodeConfig, "protocol 1 is the legacy protocol: it needs AllowLegacy, and the PoC does not set it")
	}
	if cfg.Protocol == ProtocolV2 && cfg.Profile != ProfilePoC {
		return nil, fail(CodeConfig, "protocol 2 needs the numeric profile %s", ProfilePoC)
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
	// Protocol is the protocol of the accepted answer (what the client was configured for).
	Protocol int
	// Response is the raw answer, exactly as the process wrote it.
	Response []byte
}

// envelope is the response document.
type envelope struct {
	Protocol      int             `json:"protocol"`
	Engine        Identity        `json:"engine"`
	RequestDigest string          `json:"request_digest"`
	Verdict       json.RawMessage `json:"verdict"`
	VerdictDigest string          `json:"verdict_digest"`
	// PathScheme, IdentityScheme and Profile are echoed by a protocol 2 answer.
	PathScheme     string `json:"path_scheme"`
	IdentityScheme string `json:"identity_scheme"`
	Profile        string `json:"profile"`
	Error          *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Side    string `json:"side"`
	} `json:"error"`
}

// envelopeShape is the exact wire shape of a response of the given protocol: protocol 2 adds the echoed schemes and the side of a
// refusal; a protocol 1 answer with those members is not accepted as protocol 1.
func envelopeShape(protocol int) *strictjson.Shape {
	keys := map[string]*strictjson.Shape{
		"protocol": nil, "request_digest": nil, "verdict": nil, "verdict_digest": nil,
		"engine": {Keys: map[string]*strictjson.Shape{"name": nil, "version": nil, "source": nil}, Required: []string{"name", "version", "source"}},
		"error":  {Keys: map[string]*strictjson.Shape{"code": nil, "message": nil}, Required: []string{"code", "message"}},
	}
	if protocol == ProtocolV2 {
		keys["path_scheme"], keys["identity_scheme"], keys["profile"] = nil, nil, nil
		keys["error"] = &strictjson.Shape{Keys: map[string]*strictjson.Shape{"code": nil, "message": nil, "side": nil}, Required: []string{"code", "message"}}
	}
	return &strictjson.Shape{Keys: keys, Required: []string{"protocol", "engine"}}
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

// stage seals the executable's bytes, checks the pin against the sealed content and makes the empty private working directory.
func (c *Client) stage() (exe *os.File, dir string, err *Error) {
	raw, rerr := os.ReadFile(c.cfg.Path)
	if rerr != nil {
		return nil, "", fail(CodeBinaryNotPinned, "cannot read the executable: %v", rerr)
	}
	f, content, serr := sealed(raw)
	if serr != nil {
		return nil, "", fail(CodeStart, "cannot seal the executable: %v", serr)
	}
	refuse := func(e *Error) (*os.File, string, *Error) {
		_ = f.Close()
		return nil, "", e
	}
	if got := digest(content); got != c.cfg.PinnedSHA256 {
		return refuse(fail(CodeBinaryNotPinned, "the executable is %s, the operator pinned %s", got, c.cfg.PinnedSHA256))
	}
	if c.cfg.RequireSelfContained {
		if cerr := selfContained(content); cerr != nil {
			return refuse(fail(CodeNotSelfContained, "%v", cerr))
		}
	}
	d, merr := os.MkdirTemp("", "cic-engine-*")
	if merr != nil {
		return refuse(fail(CodeStart, "no private directory: %v", merr))
	}
	return f, d, nil
}

// selfContained accepts only an ELF executable that names no interpreter and imports no library.
func selfContained(content []byte) error {
	f, err := elf.NewFile(bytes.NewReader(content))
	if err != nil {
		return fmt.Errorf("not an ELF executable: %w", err)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return errors.New("the executable names a program interpreter")
		}
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		return fmt.Errorf("the imported libraries cannot be read: %w", err)
	}
	if len(libs) > 0 {
		return fmt.Errorf("the executable imports %d shared libraries", len(libs))
	}
	return nil
}

// Evaluate sends one request and returns the engine's verdict if, and only if, every binding holds.
func (c *Client) Evaluate(ctx context.Context, request []byte) (*Result, error) {
	var hdr struct {
		Protocol int `json:"protocol"`
	}
	if err := json.Unmarshal(request, &hdr); err != nil || hdr.Protocol != c.cfg.Protocol {
		return nil, fail(CodeProtocol, "the request names protocol %d, this client speaks %d: refused before the engine starts", hdr.Protocol, c.cfg.Protocol)
	}
	if int64(len(request)) > c.cfg.MaxRequestBytes {
		return nil, fail(CodeRequestTooLarge, "the request is %d bytes, the limit is %d", len(request), c.cfg.MaxRequestBytes)
	}
	exe, dir, serr := c.stage()
	if serr != nil {
		return nil, serr
	}
	defer func() { _ = exe.Close(); _ = os.RemoveAll(dir) }()

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sealedPath) // #nosec G204 -- the sealed, digest-verified object, passed as descriptor 3
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = []string{}
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(request)
	ownGroup(cmd)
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
	_ = killGroup(cmd)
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
	raw := out.buf.Bytes()
	res, err := c.accept(request, raw, exit)
	if err != nil {
		var refused *Error
		if errors.As(err, &refused) {
			refused.Response = raw
		}
		return nil, err
	}
	res.Response = raw
	return res, nil
}

// accept reads the response strictly and checks every binding.
func (c *Client) accept(request, raw []byte, exit int) (*Result, error) {
	if exit != 0 && exit != 2 && exit != 3 {
		return nil, fail(CodeFailed, "the engine exited with code %d", exit)
	}
	if err := strictjson.Scan(bytes.TrimRight(raw, "\n"), envelopeShape(c.cfg.Protocol)); err != nil {
		return nil, fail(CodeMalformed, "%v", err)
	}
	// the verdict is a leaf of the envelope shape: its keys, at any depth, must be unambiguous too
	if err := strictjson.Unique(bytes.TrimRight(raw, "\n")); err != nil {
		return nil, fail(CodeMalformed, "%v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fail(CodeMalformed, "%v", err)
	}
	if env.Protocol != c.cfg.Protocol {
		return nil, fail(CodeProtocol, "the engine answered in protocol %d, this client speaks %d (no downgrade, no fallback)", env.Protocol, c.cfg.Protocol)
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
		return nil, &Error{Code: CodeRejected, EngineCode: clip(env.Error.Code), Side: clip(env.Error.Side), Detail: clip(env.Error.Message)}
	}
	if c.cfg.Protocol == ProtocolV2 {
		if env.PathScheme != PathSchemeV2 || env.IdentityScheme != IdentitySchemeV2 || env.Profile != c.cfg.Profile {
			return nil, fail(CodeProtocol, "the answer names path_scheme %q, identity_scheme %q, profile %q", env.PathScheme, env.IdentityScheme, env.Profile)
		}
		v, err := strictjson.Members(env.Verdict, "verdict_schema_version", "path_scheme")
		if err != nil || string(v["verdict_schema_version"]) != strconv.Itoa(VerdictSchemaVersion) || string(v["path_scheme"]) != `"`+PathSchemeV2+`"` {
			return nil, fail(CodeProtocol, "the verdict is not a verdict_schema_version %d document of %s", VerdictSchemaVersion, PathSchemeV2)
		}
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
	return &Result{Verdict: []byte(env.Verdict), VerdictDigest: env.VerdictDigest, RequestDigest: sent, BinaryDigest: c.cfg.PinnedSHA256, Engine: env.Engine, Protocol: env.Protocol}, nil
}

// clip bounds an engine-controlled string before it is repeated in an error.
func clip(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// AcceptResponse applies the contract's checks to the stored answer of a successful protocol 2 run, without running
// anything: for who verifies evidence. The result names no binary: the bytes do not say which one wrote them.
func AcceptResponse(request, response []byte) (*Result, error) {
	c := Client{cfg: Config{Protocol: ProtocolV2, Profile: ProfilePoC}}
	return c.accept(request, response, 0)
}
