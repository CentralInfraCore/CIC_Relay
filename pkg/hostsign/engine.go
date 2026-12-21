package hostsign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// zeroDigest stands in for the signing profile digest of a request that named an unknown profile
// (there is no profile to take a digest from; the record schema requires one).
const zeroDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Marker is a record the host writes before each of its reads: the record's form and its bytes at a position of the list.
type Marker struct {
	// Header is the form of the record.
	Header string
	// Take reads the host's position BEFORE the read is sent and hands it to Seal. The position is the state the host had when the read
	// began: a change that happens while the read is in flight is after the position, not part of it.
	Take func(ctx context.Context) (any, error)
	// Seal writes the record for the position seq it is given, from what Take read before the request went out.
	Seal func(ctx context.Context, seq int, taken any) ([]byte, error)
}

// takenKey carries what Marker.Take read before a request was sent to the record that is appended after the answer.
type takenKey struct{}

// Config is everything one Engine needs. The guest supplies none of it.
type Config struct {
	// Marker, when set, writes a sealed record of the host's own into the list immediately before the record of every allowed GET.
	Marker *Marker
	// Held says whether the operator's ledger holds an identifier as a bound object; the policy's HeldBindings apply only to such identifiers.
	Held     func(resourceID string) bool
	Policy   Policy
	Profiles []Profile
	// Keys resolves a guest-named key_ref to an authorised key of THIS module; false means
	// KEY_REF_UNAUTHORIZED. A nil Keys authorises nothing (fail-closed).
	Keys func(keyRef string) (Key, bool)
	// Egress is the module-manifest egress check (manifest ∩ policy). Nil denies everything.
	Egress func(method, host string, port int, path string) bool
	Doer   Doer
	// Now is the host clock; the request date always comes from here. Nil means time.Now.
	Now func() time.Time
	// ProfileDigest is the digest of the module's verified ABI profile / project document that is
	// recorded as profile_digest.
	ProfileDigest string
	// Realization binds what the guest may address to the operator's authenticated realization context: the request's host and
	// API base path must be the context's. nil: no realization is enforced (a library default). A non-nil Realization with an
	// empty Host is the fail-closed marker "a context is required and none is configured": every request is denied
	// (REALIZATION_REQUIRED). The guest never supplies it.
	Realization *Realization
	Log         *Log
	// Evidence is the evidence collection of the call's step, where the operator's retention puts the raw response; nil or
	// none for the step: an operation that must be retained is not sent.
	Evidence func(context.Context) (Collector, bool)
}

// Realization is the part of the realization context the host boundary enforces on every request.
type Realization struct {
	// Digest is the content digest of the realization context (for diagnostics; the records carry it elsewhere).
	Digest string
	// Host is the only host a request may address.
	Host string
	// BasePath is the API base path every request path must lie under.
	BasePath string
	// Document are the bytes of the admitted context, kept as evidence beside a retained response.
	Document []byte
	// Scope is the context's scope id (the compartment): what a query key bound to "scope" carries.
	Scope string
}

// Collector keeps one object of a step's evidence under its content address; it refuses what exceeds its limits.
type Collector interface {
	Add(object []byte) (string, error)
}

// scope is the realization context's scope, or "" with no context.
func (e *Engine) scope() string {
	if e.cfg.Realization == nil {
		return ""
	}
	return e.cfg.Realization.Scope
}

// Permits reports whether a request to the host and path lies inside the context.
func (rz *Realization) Permits(host, path string) bool { return rz.realizationDenial(host, path) == "" }

// realizationDenial returns the denial code for a request that does not fit the realization context, or "".
func (rz *Realization) realizationDenial(host, path string) string {
	if rz == nil {
		return ""
	}
	if rz.Host == "" {
		return CodeRealizationRequired
	}
	if host != rz.Host {
		return CodeRealizationMismatch
	}
	if strings.Contains(path, "..") || strings.Contains(path, "%") || strings.Contains(path, "//") {
		return CodeRealizationMismatch // a path that could climb out of, or hide, the base path is not under it
	}
	if path != rz.BasePath && !strings.HasPrefix(path, strings.TrimSuffix(rz.BasePath, "/")+"/") {
		return CodeRealizationMismatch
	}
	return ""
}

// Engine runs the fixed sign+send step order for one module. Safe for concurrent use.
type Engine struct {
	cfg      Config
	policyD  string
	profiles map[string]Profile
}

// NewEngine validates the configuration (fail-closed) and returns an Engine.
func NewEngine(cfg Config) (*Engine, error) {
	if err := cfg.Policy.Validate(); err != nil {
		return nil, err
	}
	if cfg.Doer == nil {
		return nil, errors.New("hostsign: no HTTP doer")
	}
	if !sha256Re.MatchString(cfg.ProfileDigest) {
		return nil, errors.New("hostsign: profile digest must be sha256:<hex>")
	}
	if cfg.Log == nil {
		cfg.Log = NewLog()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	e := &Engine{cfg: cfg, policyD: cfg.Policy.Digest(), profiles: map[string]Profile{}}
	for _, p := range cfg.Profiles {
		if _, err := effectiveLimits(cfg.Policy.Limits, p.Limits()); err != nil {
			return nil, fmt.Errorf("profile %s: %w", p.ID(), err)
		}
		e.profiles[p.ID()] = p
	}
	// A redirect must never be followed: the egress check only saw the first URL.
	if c, ok := cfg.Doer.(*http.Client); ok {
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		e.cfg.Doer = &cc
	}
	return e, nil
}

// logFor is the log a record of this call goes to: the scope's log when the caller put one into ctx (WithLog), else the
// engine's own. The scope is how a step's interactions are kept apart: its list starts at seq 0 and its digest is the
// step's host_interactions reference (O-1 INT-08).
func (e *Engine) logFor(ctx context.Context) *Log {
	if l, ok := ctx.Value(logScopeKey{}).(*Log); ok && l != nil {
		return l
	}
	return e.cfg.Log
}

// Log returns the interaction log of this engine.
func (e *Engine) Log() *Log { return e.cfg.Log }

// wireBody is a type of the cic-flow.send host capability.
type wireBody struct {
	Base64 string `json:"base64"`
}

// wireRequest is a type of the cic-flow.send host capability.
type wireRequest struct {
	V              int    `json:"v"`
	SigningProfile string `json:"signing_profile"`
	KeyRef         string `json:"key_ref"`
	Request        struct {
		Method  string            `json:"method"`
		Host    string            `json:"host"`
		Path    string            `json:"path"`
		Query   map[string]string `json:"query"`
		Headers map[string]string `json:"headers"`
		Body    *wireBody         `json:"body"`
	} `json:"request"`
	Intent  *RecordIntent `json:"intent"`
	TraceID string        `json:"trace_id"`
}

// Fault is a denial or failure entry of a response.
type Fault struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// HTTPResult is the allowed part of the upstream response a guest sees.
type HTTPResult struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
	BodySHA256 string            `json:"body_sha256"`
}

// Response is the guest-visible answer (wire: sign-send-response.schema.json). It has no field
// that could carry a signature or an Authorization header.
type Response struct {
	V                 int         `json:"v"`
	Outcome           string      `json:"outcome"` // completed | denied | failed
	InteractionID     string      `json:"interaction_id"`
	InteractionDigest string      `json:"interaction_digest"`
	Denial            *Fault      `json:"denial,omitempty"`
	Failure           *Fault      `json:"failure,omitempty"`
	HTTP              *HTTPResult `json:"http,omitempty"`
}

// InvalidResponse is the answer to a request that is not a well-formed v1 request.
type InvalidResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

var (
	// profileRe is a package-level table or pattern of the cic-flow.send host capability.
	profileRe = regexp.MustCompile(`^[a-z][a-z0-9-]*:[a-z0-9-]+:[a-z0-9-]+@[0-9]+$`)
	// keyRefRe is a package-level table or pattern of the cic-flow.send host capability.
	keyRefRe = regexp.MustCompile(`^[a-z]+/[a-z0-9-]+$`)
	// hostRe is a package-level table or pattern of the cic-flow.send host capability.
	hostRe = regexp.MustCompile(`^[a-z0-9.-]+$`)
	// pathRe is a package-level table or pattern of the cic-flow.send host capability.
	pathRe = regexp.MustCompile(`^/[^?#\s]*$`)
	// headerRe is a package-level table or pattern of the cic-flow.send host capability.
	headerRe = regexp.MustCompile(`^[a-z0-9-]+$`)
	// tokenRe is a package-level table or pattern of the cic-flow.send host capability.
	tokenRe = regexp.MustCompile(`^[\x21-\x7e]+$`)
	// hdrValueRe is a package-level table or pattern of the cic-flow.send host capability.
	hdrValueRe = regexp.MustCompile(`^[\x20-\x7e]*$`)
)

// sha is a helper of the cic-flow.send host capability.
func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// invalid is a helper of the cic-flow.send host capability.
func invalid(msg string) []byte {
	b, _ := json.Marshal(InvalidResponse{Error: msg, Code: CodeRequestInvalid})
	return b
}

// parse decodes and structurally validates the request (schema step); the forbidden-header check
// is separate so that it can be recorded as a denial.
func parse(raw []byte) (*wireRequest, []byte, error) {
	var w wireRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return nil, nil, fmt.Errorf("bad request JSON: %v", err)
	}
	if dec.More() {
		return nil, nil, errors.New("bad request JSON: trailing data")
	}
	r := w.Request
	// The rules are checked in this order; the first violated one is reported.
	if w.V != 1 {
		return nil, nil, errors.New("v must be 1")
	}
	if !profileRe.MatchString(w.SigningProfile) {
		return nil, nil, errors.New("signing_profile malformed")
	}
	if !keyRefRe.MatchString(w.KeyRef) {
		return nil, nil, errors.New("key_ref malformed")
	}
	if !validMethods[r.Method] {
		return nil, nil, errors.New("request.method malformed")
	}
	if !hostRe.MatchString(r.Host) {
		return nil, nil, errors.New("request.host malformed")
	}
	if !pathRe.MatchString(r.Path) {
		return nil, nil, errors.New("request.path malformed (no query in path)")
	}
	if w.Intent == nil {
		return nil, nil, errors.New("intent is required")
	}
	if !tokenRe.MatchString(w.Intent.Operation) || !tokenRe.MatchString(w.Intent.ResourceID) {
		return nil, nil, errors.New("intent.operation/resource_id malformed")
	}
	if !sha256Re.MatchString(w.Intent.BindingDigest) {
		return nil, nil, errors.New("intent.binding_digest is required and must be sha256:<hex>")
	}
	if (w.Intent.ApprovalDigest == nil) != (w.Intent.DecisionDigest == nil) {
		return nil, nil, errors.New("intent.approval_digest and intent.decision_digest go together")
	}
	for _, d := range []*string{w.Intent.ApprovalDigest, w.Intent.DecisionDigest} {
		if d != nil && !sha256Re.MatchString(*d) {
			return nil, nil, errors.New("intent.approval_digest and intent.decision_digest must be sha256:<hex>")
		}
	}
	if len(w.TraceID) > 128 {
		return nil, nil, errors.New("trace_id too long")
	}
	for k, v := range r.Headers {
		if !headerRe.MatchString(strings.ToLower(k)) || !hdrValueRe.MatchString(v) {
			return nil, nil, fmt.Errorf("header %q malformed", k)
		}
	}
	var body []byte
	if r.Body != nil {
		b, err := base64.StdEncoding.DecodeString(r.Body.Base64)
		if err != nil {
			return nil, nil, errors.New("body.base64 not valid base64")
		}
		body = b
	}
	return &w, body, nil
}

// Handle runs one sign+send call in the enforced order and returns the JSON the guest receives:
//
//	schema → step authority → forbidden headers → body size → profile → key_ref → target policy (SS-03) →
//	egress → profile canonicalisation → signature → controlled HTTP → interaction record → response
//
// Nothing is signed or sent before the policy steps have passed. Every well-formed request,
// refused or not, gets exactly one interaction record.
func (e *Engine) Handle(ctx context.Context, raw []byte) []byte {
	var reached bool
	return e.handle(ctx, raw, &reached)
}

// HandleWithPhase is Handle that also says whether the request was handed to the transport. The second result is false exactly
// when every step that decided the answer ran before the transport's Do was called: a refusal at any earlier step, whatever its
// code. It is the engine's own statement about its own control flow, so it holds for a code that is used both before and after
// the transport (EGRESS_BLOCKED is); the code of an answer alone does not say it. A caller that treats a refusal as proof that
// nothing was sent must use this and not the code.
func (e *Engine) HandleWithPhase(ctx context.Context, raw []byte) (out []byte, reachedTransport bool) {
	out = e.handle(ctx, raw, &reachedTransport)
	return out, reachedTransport
}

// handle is the body of Handle; *reached is set to true at the moment the request is handed to the transport.
func (e *Engine) handle(ctx context.Context, raw []byte, reached *bool) []byte {
	if len(raw) > 2*e.cfg.Policy.Limits.MaxRequestBytes+(64<<10) {
		return invalid("request too large")
	}
	w, body, err := parse(raw)
	if err != nil {
		return invalid(err.Error())
	}
	rq := w.Request
	method := strings.ToUpper(rq.Method)

	prof := e.profiles[w.SigningProfile]
	sigDigest := zeroDigest
	if prof != nil {
		sigDigest = prof.Digest()
	}
	rec := Record{
		Method: method, Host: rq.Host, PathSHA256: sha([]byte(rq.Path)),
		PolicyDigest: e.policyD, ProfileDigest: e.cfg.ProfileDigest, SigningProfileDigest: sigDigest,
		Intent: *w.Intent,
	}
	if rq.Body != nil {
		d := sha(body)
		rec.RequestBodySHA256 = &d
	}
	if v := e.cfg.Policy.RecordVersion; v == RecordFormQuery || v == RecordFormHeaders {
		qd := sha([]byte(CanonicalQuery(rq.Query)))
		rec.RecordVersion, rec.QuerySHA256 = v, &qd
		if v == RecordFormHeaders { // until a response is observed, nothing can be said of its headers
			hd := headersDigest(ResponseHeadersDocument(e.cfg.Policy.RecordResponseHeaders, nil, false, nil))
			rec.ResponseHeadersSHA256 = &hd
		}
	}
	deny := func(code, detail string) []byte {
		rec.Decision = "denied"
		rec.Code = &code
		return e.finish(ctx, rec, func(r Response) Response {
			r.Outcome, r.Denial = "denied", &Fault{Code: code, Detail: detail}
			return r
		})
	}
	fail := func(code, detail string, status *int) []byte {
		rec.Decision = "failed"
		rec.Code = &code
		rec.Status = status
		return e.finish(ctx, rec, func(r Response) Response {
			r.Outcome, r.Failure = "failed", &Fault{Code: code, Detail: detail}
			return r
		})
	}

	// 1a. the authority of the step the call belongs to: no request without one, none outside its operation and effect.
	if reads := e.cfg.Policy.Operations[w.Intent.Operation].ReadsFor; reads != "" {
		if code, detail := companionDenial(StepAuthorityFrom(ctx), reads, method, rq.Body != nil, rq.Headers); code != "" {
			return deny(code, detail)
		}
	} else if code, detail := stepDenial(StepAuthorityFrom(ctx), w.Intent.Operation, method, rq.Body != nil, rq.Headers); code != "" {
		return deny(code, detail)
	}
	// 1b. forbidden request headers: refused, nothing signed.
	for k := range rq.Headers {
		if contains(ForbiddenRequestHeaders, strings.ToLower(k)) {
			return deny(CodeHeaderForbidden, "header "+strings.ToLower(k)+" is set by the host")
		}
	}
	// 1c. body size against the operator cap (a profile may only narrow it).
	var lim Limits
	if prof != nil {
		lim, err = effectiveLimits(e.cfg.Policy.Limits, prof.Limits())
		if err != nil {
			return fail(CodeSignerError, err.Error(), nil)
		}
	} else {
		lim = e.cfg.Policy.Limits
	}
	if len(body) > lim.MaxRequestBytes {
		return deny(CodeBodyTooLarge, "request body exceeds the limit")
	}
	if prof == nil {
		return deny(CodeProfileUnknown, "")
	}
	key, ok := Key{}, false
	if e.cfg.Keys != nil {
		key, ok = e.cfg.Keys(w.KeyRef)
	}
	if !ok || key.Signer == nil {
		return deny(CodeKeyRefUnauthorized, "")
	}
	// 1d. the realization context: the guest may address only the host and API base path of the operator's authenticated
	// context, whatever the policy would otherwise allow. Before any signing.
	if code := e.cfg.Realization.realizationDenial(rq.Host, rq.Path); code != "" {
		return deny(code, "the request is outside the realization context")
	}
	// 2. policy: operation, host, method, resource, binding digest, path (SS-03). Before any signing.
	ti := TargetIntent{Operation: w.Intent.Operation, ResourceID: w.Intent.ResourceID, BindingDigest: w.Intent.BindingDigest}
	if code := e.cfg.Policy.withHeld(ti.ResourceID, e.cfg.Held).ValidateTargetIn(e.scope(), ti, method, rq.Host, rq.Path, rq.Query); code != "" {
		return deny(code, "")
	}
	// 2-related. a related read names an identifier of its own path: the host admits only the one it derived in this step, for this object
	// and scope, from a single-page answer of the list read the policy names; nothing the guest or another step supplied.
	if op := e.cfg.Policy.Operations[w.Intent.Operation]; op.RelatedFrom != "" {
		id, _ := op.relatedID(rq.Path)
		if l, scoped := LogFrom(ctx); !scoped || !l.relatedHeld(w.Intent.Operation, w.Intent.ResourceID, id) {
			return deny(CodePolicyTarget, "the identifier was not derived by the host in this step")
		}
	}
	// 2a. the write link: under a policy that records it a write names its Approval and Decision and a read names none; under
	// any other policy nothing is recorded, so a link is refused rather than silently dropped.
	linked := w.Intent.ApprovalDigest != nil
	if linked != (e.cfg.Policy.RecordWriteLink && method != "GET") {
		return deny(CodeWriteLinkRequired, "the write link of the request does not match what the pinned policy records")
	}
	// 2b. the module manifest egress (manifest ∩ policy).
	if e.cfg.Egress == nil || !e.cfg.Egress(method, rq.Host, 443, rq.Path) {
		return deny(CodeEgressBlocked, "not permitted by the module manifest")
	}
	// 2c. the operator's retention: the evidence is collected before anything leaves, or nothing leaves.
	var bag Collector
	if e.cfg.Policy.Operations[w.Intent.Operation].RetainResponse {
		if bag, err = e.retention(ctx); err != nil {
			return deny(CodeEvidenceUnavailable, "the response could not be kept as evidence")
		}
	}
	// 3. the signing profile builds the canonical string; the date is the host's.
	now := e.cfg.Now().UTC()
	date := now.Format(http.TimeFormat)
	guestHeaders := map[string]string{}
	for k, v := range rq.Headers {
		guestHeaders[strings.ToLower(k)] = v
	}
	pr := PrepRequest{Method: method, Host: rq.Host, Path: rq.Path, Query: rq.Query, Headers: guestHeaders, Body: body}
	prep, err := prof.Prepare(pr, date)
	if err != nil {
		return fail(CodeSignerError, "profile: "+err.Error(), nil)
	}
	// 4. Vault signature (the key never leaves its backend).
	sig, err := key.Signer.Sign(ctx, prep.StringToSign)
	if err != nil {
		return fail(CodeSignerError, "signer failed", nil)
	}
	// the member is written only once a signature exists: a failed profile or Vault call leaves none
	if e.cfg.Policy.RecordSignedAt {
		signed := now.Format(time.RFC3339)
		rec.SignedAt = &signed
	}
	// 5. controlled HTTP.
	cctx, cancel := context.WithTimeout(ctx, time.Duration(lim.TimeoutMS)*time.Millisecond)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(cctx, method, "https://"+rq.Host+pr.Target(), bytes.NewReader(body))
	if err != nil {
		return fail(CodeTransportError, "request could not be built", nil)
	}
	if e.cfg.Policy.ObservationOnly && httpReq.Method != http.MethodGet && httpReq.Method != http.MethodHead {
		return deny(CodePolicyMethod, "observation profile")
	}
	httpReq.Host = rq.Host
	for k, v := range guestHeaders {
		httpReq.Header.Set(k, v)
	}
	for k, v := range prep.Headers {
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("authorization", prep.Authorize(key.KeyID, sig))
	if m := e.cfg.Marker; m != nil && httpReq.Method == http.MethodGet {
		// the position is read before the request leaves, not after the answer: see Marker.Take
		taken, terr := m.Take(ctx)
		if terr != nil {
			return invalid("the position of the host's ledger could not be read")
		}
		ctx = context.WithValue(ctx, takenKey{}, taken)
	}
	*reached = true
	resp, err := e.cfg.Doer.Do(httpReq)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return fail(CodeTimeout, "request timed out", nil)
		case errors.Is(err, ErrEgressBlockedAddr), strings.Contains(err.Error(), ErrEgressBlockedAddr.Error()):
			return deny(CodeEgressBlocked, "destination address is blocked")
		}
		return fail(CodeTransportError, "transport error", nil)
	}
	defer func() { _ = resp.Body.Close() }()
	status := resp.StatusCode
	if resp.ContentLength > int64(lim.MaxResponseBytes) {
		return fail(CodeResponseTooLarge, "response exceeds the limit", &status)
	}
	rb, err := io.ReadAll(io.LimitReader(resp.Body, int64(lim.MaxResponseBytes)+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fail(CodeTimeout, "request timed out", &status)
		}
		return fail(CodeTransportError, "response could not be read", &status)
	}
	if len(rb) > lim.MaxResponseBytes {
		return fail(CodeResponseTooLarge, "response exceeds the limit", &status)
	}
	if bag != nil {
		if _, err := bag.Add(rb); err != nil {
			return fail(CodeEvidenceNotKept, "the response could not be kept as evidence", &status)
		}
	}
	// 6+7. record, then the response: only allowlisted headers, never a signature or Authorization.
	rd := sha(rb)
	if e.cfg.Policy.RecordVersion == RecordFormHeaders { // the response was read to its end: its headers are observed
		doc := ResponseHeadersDocument(e.cfg.Policy.RecordResponseHeaders, resp.Header, true, &rd)
		hd := headersDigest(doc)
		if bag != nil {
			if _, err := bag.Add(doc); err != nil {
				return fail(CodeEvidenceNotKept, "the response headers could not be kept as evidence", &status)
			}
		}
		rec.ResponseHeadersSHA256 = &hd // only once the headers are kept: a failure keeps the "nothing observed" digest
	}
	rec.Decision, rec.Status, rec.ResponseBodySHA256 = "allowed", &status, &rd
	if l, scoped := LogFrom(ctx); scoped { // a step's own log only: an identifier is never carried from one step to another
		e.rememberRelated(l, w.Intent.Operation, w.Intent.ResourceID, status, resp.Header, rb)
	}
	hdrs := map[string]string{}
	for k := range resp.Header {
		lk := strings.ToLower(k)
		if contains(e.cfg.Policy.ResponseHeaderAllowlist, lk) && !contains(ForbiddenResponseHeaders, lk) {
			hdrs[lk] = resp.Header.Get(k)
		}
	}
	return e.finish(ctx, rec, func(r Response) Response {
		r.Outcome = "completed"
		r.HTTP = &HTTPResult{Status: status, Headers: hdrs, BodyBase64: base64.StdEncoding.EncodeToString(rb), BodySHA256: rd}
		return r
	})
}

// retention is the step's evidence collection with the policy and the realization context already in it: the two documents a
// verifier needs beside a retained response. Without a collection or without the context's bytes there is no retention.
func (e *Engine) retention(ctx context.Context) (Collector, error) {
	if e.cfg.Evidence == nil {
		return nil, errors.New("the host collects no evidence")
	}
	bag, ok := e.cfg.Evidence(ctx)
	if !ok {
		return nil, errors.New("the step collects no evidence")
	}
	if e.cfg.Realization == nil || len(e.cfg.Realization.Document) == 0 {
		return nil, errors.New("no realization context document")
	}
	for _, b := range [][]byte{e.cfg.Policy.Bytes(), e.cfg.Realization.Document} {
		if _, err := bag.Add(b); err != nil {
			return nil, err
		}
	}
	return bag, nil
}

// finish appends the record and marshals the response that references it.
func (e *Engine) finish(ctx context.Context, rec Record, fill func(Response) Response) []byte {
	if m := e.cfg.Marker; m != nil && rec.Decision == "allowed" && rec.Method == "GET" {
		// the host's own position at this read, in the list immediately before the record of the read: the order is the list's
		taken := ctx.Value(takenKey{})
		if err := e.logFor(ctx).AppendSealed(m.Header, func(seq int) ([]byte, error) { return m.Seal(ctx, seq, taken) }); err != nil {
			return invalid("the position of the host's ledger could not be recorded")
		}
	}
	r, digest, err := e.logFor(ctx).Append(rec)
	if err != nil {
		return invalid("interaction could not be recorded")
	}
	out := fill(Response{V: 1, InteractionID: r.InteractionID, InteractionDigest: digest})
	b, _ := json.Marshal(out)
	return b
}

// ErrEgressBlockedAddr is the error a Doer returns when a connection would reach a blocked address
// range; cmd/relay wraps its egress client's error to match (errors.Is or the message).
var ErrEgressBlockedAddr = errors.New("egress: destination address is blocked (private, loopback, link-local, unspecified or broadcast)")
