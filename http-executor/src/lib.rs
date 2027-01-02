//! Live async HTTP adapter behind the [`executor`] port (feature-008; roadmap
//! M43/M44 seeds).
//!
//! Mirrors how `vault-adapter` sits behind `connections`: the sync [`Executor`]
//! *contract* in the `executor` core declares *what* an actuation is; this crate
//! performs it *how* — over the network with `reqwest`, under a minimal egress
//! policy and hard limits. The opened credential (a [`secrecy::SecretString`], as
//! `module::open` yields) is applied as a Bearer `Authorization` header and is
//! never logged.
//!
//! [`HttpExecutor::execute`] is the **live async counterpart** of the sync
//! [`Executor::execute`] contract: a *reached* endpoint yields
//! `Ok(`[`ExecOutcome`]`)` for any status; an [`ExecuteError`] means the target
//! was malformed, the egress policy refused it, a limit was exceeded, or the
//! endpoint was never reached.
//!
//! Security posture (see `features/feature-008/http-executor-hardening.md`):
//! request/connect timeouts, a response-body size cap, ambient proxy env ignored
//! (`no_proxy`), and an SSRF guard denying private/link-local/loopback ranges —
//! both for IP-literal targets (at policy time) and for resolved hostnames (via a
//! custom [`reqwest::dns::Resolve`] on the connect path).
//!
//! [`Executor`]: executor::Executor
//! [`Executor::execute`]: executor::Executor::execute

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use executor::{ExecOutcome, ExecRequest, ExecuteError, Method};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};

/// Hard limits applied to every actuation (roadmap M44 seed).
#[derive(Debug, Clone)]
pub struct Limits {
    /// Total time budget for a request, end to end.
    pub request_timeout: Duration,
    /// Time budget for establishing the connection.
    pub connect_timeout: Duration,
    /// Maximum response-body size read into memory; a larger body is refused with
    /// [`ExecuteError::LimitExceeded`] rather than read.
    pub max_response_bytes: usize,
    /// Maximum request-body size accepted; a larger body is refused with
    /// [`ExecuteError::LimitExceeded`] before any network call.
    pub max_request_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_response_bytes: 1 << 20, // 1 MiB
            max_request_bytes: 1 << 20,  // 1 MiB
        }
    }
}

/// A minimal egress policy (roadmap M43 seed): allow only an explicit set of
/// hosts, and — in production shape — only over `https`, with private/loopback/
/// link-local IP ranges denied.
///
/// Host matching is exact and case-insensitive; a trailing dot is normalized
/// away. Wildcards are not supported (a deliberate M43 invariant). An IP literal
/// is reachable only if named explicitly in the allowlist **and** outside the
/// blocked ranges (unless [`insecure_allowing`](Self::insecure_allowing) permits
/// private IPs for loopback testing).
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    allowed_hosts: BTreeSet<String>,
    allowed_methods: BTreeSet<Method>,
    require_https: bool,
    allow_private_ips: bool,
}

/// Every request method — the permissive default method set.
fn all_methods() -> BTreeSet<Method> {
    [Method::Get, Method::Post, Method::Put, Method::Delete]
        .into_iter()
        .collect()
}

impl EgressPolicy {
    /// Allows exactly `hosts` (exact, lowercase match) over **https only**, with
    /// private/loopback/link-local IP ranges denied. All methods are permitted
    /// until narrowed with [`with_allowed_methods`](Self::with_allowed_methods).
    /// This is the production shape.
    #[must_use]
    pub fn allowing(hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_hosts: hosts
                .into_iter()
                .map(|h| normalize_host(&h.into()))
                .collect(),
            allowed_methods: all_methods(),
            require_https: true,
            allow_private_ips: false,
        }
    }

    /// Like [`allowing`](Self::allowing) but also permits plain `http` **and**
    /// private/loopback IP ranges — intended for loopback/testing against a local
    /// mock server, never for production egress.
    #[must_use]
    pub fn insecure_allowing(hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            require_https: false,
            allow_private_ips: true,
            ..Self::allowing(hosts)
        }
    }

    /// Narrows the permitted request methods to exactly `methods` (an M43 method
    /// allowlist). A request whose method is not listed is `Denied`.
    #[must_use]
    pub fn with_allowed_methods(mut self, methods: impl IntoIterator<Item = Method>) -> Self {
        self.allowed_methods = methods.into_iter().collect();
        self
    }

    /// Validates `target`, returning the parsed URL or the reason it is refused.
    fn check(&self, target: &str) -> Result<url::Url, ExecuteError> {
        if target.is_empty() {
            return Err(ExecuteError::InvalidRequest("empty target".to_owned()));
        }
        let url = url::Url::parse(target)
            .map_err(|e| ExecuteError::InvalidRequest(format!("unparseable target: {e}")))?;

        if self.require_https && url.scheme() != "https" {
            return Err(ExecuteError::Denied(format!(
                "scheme not allowed: {}",
                url.scheme()
            )));
        }

        let (host_key, ip) = match url.host() {
            Some(url::Host::Domain(d)) => (normalize_host(d), None),
            Some(url::Host::Ipv4(v4)) => (v4.to_string(), Some(IpAddr::V4(v4))),
            Some(url::Host::Ipv6(v6)) => (v6.to_string(), Some(IpAddr::V6(v6))),
            None => {
                return Err(ExecuteError::InvalidRequest(
                    "target has no host".to_owned(),
                ));
            }
        };

        if !self.allowed_hosts.contains(&host_key) {
            return Err(ExecuteError::Denied(format!(
                "host not allowed: {host_key}"
            )));
        }
        // Defense in depth: even an allowlisted IP literal is refused if it falls
        // in a blocked range (unless the loopback/testing escape is set).
        if let Some(ip) = ip {
            if !self.allow_private_ips && is_blocked_ip(ip) {
                return Err(ExecuteError::Denied(format!("blocked ip range: {ip}")));
            }
        }
        Ok(url)
    }

    /// Refuses a request whose method is outside the allowlist.
    fn check_method(&self, method: Method) -> Result<(), ExecuteError> {
        if self.allowed_methods.contains(&method) {
            Ok(())
        } else {
            Err(ExecuteError::Denied(format!(
                "method not allowed: {method}"
            )))
        }
    }
}

/// Whether a caller-supplied request header must never be forwarded: hop-by-hop
/// framing, proxy-related headers, and `Authorization` (the executor applies the
/// credential itself). Matched case-insensitively. The `Host` header is handled
/// separately (validated against the target, not silently stripped).
fn is_forbidden_request_header(name: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        // hop-by-hop framing (RFC 7230 §6.1 + related)
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        // proxy-related / spoofable
        "proxy-authorization",
        "x-forwarded-for",
        "x-real-ip",
        // applied by the executor, never taken from the caller
        "authorization",
    ];
    let lower = name.to_ascii_lowercase();
    FORBIDDEN.contains(&lower.as_str())
}

/// Lowercases a host and strips a single trailing dot (`api.example.` ==
/// `api.example`), so allowlist entries and targets normalize identically.
fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_lowercase()
}

/// Returns `true` if `ip` is in a private, loopback, link-local, unspecified or
/// broadcast range that an actuation must never reach (SSRF defense). IPv4-mapped
/// IPv6 addresses are unwrapped and judged as IPv4.
fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || is_unique_local_v6(v6)
                || is_link_local_v6(v6)
        }
    }
}

/// Whether an IPv4 address is in a range egress must never reach: loopback, private, link-local,
/// unspecified or broadcast. Also applied to IPv4-mapped IPv6 addresses.
fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
}

/// `fc00::/7` — IPv6 unique local addresses.
fn is_unique_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

/// `fe80::/10` — IPv6 unicast link-local addresses.
fn is_link_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Whether a resolved address may be dialed: permitted if private IPs are
/// allowed, or the address lies outside every blocked range.
fn addr_allowed(allow_private: bool, ip: IpAddr) -> bool {
    allow_private || !is_blocked_ip(ip)
}

/// Whether a declared `Content-Length` already exceeds the response cap.
fn declared_over_cap(content_length: u64, cap: usize) -> bool {
    content_length > cap as u64
}

/// Whether appending `additional` bytes to the `have` already read would exceed
/// `cap`. Saturating, so the byte-accounting itself cannot overflow.
fn would_exceed(have: usize, additional: usize, cap: usize) -> bool {
    have.saturating_add(additional) > cap
}

/// The allow/deny outcome recorded for an actuation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditDecision {
    /// The egress policy permitted the actuation (it was attempted; it may still
    /// have failed to reach the endpoint).
    Allowed,
    /// The actuation was refused before dialing, with a non-secret reason.
    Denied(String),
}

/// A structured, **non-secret** audit record for one actuation (roadmap M45 seed).
///
/// It never carries the credential, the `Authorization` header, a Vault token, or
/// any request/response body — only the facts needed to prove *what happened*.
/// Bodies are recorded as SHA-256 hex digests, not contents, so the record is
/// always safe to log or fold into a `ProofTrace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// The caller's correlation id, if any (from [`ExecRequest::trace_id`]).
    pub trace_id: Option<String>,
    /// The request method.
    pub method: Method,
    /// The target host (`"unknown"` if the target did not parse).
    pub host: String,
    /// The egress-policy decision.
    pub decision: AuditDecision,
    /// The endpoint status, if one was reached.
    pub status: Option<u16>,
    /// Wall-clock duration of the actuation, in milliseconds.
    pub duration_ms: u128,
    /// SHA-256 (hex) of the request body.
    pub request_body_sha256: String,
    /// SHA-256 (hex) of the response body, if one was read.
    pub response_body_sha256: Option<String>,
}

/// A sink for [`AuditRecord`]s — a log, a `ProofTrace` recorder, etc. It runs
/// inline after each actuation, so `record` must not block for long.
pub trait AuditSink: Send + Sync {
    /// Records one actuation's audit entry.
    fn record(&self, record: &AuditRecord);
}

/// The `prev_hash` of the first chained entry (domain-separated genesis).
const AUDIT_CHAIN_GENESIS: &str = "cic-audit-chain/v1/genesis";

/// One entry in a **tamper-evident audit chain** (feature-009 seed): an
/// [`AuditRecord`] bound to its position by
/// `record_hash = SHA-256(domain ‖ prev_hash ‖ seq ‖ canonical(record))`. The
/// hash **excludes itself and the signature** (self-excluding projection), so
/// recomputation is well-defined. The per-type/topic dual chains of feature-009
/// are a separate follow-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedEntry {
    /// Zero-based position in the chain.
    pub seq: u64,
    /// The previous entry's `record_hash` (or the genesis for the first).
    pub prev_hash: String,
    /// The audit record.
    pub record: AuditRecord,
    /// SHA-256 (hex) binding this record to `prev_hash` + `seq`.
    pub record_hash: String,
    /// The relay's signature over `record_hash` (present iff the sink has a
    /// [`RecordSigner`]). Authenticates the entry; public material, safe to store.
    pub signature: Option<Vec<u8>>,
}

/// Length-prefixed, fixed-order canonical encoding of a record's fields, so the
/// hash is deterministic and free of field-boundary ambiguity.
fn canonical_record(record: &AuditRecord) -> Vec<u8> {
    fn push(buf: &mut Vec<u8>, field: &str) {
        buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
        buf.extend_from_slice(field.as_bytes());
    }
    let decision = match &record.decision {
        AuditDecision::Allowed => "allow".to_owned(),
        AuditDecision::Denied(reason) => format!("deny:{reason}"),
    };
    let mut buf = Vec::new();
    push(&mut buf, record.trace_id.as_deref().unwrap_or(""));
    push(&mut buf, &record.method.to_string());
    push(&mut buf, &record.host);
    push(&mut buf, &decision);
    push(
        &mut buf,
        &record.status.map_or(String::new(), |s| s.to_string()),
    );
    push(&mut buf, &record.duration_ms.to_string());
    push(&mut buf, &record.request_body_sha256);
    push(
        &mut buf,
        record.response_body_sha256.as_deref().unwrap_or(""),
    );
    buf
}

/// The self-excluding `record_hash` for a record at `seq` following `prev_hash`.
fn compute_record_hash(prev_hash: &str, seq: u64, record: &AuditRecord) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"cic-audit-chain/v1");
    input.extend_from_slice(prev_hash.as_bytes());
    input.extend_from_slice(&seq.to_le_bytes());
    input.extend_from_slice(&canonical_record(record));
    sha256_hex(&input)
}

/// Verifies a chain end to end: sequential `seq` from 0, correct `prev_hash`
/// linkage from the genesis, and a `record_hash` matching each record. Returns
/// `false` on any break (tamper, reorder, gap).
#[must_use]
pub fn verify_chain(entries: &[ChainedEntry]) -> bool {
    let mut prev = AUDIT_CHAIN_GENESIS.to_owned();
    for (index, entry) in entries.iter().enumerate() {
        // Each check is a separate early return so a break in any single one
        // (out-of-order seq, broken linkage, tampered record) is caught on its own.
        if entry.seq != index as u64 {
            return false;
        }
        if entry.prev_hash != prev {
            return false;
        }
        if entry.record_hash != compute_record_hash(&entry.prev_hash, entry.seq, &entry.record) {
            return false;
        }
        prev.clone_from(&entry.record_hash);
    }
    true
}

/// Signs an audit `record_hash` with the relay key — the authentication step
/// on top of the tamper-evident chain (feature-009). The key custody is the
/// implementation's concern (a local key here; Vault Transit in the live path).
pub trait RecordSigner: Send + Sync {
    /// Returns a signature over `message` (the entry's `record_hash` bytes).
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

/// Verifies a signature produced by a [`RecordSigner`].
pub trait RecordVerifier {
    /// Returns `true` iff `signature` is a valid signature over `message`.
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

/// A local ECDSA-P256 [`RecordSigner`] holding the key in process. The production
/// relay signer keeps the key in Vault (Transit); this is the CI-testable stand-in
/// and the reference for the signature format (DER ECDSA over the `record_hash`).
pub struct LocalEcdsaSigner {
    key: p256::ecdsa::SigningKey,
}

impl LocalEcdsaSigner {
    /// Wraps an ECDSA-P256 signing key.
    #[must_use]
    pub fn new(key: p256::ecdsa::SigningKey) -> Self {
        Self { key }
    }

    /// The matching verifier (the public half).
    #[must_use]
    pub fn verifier(&self) -> LocalEcdsaVerifier {
        LocalEcdsaVerifier {
            key: *self.key.verifying_key(),
        }
    }
}

impl RecordSigner for LocalEcdsaSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        use p256::ecdsa::{signature::Signer, DerSignature};
        let signature: DerSignature = self.key.sign(message);
        signature.as_bytes().to_vec()
    }
}

/// The public verifier matching a [`LocalEcdsaSigner`] (or any DER ECDSA-P256
/// signature over the `record_hash`).
pub struct LocalEcdsaVerifier {
    key: p256::ecdsa::VerifyingKey,
}

impl RecordVerifier for LocalEcdsaVerifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        use p256::ecdsa::{signature::Verifier, DerSignature};
        DerSignature::try_from(signature).is_ok_and(|sig| self.key.verify(message, &sig).is_ok())
    }
}

/// Verifies a chain **and** its signatures: the hash chain must be intact
/// ([`verify_chain`]) and every entry must carry a signature that `verifier`
/// accepts over its `record_hash`. Returns `false` if any signature is missing,
/// malformed, or wrong.
#[must_use]
pub fn verify_signed_chain(entries: &[ChainedEntry], verifier: &dyn RecordVerifier) -> bool {
    verify_chain(entries)
        && entries.iter().all(|entry| {
            entry
                .signature
                .as_deref()
                .is_some_and(|sig| verifier.verify(entry.record_hash.as_bytes(), sig))
        })
}

/// An [`AuditSink`] that appends each record to a tamper-evident hash chain
/// (feature-009 seed), optionally **signing** each entry's `record_hash` with a
/// [`RecordSigner`]. Thread-safe; snapshot with [`entries`](Self::entries) and
/// check with [`verify_chain`] / [`verify_signed_chain`].
#[derive(Default)]
pub struct HashChainedAuditSink {
    state: std::sync::Mutex<AuditChainState>,
    signer: Option<Arc<dyn RecordSigner>>,
}

/// The mutable state of the hash-chained audit sink: the sequence number and hash the next entry
/// links to, and the entries recorded so far.
struct AuditChainState {
    next_seq: u64,
    prev_hash: String,
    entries: Vec<ChainedEntry>,
}

impl Default for AuditChainState {
    fn default() -> Self {
        Self {
            next_seq: 0,
            prev_hash: AUDIT_CHAIN_GENESIS.to_owned(),
            entries: Vec::new(),
        }
    }
}

impl HashChainedAuditSink {
    /// A new, empty chain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a [`RecordSigner`]: from then on every entry's `record_hash` is
    /// signed (authenticating the chain, not just making it tamper-evident).
    #[must_use]
    pub fn with_signer(mut self, signer: Arc<dyn RecordSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// A snapshot of the chained entries recorded so far.
    ///
    /// # Panics
    /// If the internal lock was poisoned by a panic in another thread.
    #[must_use]
    pub fn entries(&self) -> Vec<ChainedEntry> {
        self.state.lock().expect("audit chain lock").entries.clone()
    }
}

impl AuditSink for HashChainedAuditSink {
    fn record(&self, record: &AuditRecord) {
        let mut st = self.state.lock().expect("audit chain lock");
        let seq = st.next_seq;
        let prev_hash = st.prev_hash.clone();
        let record_hash = compute_record_hash(&prev_hash, seq, record);
        let signature = self.signer.as_ref().map(|s| s.sign(record_hash.as_bytes()));
        st.entries.push(ChainedEntry {
            seq,
            prev_hash,
            record: record.clone(),
            record_hash: record_hash.clone(),
            signature,
        });
        st.prev_hash = record_hash;
        st.next_seq += 1;
    }
}

/// Lower-hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// Derives the (non-secret) audit record for an actuation from its request,
/// result and elapsed time.
fn build_audit_record(
    request: &ExecRequest,
    result: &Result<ExecOutcome, ExecuteError>,
    elapsed: std::time::Duration,
) -> AuditRecord {
    let host = url::Url::parse(&request.target)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let (decision, status, response_body_sha256) = match result {
        Ok(outcome) => (
            AuditDecision::Allowed,
            Some(outcome.status),
            Some(sha256_hex(&outcome.body)),
        ),
        // Attempted (policy allowed) but never completed.
        Err(ExecuteError::Unavailable(_)) => (AuditDecision::Allowed, None, None),
        // Refused before dialing.
        Err(
            ExecuteError::Denied(reason)
            | ExecuteError::LimitExceeded(reason)
            | ExecuteError::InvalidRequest(reason),
        ) => (AuditDecision::Denied(reason.clone()), None, None),
    };
    AuditRecord {
        trace_id: request.trace_id.clone(),
        method: request.method,
        host,
        decision,
        status,
        duration_ms: elapsed.as_millis(),
        request_body_sha256: sha256_hex(&request.body),
        response_body_sha256,
    }
}

/// A DNS resolver that filters out addresses in the blocked SSRF ranges. Because
/// reqwest calls it on the connect path, a hostname resolving to a private
/// address cannot be dialed (no resolve-then-connect TOCTOU for dialed addrs).
struct GuardedResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved =
                tokio::task::spawn_blocking(move || (host.as_str(), 0u16).to_socket_addrs())
                    .await
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            let allowed: Vec<SocketAddr> = resolved
                .filter(|addr| addr_allowed(allow_private, addr.ip()))
                .collect();
            if allowed.is_empty() {
                return Err("all resolved addresses are blocked by egress policy".into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// A live HTTP actuator: the network implementation of the [`executor`] port.
///
/// [`executor`]: executor
pub struct HttpExecutor {
    client: Client,
    policy: EgressPolicy,
    limits: Limits,
    audit: Option<Arc<dyn AuditSink>>,
}

impl HttpExecutor {
    /// Builds an executor bound to `policy` with default [`Limits`].
    ///
    /// # Errors
    /// [`ExecuteError::Unavailable`] if the underlying HTTP client cannot be built.
    pub fn new(policy: EgressPolicy) -> Result<Self, ExecuteError> {
        Self::with_limits(policy, Limits::default())
    }

    /// Builds an executor bound to `policy` and explicit `limits`, using a
    /// `rustls` client that ignores ambient proxy env (`no_proxy`), does **not**
    /// auto-follow redirects (an M43 invariant), enforces the timeouts, and dials
    /// only through the SSRF-guarding resolver.
    ///
    /// # Errors
    /// [`ExecuteError::Unavailable`] if the underlying HTTP client cannot be built.
    pub fn with_limits(policy: EgressPolicy, limits: Limits) -> Result<Self, ExecuteError> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(limits.request_timeout)
            .connect_timeout(limits.connect_timeout)
            .dns_resolver(Arc::new(GuardedResolver {
                allow_private: policy.allow_private_ips,
            }))
            .build()
            .map_err(|_| ExecuteError::Unavailable("http client build failed".to_owned()))?;
        Ok(Self {
            client,
            policy,
            limits,
            audit: None,
        })
    }

    /// Attaches an [`AuditSink`]: from then on every [`execute`](Self::execute)
    /// emits a non-secret [`AuditRecord`] (allow/deny, host, method, status,
    /// duration, body digests) after the actuation.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    /// Performs `request` over the network, applying `secret` as a Bearer
    /// `Authorization` header. The live async counterpart of the [`Executor`]
    /// port contract.
    ///
    /// A reached endpoint yields `Ok(`[`ExecOutcome`]`)` for **any** status.
    ///
    /// Caller headers are sanitized: hop-by-hop, proxy-related and `Authorization`
    /// headers are stripped (the executor applies the credential itself), and a
    /// `Host` header that disagrees with the target is refused rather than allowed
    /// to silently redirect.
    ///
    /// # Errors
    /// [`ExecuteError::InvalidRequest`] if the target is malformed;
    /// [`ExecuteError::Denied`] if the egress policy refuses it (non-https, a host
    /// outside the allowlist, a blocked IP literal, a method outside the allowlist,
    /// or a mismatched `Host` header);
    /// [`ExecuteError::LimitExceeded`] if the request or response body exceeds its cap;
    /// [`ExecuteError::Unavailable`] if the endpoint is not reached (timeout,
    /// connect failure, blocked resolution) or its body cannot be read. No error
    /// carries the secret.
    ///
    /// [`Executor`]: executor::Executor
    pub async fn execute(
        &self,
        request: &ExecRequest,
        secret: &SecretString,
    ) -> Result<ExecOutcome, ExecuteError> {
        let started = std::time::Instant::now();
        let result = self.execute_inner(request, secret).await;
        if let Some(sink) = &self.audit {
            sink.record(&build_audit_record(request, &result, started.elapsed()));
        }
        result
    }

    /// The actuation itself (policy checks, header hygiene, dial, capped read).
    /// [`execute`](Self::execute) wraps this to time it and emit the audit record.
    async fn execute_inner(
        &self,
        request: &ExecRequest,
        secret: &SecretString,
    ) -> Result<ExecOutcome, ExecuteError> {
        self.policy.check_method(request.method)?;
        // Reuse the boundary-tested cap predicate (an empty "additional") so the
        // comparison is not a fresh, untested `>`.
        if would_exceed(request.body.len(), 0, self.limits.max_request_bytes) {
            return Err(ExecuteError::LimitExceeded(format!(
                "request body exceeds {} bytes",
                self.limits.max_request_bytes
            )));
        }
        let url = self.policy.check(&request.target)?;
        let url_host = url.host_str().map(str::to_ascii_lowercase);

        let mut builder = self.client.request(to_reqwest_method(request.method), url);
        for (name, value) in &request.headers {
            // The Host header must not silently redirect the request: a mismatch
            // with the target host is denied; a match is dropped (reqwest sets Host
            // from the URL).
            if name.eq_ignore_ascii_case("host") {
                if url_host.as_deref() != Some(normalize_host(value).as_str()) {
                    return Err(ExecuteError::Denied(format!(
                        "host header does not match target: {value}"
                    )));
                }
                continue;
            }
            // Strip hop-by-hop / proxy / Authorization headers from the caller.
            if is_forbidden_request_header(name) {
                continue;
            }
            builder = builder.header(name, value);
        }
        // The single point where the opened credential is applied. reqwest keeps
        // the header out of its own Debug, and this crate never logs the request.
        builder = builder.bearer_auth(secret.expose_secret());
        if !request.body.is_empty() {
            builder = builder.body(request.body.clone());
        }

        // Coarse, non-secret error mapping: a reqwest error's Display can include
        // the URL, so we never surface it — the boundary redacts by default.
        let mut response = builder
            .send()
            .await
            .map_err(|_| ExecuteError::Unavailable("endpoint not reached".to_owned()))?;

        // Refuse an oversized body up front if the endpoint declares one.
        if let Some(len) = response.content_length() {
            if declared_over_cap(len, self.limits.max_response_bytes) {
                return Err(ExecuteError::LimitExceeded(format!(
                    "response exceeds {} bytes",
                    self.limits.max_response_bytes
                )));
            }
        }

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|v| (name.as_str().to_owned(), v.to_owned()))
            })
            .collect::<BTreeMap<String, String>>();

        // Read incrementally with a hard cap so a lying/absent Content-Length
        // cannot force an unbounded read.
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ExecuteError::Unavailable("response body unreadable".to_owned()))?
        {
            if would_exceed(body.len(), chunk.len(), self.limits.max_response_bytes) {
                return Err(ExecuteError::LimitExceeded(format!(
                    "response exceeds {} bytes",
                    self.limits.max_response_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(ExecOutcome {
            status,
            headers,
            body,
        })
    }
}

/// Maps the port's closed [`Method`] set onto `reqwest`'s.
fn to_reqwest_method(method: Method) -> reqwest::Method {
    match method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Put => reqwest::Method::PUT,
        Method::Delete => reqwest::Method::DELETE,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        addr_allowed, build_audit_record, compute_record_hash, declared_over_cap, is_blocked_ip,
        is_forbidden_request_header, normalize_host, sha256_hex, to_reqwest_method, verify_chain,
        verify_signed_chain, would_exceed, AuditDecision, AuditRecord, AuditSink, EgressPolicy,
        HashChainedAuditSink, Limits, LocalEcdsaSigner, AUDIT_CHAIN_GENESIS,
    };
    use executor::{ExecOutcome, ExecRequest, ExecuteError, Method};
    use std::net::IpAddr;
    use std::sync::Arc;

    fn ecdsa_signer(seed: u8) -> LocalEcdsaSigner {
        LocalEcdsaSigner::new(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("valid key"))
    }

    #[test]
    fn signed_chain_verifies_with_matching_key_and_rejects_others() {
        let signer = ecdsa_signer(1);
        let verifier = signer.verifier();
        let sink = HashChainedAuditSink::new().with_signer(Arc::new(signer));
        sink.record(&sample_record("t1"));
        sink.record(&sample_record("t2"));

        let entries = sink.entries();
        assert!(entries.iter().all(|e| e.signature.is_some()));
        assert!(verify_signed_chain(&entries, &verifier));

        // A different key rejects the signatures.
        let other = ecdsa_signer(2).verifier();
        assert!(!verify_signed_chain(&entries, &other));
    }

    #[test]
    fn unsigned_chain_fails_signed_verification_but_hash_chain_holds() {
        let verifier = ecdsa_signer(1).verifier();
        let sink = HashChainedAuditSink::new(); // no signer
        sink.record(&sample_record("t1"));
        let entries = sink.entries();
        assert!(entries[0].signature.is_none());
        assert!(!verify_signed_chain(&entries, &verifier)); // missing signature → false
        assert!(verify_chain(&entries)); // but the hash chain is still valid
    }

    #[test]
    fn tampered_signature_fails_verification() {
        let signer = ecdsa_signer(1);
        let verifier = signer.verifier();
        let sink = HashChainedAuditSink::new().with_signer(Arc::new(signer));
        sink.record(&sample_record("t1"));
        let mut entries = sink.entries();
        if let Some(sig) = entries[0].signature.as_mut() {
            sig[0] ^= 0xff; // flip a byte
        }
        assert!(!verify_signed_chain(&entries, &verifier));
    }

    fn sample_record(trace: &str) -> AuditRecord {
        AuditRecord {
            trace_id: Some(trace.to_owned()),
            method: Method::Get,
            host: "api.example".to_owned(),
            decision: AuditDecision::Allowed,
            status: Some(200),
            duration_ms: 3,
            request_body_sha256: sha256_hex(b"req"),
            response_body_sha256: Some(sha256_hex(b"resp")),
        }
    }

    #[test]
    fn hash_chain_grows_and_verifies() {
        let sink = HashChainedAuditSink::new();
        sink.record(&sample_record("t1"));
        sink.record(&sample_record("t2"));

        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].seq, 0);
        assert_eq!(entries[0].prev_hash, AUDIT_CHAIN_GENESIS);
        assert_eq!(entries[1].seq, 1);
        assert_eq!(entries[1].prev_hash, entries[0].record_hash); // linked
        assert_ne!(entries[0].record_hash, entries[1].record_hash);
        assert!(verify_chain(&entries));
    }

    #[test]
    fn empty_chain_verifies() {
        assert!(verify_chain(&[]));
    }

    #[test]
    fn tampered_record_breaks_the_chain() {
        let sink = HashChainedAuditSink::new();
        sink.record(&sample_record("t1"));
        sink.record(&sample_record("t2"));
        let mut entries = sink.entries();
        entries[0].record.host = "evil.example".to_owned(); // tamper the payload
        assert!(!verify_chain(&entries));
    }

    #[test]
    fn tampered_hash_breaks_the_chain() {
        let sink = HashChainedAuditSink::new();
        sink.record(&sample_record("t1"));
        let mut entries = sink.entries();
        entries[0].record_hash = "deadbeef".to_owned();
        assert!(!verify_chain(&entries));
    }

    #[test]
    fn reordered_entries_break_the_chain() {
        let sink = HashChainedAuditSink::new();
        sink.record(&sample_record("a"));
        sink.record(&sample_record("b"));
        let mut entries = sink.entries();
        entries.swap(0, 1);
        assert!(!verify_chain(&entries));
    }
    use std::time::Duration;

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn audit_record_allow_captures_status_trace_and_digests() {
        let req = ExecRequest::new(Method::Post, "https://api.example/x")
            .with_body(b"req".to_vec())
            .with_trace_id("t1");
        let outcome = Ok(ExecOutcome {
            status: 200,
            headers: std::collections::BTreeMap::new(),
            body: b"resp".to_vec(),
        });
        let rec = build_audit_record(&req, &outcome, Duration::from_millis(5));
        assert_eq!(rec.trace_id.as_deref(), Some("t1"));
        assert_eq!(rec.method, Method::Post);
        assert_eq!(rec.host, "api.example");
        assert_eq!(rec.decision, AuditDecision::Allowed);
        assert_eq!(rec.status, Some(200));
        assert_eq!(rec.duration_ms, 5);
        assert_eq!(rec.request_body_sha256, sha256_hex(b"req"));
        assert_eq!(
            rec.response_body_sha256.as_deref(),
            Some(sha256_hex(b"resp").as_str())
        );
    }

    #[test]
    fn audit_record_denied_has_reason_and_no_status() {
        let req = ExecRequest::new(Method::Get, "https://api.example/x");
        let rec = build_audit_record(
            &req,
            &Err(ExecuteError::Denied("nope".to_owned())),
            Duration::ZERO,
        );
        assert_eq!(rec.decision, AuditDecision::Denied("nope".to_owned()));
        assert_eq!(rec.status, None);
        assert_eq!(rec.response_body_sha256, None);
    }

    #[test]
    fn audit_record_unavailable_is_allowed_and_unknown_host() {
        let req = ExecRequest::new(Method::Get, "not a url");
        let rec = build_audit_record(
            &req,
            &Err(ExecuteError::Unavailable("x".to_owned())),
            Duration::ZERO,
        );
        assert_eq!(rec.decision, AuditDecision::Allowed);
        assert_eq!(rec.host, "unknown");
        assert_eq!(rec.status, None);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid ip")
    }

    #[test]
    fn method_allowlist_denies_unlisted_methods() {
        let policy = EgressPolicy::allowing(["api.example"])
            .with_allowed_methods([Method::Get, Method::Post]);
        assert!(policy.check_method(Method::Get).is_ok());
        assert!(policy.check_method(Method::Post).is_ok());
        assert!(matches!(
            policy.check_method(Method::Delete),
            Err(ExecuteError::Denied(m)) if m.contains("method not allowed")
        ));
        // The default (unnarrowed) policy permits every method.
        assert!(EgressPolicy::allowing(["api.example"])
            .check_method(Method::Delete)
            .is_ok());
    }

    #[test]
    fn forbidden_request_headers_are_recognized_case_insensitively() {
        for h in [
            "Connection",
            "transfer-encoding",
            "Keep-Alive",
            "Upgrade",
            "TE",
            "Trailer",
            "Proxy-Connection",
            "Proxy-Authorization",
            "X-Forwarded-For",
            "x-real-ip",
            "Authorization",
        ] {
            assert!(is_forbidden_request_header(h), "{h} must be forbidden");
        }
        for h in ["content-type", "accept", "x-custom", "user-agent"] {
            assert!(!is_forbidden_request_header(h), "{h} must be allowed");
        }
    }

    #[test]
    fn method_maps_onto_reqwest() {
        assert_eq!(to_reqwest_method(Method::Get), reqwest::Method::GET);
        assert_eq!(to_reqwest_method(Method::Post), reqwest::Method::POST);
        assert_eq!(to_reqwest_method(Method::Put), reqwest::Method::PUT);
        assert_eq!(to_reqwest_method(Method::Delete), reqwest::Method::DELETE);
    }

    /// The policy fixture shared with the Go `actuate` host function
    /// (`cmd/relay/egress_client_test.go`, `TestEgressParity_Fixture`): the same limits and
    /// the same blocked/allowed address verdicts, so a drift on either side fails a test.
    #[test]
    fn egress_parity_fixture_matches_policy() {
        let fixture = include_str!("../../testdata/egress-parity/policy.txt");
        let limits = Limits::default();
        let mut consts_seen = 0;
        let mut ips_seen = 0;
        for (n, raw) in fixture.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                ["const", name, value] => {
                    let want: u64 = value.parse().expect("integer const");
                    let got: u64 = match *name {
                        "request_timeout_secs" => limits.request_timeout.as_secs(),
                        "connect_timeout_secs" => limits.connect_timeout.as_secs(),
                        "max_response_bytes" => limits.max_response_bytes as u64,
                        other => panic!("line {}: unknown const {other}", n + 1),
                    };
                    assert_eq!(want, got, "const {name}");
                    consts_seen += 1;
                }
                ["ip", verdict, addr] => {
                    let ip: IpAddr = addr.parse().expect("ip literal");
                    assert_eq!(*verdict == "blocked", is_blocked_ip(ip), "address {addr}");
                    ips_seen += 1;
                }
                _ => panic!("line {}: cannot parse {line:?}", n + 1),
            }
        }
        assert_eq!(consts_seen, 3, "fixture must keep all three consts");
        assert!(ips_seen > 20, "fixture must keep its address cases");
    }

    #[test]
    fn default_limits_are_conservative() {
        let l = Limits::default();
        assert_eq!(l.request_timeout, Duration::from_secs(30));
        assert_eq!(l.connect_timeout, Duration::from_secs(10));
        assert_eq!(l.max_response_bytes, 1 << 20);
        assert_eq!(l.max_request_bytes, 1 << 20);
    }

    #[test]
    fn https_policy_denies_plain_http() {
        let policy = EgressPolicy::allowing(["api.example"]);
        let err = policy.check("http://api.example/x").unwrap_err();
        assert!(matches!(err, ExecuteError::Denied(m) if m.contains("scheme")));
    }

    #[test]
    fn policy_denies_host_outside_allowlist() {
        let policy = EgressPolicy::allowing(["api.example"]);
        let err = policy.check("https://evil.example/x").unwrap_err();
        assert!(matches!(err, ExecuteError::Denied(m) if m.contains("evil.example")));
    }

    #[test]
    fn policy_allows_allowlisted_https_host_case_and_trailing_dot_insensitively() {
        let policy = EgressPolicy::allowing(["API.Example"]);
        // Case and a trailing dot normalize to the same allowlist key, so the
        // request passes (the parsed URL may still carry the dot verbatim).
        assert!(policy.check("https://api.example./path").is_ok());
    }

    #[test]
    fn policy_rejects_empty_and_malformed_targets() {
        let policy = EgressPolicy::allowing(["api.example"]);
        assert!(matches!(
            policy.check(""),
            Err(ExecuteError::InvalidRequest(_))
        ));
        assert!(matches!(
            policy.check("not a url"),
            Err(ExecuteError::InvalidRequest(_))
        ));
    }

    #[test]
    fn production_policy_denies_blocked_ip_literal_even_if_allowlisted() {
        // An operator allowlists a loopback IP in a production (https) policy; the
        // SSRF range check still refuses it.
        let policy = EgressPolicy::allowing(["127.0.0.1"]);
        let err = policy.check("https://127.0.0.1/x").unwrap_err();
        assert!(matches!(err, ExecuteError::Denied(m) if m.contains("blocked ip")));
    }

    #[test]
    fn insecure_policy_permits_loopback_http() {
        let policy = EgressPolicy::insecure_allowing(["127.0.0.1"]);
        let url = policy
            .check("http://127.0.0.1:8080/ping")
            .expect("insecure policy permits loopback http");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
    }

    #[test]
    fn ssrf_predicate_blocks_private_and_special_ranges() {
        for s in [
            "127.0.0.1",        // loopback v4
            "10.0.0.5",         // private
            "172.16.0.1",       // private
            "192.168.1.1",      // private
            "169.254.0.1",      // link-local
            "0.0.0.0",          // unspecified
            "255.255.255.255",  // broadcast
            "::1",              // loopback v6
            "::",               // unspecified v6
            "fc00::1",          // unique local
            "fe80::1",          // link-local v6
            "::ffff:127.0.0.1", // ipv4-mapped loopback
        ] {
            assert!(is_blocked_ip(ip(s)), "{s} must be blocked");
        }
    }

    #[test]
    fn ssrf_predicate_allows_public_addresses() {
        for s in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:2800:220:1::1"] {
            assert!(!is_blocked_ip(ip(s)), "{s} must be allowed");
        }
    }

    #[test]
    fn normalize_host_lowercases_and_strips_trailing_dot() {
        assert_eq!(normalize_host("API.Example."), "api.example");
        assert_eq!(normalize_host("host"), "host");
    }

    #[test]
    fn addr_allowed_gates_on_range_unless_private_permitted() {
        let blocked = ip("127.0.0.1");
        let public = ip("8.8.8.8");
        // Private not permitted: only public passes.
        assert!(!addr_allowed(false, blocked));
        assert!(addr_allowed(false, public));
        // Private permitted: everything passes (loopback/testing escape).
        assert!(addr_allowed(true, blocked));
        assert!(addr_allowed(true, public));
    }

    #[test]
    fn declared_over_cap_is_strict_at_the_boundary() {
        assert!(!declared_over_cap(4, 5)); // under
        assert!(!declared_over_cap(5, 5)); // exactly at cap is allowed
        assert!(declared_over_cap(6, 5)); // over
    }

    #[test]
    fn would_exceed_is_strict_and_saturating_at_the_boundary() {
        assert!(!would_exceed(2, 3, 5)); // 5 == cap, allowed
        assert!(would_exceed(3, 3, 5)); // 6 > 5
        assert!(!would_exceed(0, 5, 5)); // exactly at cap
        assert!(would_exceed(0, 6, 5)); // over
        assert!(would_exceed(1, 1, 1)); // 2 > 1 (distinguishes + from *)
        assert!(!would_exceed(usize::MAX, 1, usize::MAX)); // saturates to MAX; MAX > MAX is false, no overflow
    }

    /// The record hash is pinned to vectors computed outside this crate: every field, the sequence number and the previous hash are in it.
    #[test]
    fn record_hash_matches_independent_vectors() {
        let record = sample_record("t1");
        assert_eq!(
            compute_record_hash("p", 7, &record),
            "33c51f7b87d9f238d8725b79356594f18a324d51107917b4a99a512ea269ec9f"
        );
        let denied = AuditRecord {
            trace_id: None,
            method: Method::Post,
            host: "h".to_owned(),
            decision: AuditDecision::Denied("no".to_owned()),
            status: None,
            duration_ms: 0,
            request_body_sha256: sha256_hex(b""),
            response_body_sha256: None,
        };
        assert_eq!(
            compute_record_hash("", 0, &denied),
            "13616a571ed11d1b4f88656da711a9dfca7b4452ae7e5f29eaabc0d13877e41f"
        );
    }

    /// An entry whose hash is correct for a wrong sequence number or a wrong link still breaks the chain.
    #[test]
    fn a_self_consistent_entry_out_of_place_breaks_the_chain() {
        let sink = HashChainedAuditSink::new();
        sink.record(&sample_record("t1"));
        let good = sink.entries();

        let mut wrong_seq = good.clone();
        wrong_seq[0].seq = 5;
        wrong_seq[0].record_hash =
            compute_record_hash(&wrong_seq[0].prev_hash, 5, &wrong_seq[0].record);
        assert!(!verify_chain(&wrong_seq));

        let mut wrong_link = good;
        wrong_link[0].prev_hash = "elsewhere".to_owned();
        wrong_link[0].record_hash = compute_record_hash("elsewhere", 0, &wrong_link[0].record);
        assert!(!verify_chain(&wrong_link));
    }

    /// Every entry needs a good signature, and good signatures do not excuse a broken chain.
    #[test]
    fn signed_verification_needs_every_signature_and_the_chain() {
        let signer = ecdsa_signer(1);
        let verifier = signer.verifier();
        let sink = HashChainedAuditSink::new().with_signer(Arc::new(signer));
        sink.record(&sample_record("t1"));
        sink.record(&sample_record("t2"));
        let good = sink.entries();

        let mut one_unsigned = good.clone();
        one_unsigned[1].signature = None;
        assert!(!verify_signed_chain(&one_unsigned, &verifier));

        let mut reordered = good;
        reordered.swap(0, 1);
        assert!(!verify_signed_chain(&reordered, &verifier));
    }

    /// An empty target has its own refusal, not the parser's.
    #[test]
    fn an_empty_target_is_named_as_such() {
        let refused = EgressPolicy::allowing(["a.example"]).check("");
        assert!(
            matches!(refused, Err(ExecuteError::InvalidRequest(ref why)) if why == "empty target"),
            "{refused:?}"
        );
    }

    /// An allowlisted IPv6 literal in a blocked range is still refused, and a public address literal is not.
    #[test]
    fn address_literals_are_judged_by_their_range() {
        let loopback = EgressPolicy::allowing(["::1"]).check("https://[::1]/");
        assert!(
            matches!(loopback, Err(ExecuteError::Denied(ref why)) if why.starts_with("blocked ip range")),
            "{loopback:?}"
        );
        assert!(EgressPolicy::allowing(["93.184.216.34"])
            .check("https://93.184.216.34/")
            .is_ok());
    }
}
