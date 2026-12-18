# Running the Relay as a CI Executor

> **This does not run in this release.** Both routes start with the native `cic.pipeline.start` component, which clones the repository named in the request and leaves no evidence of it. A workflow containing the component is refused before its first step (`NATIVE_GIT_NOT_RECORDED`); neither a token nor an operator setting permits it. `make relay.ci`, `POST /v1/repo/ci` and `POST /v1/schemas/pipeline` therefore answer with an error. **Breaking change**; the text below records the earlier behaviour until the evidence contract of the git effect exists.

This document describes how to build, start and drive the relay in a container,
so that "here is a repository and a commit" produces a signed artifact.

Before this existed, starting a relay meant a hand-assembled `docker run` with
several non-obvious flags. Those are now baked into `Dockerfile.relay`, the
`relay` service in `docker-compose.yml`, and the `relay.*` make targets.

## Quick start

```bash
make relay.build          # build the image
make relay.up             # start it, wait for /readyz
make relay.status         # health + whether ProofTrace recording is on

make relay.ci \
  REPO_URL=https://github.com/org/repo \
  COMMIT=b0d1287abbb67a3ef79bfff27a5cc6b6a98ad5ee \
  SCHEMA=postgresql VERSION=v0.18.0
```

`relay.ci` prints `build_hash`, `verification_root`, `source_ref`,
`source_tree_digest`, `cic_sign`, `chain_hash` and `source_digest`.

Read `verification_root`, not `build_hash`, when you want to know *which
revision* was built — `build_hash` is `sha256(raw_artifact)`, a pure content
digest. See [source-provenance.md](source-provenance.md).

## Two routes

| Route | Workflow | For |
|---|---|---|
| `POST /v1/repo/ci` | `cic.repo.ci` | Any repository with a `Makefile` |
| `POST /v1/schemas/pipeline` | `cic.schemas.pipeline` | CIC-Schemas repositories |

### Generic repository

`cic.repo.ci` is `start(clone) → cic.repo.build → cic.artifact.sign`. The caller
names the make target and the file it produces; that file's bytes are what gets
signed.

```bash
make relay.ci \
  REPO_URL=https://github.com/org/repo \
  COMMIT=<sha> \
  ARTIFACT_OUTPUT=dist/app.bin \
  MAKE_TARGET=build            # optional, defaults to "build"
```

`artifact_output` is resolved relative to the build directory and may not escape
it. The build runs as `docker exec <builder_container> make <target>` — in the
builder container, not in the relay process, so the toolchain stays in a
container the operator controls.

`cic.source.assert` and `cic.schema.build` are deliberately absent from this
workflow: they exist to validate and re-emit a developer-signed schema artifact,
which a generic repository does not have. Provenance carried from the clone still
reaches the verification manifest, so `verification_root` identifies the revision
that was built — see [source-provenance.md](source-provenance.md).

### CIC-Schemas repository

`cic.schemas.pipeline` additionally runs `test`, `validate` and `release`, then
verifies the developer-signed artifact read from `source/<schema>.yaml`. It
requires `schema` and `version`.

```bash
make relay.ci \
  REPO_URL=https://github.com/org/cic-schemas \
  COMMIT=<sha> SCHEMA=postgresql VERSION=v0.18.0
```

## Configuration

The `relay` service reads these from the environment (a `.env` file next to
`docker-compose.yml` works):

| Variable | Default | Purpose |
|---|---|---|
| `CIC_RELAY_PORT` | `8080` | Published port |
| `CIC_BUILD_DIR` | `./build` | Clone/build directory — **see below** |
| `CIC_AUDIT_DIR` | `./relay-audit` | ProofTrace audit git repository |
| `CIC_SECRETS_DIR` | `./relay-secrets` | Mounted read-only at `/run/secrets/relay` |
| `CIC_BUILDER_CONTAINER` | `cic-py-builder` | Container the pipeline runs `make` in |
| `VAULT_ADDR` | — | e.g. `https://host.docker.internal:18200` |
| `VAULT_TOKEN` | — | **Without it there is no signed ProofTrace** |
| `VAULT_CACERT` | — | e.g. `/run/secrets/relay/vault-ca.crt` |
| `CIC_VAULT_MOUNT` | `transit` | Vault transit mount |
| `CIC_VAULT_KEY` | — | Signing key; the token must be *authorised for this key* |
| `CIC_CRL_REQUIRED_ISSUERS` | — | **Required in `prod`**: which issuers must have a CRL. `none` (explicit: no issuer requires one, logged as a warning), `all` (every CA certificate of the bundle) or a comma-separated list of CA certificate SHA-256 fingerprints. Unset is a start-up error. A required issuer needs a CRL in `CIC_PLATFORM_CA_BUNDLE` (as `X509 CRL` blocks) that is signed by that very certificate and currently valid; a valid but empty CRL satisfies it. A missing, expired, badly signed or wrong-issuer CRL, or a fingerprint matching no CA of the bundle, is a start-up error. `dev` ignores it |
| `CIC_CRL_MAX_STALENESS` | `0` | Explicit tolerance for CRL timing in `prod`: grace after `NextUpdate` and clock skew accepted before `ThisUpdate` (a Go duration such as `30m`; invalid or negative is a start-up error) |
| `CIC_ALLOW_UNSIGNED_MODULES` | unset (off) | **`dev` only.** `1` admits modules that have **no** signature file; they get no `git`/`cic-flow` capability. Unset, empty or `0`: unsigned modules are refused. Any other value is a start-up error. In `prod` it is ignored with a warning. It never legitimises a present but invalid signature; see [module-loading.md](../security/module-loading.md) |
| `CIC_TRUST_MODE` | — | PKI trust mode (`dev` or `prod`); **required**, no default, an empty value is a start-up error |
| `CIC_EVIDENCE_REQUIRED` | `false` | `true` or `false` (anything else is a start-up error). `true`: when the ProofTrace of a workflow run (on `/set`, `/v1/schema/compile` or the pipeline routes) was not persisted (recording failed, or no recorder is configured), the call returns **503 `evidence_required`**; **do not retry it automatically**. With it, a workflow with a provider step also needs a recorder configured (ProofTrace V2 recording is required for such a step anyway when generic dispatch is on). Default: the call stays a success when the V1 recording fails and `proof.persisted` reports it; see [Provider steps and evidence](#provider-steps-and-evidence) |
| `CIC_API_TOKEN` | — | Bearer token (`Authorization: Bearer …`) for the routes that sign artifacts or run builds (`/v1/schema/compile`, `/v1/schemas/pipeline`, `/v1/repo/ci`) and for the protected operations on `/set`. **Protected operations** are artifact signing, the components that clone a caller-supplied repository or run its make targets, and the native `http@1.0`; they are enforced where a workflow executes (`Setx`), before any step runs, so no route can start them without the token. With generic dispatch on, a workflow with a step bound to an ABI profile (a provider step) needs the token too. A workflow with neither still runs on `/set` anonymously, but its steps have no authority for an external effect; a token that is present on `/set` must be valid. Unset: those routes refuse every request (fail closed). At least 16 characters and 8 distinct ones (a start-up error otherwise); generate it with `openssl rand -hex 32`. `make relay.ci` reads it from its environment |
| `CIC_ABI_GENERIC_DISPATCH` | `false` | `true` or `false` (anything else is a start-up error). `true`: modules admitted with an ABI profile run through the profile gate and can be authorized for an external effect. **Such a step runs only with `CIC_TRACE_V2_DIR` set** |
| `CIC_TRACE_V2_DIR` | unset (off) | Directory of the ProofTrace V2 artifacts; setting it turns the recording on. Without `CIC_TRACE_V2_RECORDER_KEY` the artifact is stored and nothing attests the storing |
| `CIC_ABI_ALLOWED_EFFECTS` | unset | The operator's effect policy for operations bound to an ABI profile: `local`, `external-read`, `external-write`, comma separated. Unset: an operation that uses a host boundary does not run. No git call is allowed, whatever the policy says. An unknown value is a start-up error |
| `CIC_ALLOW_NATIVE_HTTP` | unset (refused) | `1`: permission of the native `http@1.0` capability. Necessary and not sufficient; see [The native HTTP capability](#the-native-http-capability). Unset, empty or `0`: refused. Anything else is a start-up error |
| `CIC_GIT_GLOBAL_CONFIG` | — | Optional absolute path of a git configuration file that the git host functions read as the *global* configuration (for example a credential helper). Unset: no global or XDG configuration is read. It must be a regular file that is not writable by group or others; otherwise git operations are refused. See `security/git-host-functions`. |

### The native HTTP capability

`http@1.0` can not be bound to a step's effect and records no host interaction: the relay can not tell what it sent. A workflow with it is therefore refused before any step runs unless **all** of these hold:

1. the operator permitted it (`CIC_ALLOW_NATIVE_HTTP=1`);
2. an authenticated principal started it;
3. no evidence is recorded or required: no recorder is configured, ProofTrace V2 recording is off and `CIC_EVIDENCE_REQUIRED` is not `true`;
4. nothing restricts effects: the relay has no `CIC_ABI_ALLOWED_EFFECTS`, and the workflow has no component bound to an ABI profile.

The permission overrides neither authentication, evidence recording nor an effect restriction. The refusal code is `NATIVE_HTTP_NOT_AUTHORIZED` (`unauthorized` without a principal). A permitted run produces no ProofTrace V2 artifact; the verifier never counts an artifact with a native HTTP step as covered (`NATIVE_EFFECT_NOT_COVERED`, `NOT_VERIFIED`).

**Breaking change and migration.** A workflow with `http@1.0` stops running by default. The operator can allow it again with `CIC_ALLOW_NATIVE_HTTP=1` and the token only on a relay that records and requires no evidence and has no effect policy, knowing that the call is bound to no effect and leaves no evidence. Anywhere else move the operation to a module bound to an ABI profile that uses `cic-flow.send`.

### Provider steps and evidence

A provider step is a step bound to an ABI profile; only such a step can be given the authority of an external effect, and only with generic dispatch on (`CIC_ABI_GENERIC_DISPATCH=true`). With it off, a profile-bound module runs through the built-in legacy dispatch without any authority: it can reach no external system, needs no token, and runs without V2 recording unless `CIC_EVIDENCE_REQUIRED=true`.

**Refused before the first step** (`EVIDENCE_NOT_RECORDABLE`, nothing runs) when the workflow has a provider step and:
- ProofTrace V2 recording is off while generic dispatch is on **or** `CIC_EVIDENCE_REQUIRED=true`;
- `CIC_EVIDENCE_REQUIRED=true` and no recorder is configured (the recorder is required only then);
- V2 recording is on and a step of the workflow has no authenticated executed identity (no native component has one). With such a step no artifact of the whole run would be built.

That storing will succeed can not be checked in advance. **Once a step has been called with the authority of an external effect, a V2 artifact that is not built or not stored never gives a success**, whatever `CIC_EVIDENCE_REQUIRED` says:

| What happened | Answer | `execution` | Retry |
|---|---|---|---|
| refused before execution | 400 `invalid_request` (a gate's own code, such as `EVIDENCE_NOT_RECORDABLE`, is in the `error` text, not in `code`) or 401 `unauthorized` | – | after the request or the configuration is fixed |
| every step ran, the evidence was lost | 503 `evidence_required` | `completed` (`execution_completed: true`) | **not safe** (`retry_safe: false`) |
| the run failed after the step with the authority, the evidence was lost | 503 `evidence_required` | `indeterminate` (no `execution_completed`) | **not safe**; check the state of the external system |

The relay itself repeats the operation in none of these cases. When the run failed and its evidence was kept, the run's own error is the answer: 504 `timeout`, 400 `invalid_request` or 500 `internal_error`. A 400 can therefore also be a failure in a later step; `retry_safe` is stated only on `evidence_required`.

**Native components that act outside the process** (`cic.artifact.sign@1.0` and the native `http@1.0`). No evidence is stored of a failed run that called one (V1 records only completed runs, a native step has no V2 artifact). Such a run answers 503 `evidence_required` with `execution: indeterminate`, whatever the configuration, the HTTP method or the failing step: whether a signature was made or a request arrived is not claimed either way. **Breaking change:** such a run used to answer 500, 504 or 400 when the native HTTP call was involved.

**Known limits of the isolated demonstration release.** Found by the independent review of `e5c599f`; none is a functional change here, and none lets a caller do more than before.

* **A rejection record can be lost (V2 on, unauthenticated call).** With ProofTrace V2 enabled, an unauthenticated call to a workflow whose protected step is not its first step is answered 401, correctly, but the relay's own V2 rejection record (`V2_DIGEST_REQUIRED`) is not stored. Present since `4443f846`. It concerns, for example, `cic.schema.compile` on `/set`. Nothing was executed and no effect happened; only the record of the refusal is missing.
* **A panic after a native call is not answered 503 (not measured).** The request handlers have no `recover()`. A panic after a native step has acted outside the process is therefore not turned into 503 `evidence_required` / `indeterminate`; the connection is dropped. Not measured, not reproduced: the limit is read from the code and from the review. A client that gets no answer must treat the execution as indeterminate.
* **No deadline for a workflow, a fixed 60 s write timeout (not measured).** The server's write timeout is fixed at 60 s and a workflow gets no context deadline. A run that takes longer may complete (and act outside the process) after the client has stopped waiting, and the client gets no answer. Present before this release. Not measured. A client without an answer must treat the execution as indeterminate; to be closed with the durable pre-execution record of the next release.

**Every route that runs a workflow** (`/set`, `/v1/schema/compile`, `/v1/schemas/pipeline`, `/v1/repo/ci`) answers these states the same way, and a successful answer carries `proof` (`persisted`, and `error_code` when the record is missing) on each of them. The two git-based routes stay refused before their first step.

**What this does not solve:** the external operation and the local recording are not one atomic transaction. If the relay stops between the send and the storing, no record remains. There is no durable record written before execution, no recovery and no later reconciliation.

### How a missing V2 evidence is stated (`evidence_v2`)

When a run **succeeds and has no stored V2 artifact**, the response says so without changing the status code (in the body of `/set`, `/v1/schema/compile` and the pipeline routes):

```json
"evidence_v2": {"stored": false, "code": "V2_NOT_BUILT"}
```

| `code` | When |
|---|---|
| `V2_NOT_BUILT` | recording is on and no artifact can be built (for example the run has a native step, `cic.artifact.sign` included) |
| `V2_NOT_STORED` | the artifact was built and storing it failed, on a run with no authority of an external effect and no composed inputs, and not (an evaluating step together with `CIC_EVIDENCE_REQUIRED=true`); this includes other runs with `CIC_EVIDENCE_REQUIRED=true`, which requires the V1 record |
| `V2_NOT_ENABLED` | recording is off and the run used `cic.artifact.sign` |

The absence of the field is **no** evidence: with recording off the other runs do not get it. The `proof` field is independent and is about the V1 record.

### Migrating from the earlier behaviour (breaking change)

- With `CIC_ABI_GENERIC_DISPATCH=true`, a provider step that ran without V2 recording now fails with `EVIDENCE_NOT_RECORDABLE`. Set `CIC_TRACE_V2_DIR` to a writable, retained directory before starting.
- A workflow mixing native and provider steps is refused; run them as separate workflows.
- The response body can carry the new optional `evidence_v2` field; a client reading with a strict schema has to add it.
- Evidence lost after a send is 503 `evidence_required`; do not configure a client to retry it automatically.
- `/v1/schema/compile`, `/v1/schemas/pipeline` and `/v1/repo/ci` used to answer 500 `internal_error` for a refusal and for a lost record; they now answer 400 and 503 `evidence_required` like `/set`. The `error` text of a 500 now starts with the name of the operation, on `/set` too: `Workflow execution failed: …` replaces `Internal server error: …`. The other three routes did not report `proof` before.

### Which native components run

A native component runs in the relay process and records no host interaction. It runs only if it is on the list below; any other one, including one nobody has classified, refuses the whole workflow before its first step (`NATIVE_EFFECT_NOT_RECORDED`). No principal, effect policy or setting changes that.

| Component | Runs | Why |
|---|---|---|
| `core.test@1.0`, `cic.source.assert@1.0`, `cic.schema.build@1.0`, `cert.selfsigned@1.0` | yes | computes inside the process |
| `cic.artifact.sign@1.0` | yes, with a token | the one exception, see below |
| `http@1.0` | only under the conditions above | `NATIVE_HTTP_NOT_AUTHORIZED` |
| `cic.pipeline.start@1.0` | no | `NATIVE_GIT_NOT_RECORDED` |
| `ci.build@1.0`, `cic.pipeline.test@1.0`, `cic.pipeline.validate@1.0`, `cic.pipeline.release@1.0`, `cic.repo.build@1.0` | no | they run programs on the host or in a container; `NATIVE_EFFECT_NOT_RECORDED` |

**The signing exception.** `cic.artifact.sign@1.0` has an effect outside the process: it asks the Vault Transit key named by `CIC_VAULT_MOUNT` / `CIC_VAULT_KEY` for a signature. That is the same key the audit recorder signs with. The component always hands Vault the 71 characters `sha256:<64 hex>` of the `raw_artifact` it was given; the recorder hands it the 32-byte digest of its manifest. Signing and verification both let Vault hash the input (no `prehashed`), so a signature of the component verifies only for that 71-character text and does not verify as a record. This rests on those three facts together; changing any of them needs this argument again. The ProofTrace V2 attestation does not use this key: it is signed with the recorder key file (Ed25519). **What can be signed is not restricted beyond that:** any non-empty `raw_artifact` of an authenticated caller, in any workflow. No host interaction records the signature. A native step has no executed identity, so **no ProofTrace V2 artifact is built for the whole such run**, and beside a provider step the workflow is refused; a signature from this component is no evidence of how the artifact was produced. The exception is for this identifier only.

**Scope of this release with the exception.** It is accepted for an isolated demonstration of semantic processing and of the proof chain, with test keys. It is **not** a basis for trusted module authentication or for an enterprise trust infrastructure: do not configure a production key. An authenticated caller is not thereby entitled to every signature; a separate key and a separate authorization contract for artifact signing are required first.

**Refusals leave no artifact.** A workflow refused with `NATIVE_GIT_NOT_RECORDED`, `NATIVE_HTTP_NOT_AUTHORIZED`, `NATIVE_EFFECT_NOT_RECORDED` or `EVIDENCE_NOT_RECORDABLE` produces no ProofTrace V2 artifact: the refusal is in the response and the log only. This is a known limit.

**Breaking change.** `ci.build` and the pipeline build steps no longer run, so this release has no build executor.

### Refusals of `cic-flow.send` by the step's authority

The relay puts the authorized operation, effect and host boundary of the step on the call; the guest can not set them. A send outside them leaves nothing and is answered with one of these codes:

| Code | When |
|---|---|
| `STEP_NOT_AUTHORIZED` | the call has no authorized step, or the step's host boundary is not `sign+send` |
| `STEP_OPERATION_MISMATCH` | the intent names another operation than the authorized step |
| `STEP_EFFECT_MISMATCH` | an `external-read` step sends anything but `GET` or `HEAD` without a body; a `local` step sends at all; or a header (`X-HTTP-Method`, `X-HTTP-Method-Override`, `X-Method-Override`) would change the method |

These codes extend the response schema published for `cic-flow.send`; a client that validates against it has to accept them.

### `CIC_BUILD_DIR` must be shared with the builder container

The relay clones the repository into this directory and then runs
`docker exec <builder_container> make <target>`. The builder container is a
separate container: if it does not mount the **same host path**, it cannot see
the clone, and `make` runs against an empty or stale directory.

The builder's working directory must also be the clone path, because the relay
invokes `docker exec` without `-w`.

### Vault

Two failure modes look similar but are not:

- **No `VAULT_TOKEN`** — the relay starts normally and logs
  `ProofTrace recording disabled`. Everything works except that no signed trace
  is produced. `make relay.status` reports this explicitly.
- **Token present but not authorised for `CIC_VAULT_KEY`** — the run fails at
  the signing step with a Vault `403 permission denied`. A token can be
  perfectly valid and still lack permission on that particular key.

Vault normally runs on the host. The container is on a bridge network, so
`127.0.0.1` does not reach it; the service declares
`host.docker.internal:host-gateway` for this, so use
`VAULT_ADDR=https://host.docker.internal:<port>`.

## What the image bakes in

These were the pitfalls of the hand-assembled setup, and each is now handled in
the image rather than by the operator:

| Symptom | Cause | Handled by |
|---|---|---|
| `error obtaining VCS status: exit status 128` | Go's VCS stamping fails when the build context has no usable `.git` (CI checkouts, read-only mounts) | `-buildvcs=false` in the build stage |
| `git clone … detected dubious ownership` | The clone target is owned by a different uid than the process | `/etc/gitconfig` with `safe.directory = *`, `GIT_CONFIG_GLOBAL` set. The env-var form (`GIT_CONFIG_COUNT`/`KEY_0`/`VALUE_0`) does **not** work here |
| `docker exec: executable file not found in $PATH` | The pipeline shells out to `docker`, which a Go base image does not have | docker **client** copied from `docker:28-cli`; the daemon is the host's via the mounted socket |
| `mkdir /var/lib/cic-relay: permission denied` | The audit recorder needs a writable path | Directory created in the image, exposed as a volume |
| `cic.pipeline.start: build_dir is required` | No default build directory | `CIC_SCHEMA_BUILD_DIR=/build` |
| `cic.pipeline.test: builder_container is required` | No default builder container | `CIC_BUILDER_CONTAINER` in the compose service |

## Notes

- The service is behind the `relay` compose profile, so it does not start with
  `docker compose up -d` and the existing build/tooling stack is unaffected.
- The image ships no `curl`/`wget` and declares no `HEALTHCHECK`; poll
  `/healthz` and `/readyz` from outside, as `make relay.up` does.
- `CommitHash` / `SourceTreeHash` build args describe the **relay's own** source.
  They only reach a ProofTrace when a run carries no repository of its own —
  see [source-provenance.md](source-provenance.md).
