#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
# The M1 observation with the REAL relay binary: sign the material for one VCN (synthetic signers), build the module
# release, one POST /set (observe, bind, evaluate), and the independent verifier. The rehearsal and the real run take
# the same path; they differ only in the network, the Vault and the endpoint.
#
#   usage: m1_binary_slice.sh <oracle-module-dir> <engine-binary> <new-output-dir>
#   rehearsal (default): synthetic identifiers, a stand-in provider and a dev Vault on an internal TEST-NET network.
#   real:  M1_REAL=<dir holding target.json and vault.env>, both mode 600. ONE signed GET goes to the real endpoint.
#          vault.env: VAULT_ADDR (https), VAULT_TOKEN, CIC_OCI_SIGN_MOUNT, CIC_OCI_SIGN_KEY, CIC_VAULT_MOUNT, CIC_VAULT_KEY
#          vault-ca.pem (optional, mode 600): the CA of a Vault whose certificate no public CA issued
#          TLS verification is never turned off; the rehearsal runs its Vault on TLS with its own CA, the same way.
#   M1_PLAIN_OUTPUT=1   rehearsal only: allow an output directory outside the encrypted store
#   M1_PREFLIGHT_ONLY=1 stop after the checks
#   DOCKER_GO_FLAGS     extra `docker run` flags for the Go builds (module cache)
#
# Nothing sensitive is written in the clear: the relay works in memory (tmpfs), its configuration is streamed in and its
# results are streamed out by this user into the output directory; no container log, no docker environment holds a value.
set -euo pipefail
umask 077
MODULE=$(cd "$1" && pwd); ENGINE=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); OUT=$3
REPO=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=golang@sha256:18ca4da30c300da23df0aa5a8e4c2bd2d1bffdebdd157069347b9460a121273a # golang:1.26.12, linux/amd64
REAL=${M1_REAL:-}

fail() { echo "PREFLIGHT FAIL: $*" >&2; exit 1; }
encrypted() { [ "$(findmnt -n -o FSTYPE -T "$1")" = fuse.gocryptfs ]; }
preflight() {
  [ -e "$OUT" ] && fail "the output directory exists"
  local parent; parent=$(dirname "$OUT"); [ -d "$parent" ] || fail "no parent of the output directory"
  if [ -n "$REAL" ]; then
    [ -z "${M1_PLAIN_OUTPUT:-}" ] || fail "M1_PLAIN_OUTPUT is for rehearsals"
    encrypted "$parent" || fail "the output is not in the encrypted store"
    for f in target.json vault.env; do
      [ -f "$REAL/$f" ] || fail "$f is missing"
      [ "$(stat -c %a "$REAL/$f")" = 600 ] || fail "$f is not mode 600"
    done
    encrypted "$REAL" || fail "the configuration is not in the encrypted store"
    [ ! -e "$REAL/vault-ca.pem" ] || [ "$(stat -c %a "$REAL/vault-ca.pem")" = 600 ] || fail "vault-ca.pem is not mode 600"
    grep -q '^VAULT_ADDR=https://' "$REAL/vault.env" || fail "VAULT_ADDR is not an https address"
    ! grep -qi 'SKIP_VERIFY' "$REAL/vault.env" || fail "TLS verification cannot be turned off"
    # swap holds what tmpfs and the processes hold: it must be off, or on an encrypted device
    local name
    while read -r name; do
      [ -z "$name" ] && continue
      [ "$(lsblk -n -o TYPE "$name" 2>/dev/null | head -1)" = crypt ] || fail "swap $name is not encrypted"
    done < <(swapon --noheadings --show=NAME)
  elif [ -z "${M1_PLAIN_OUTPUT:-}" ]; then
    encrypted "$parent" || fail "the output is not in the encrypted store (M1_PLAIN_OUTPUT=1 for a plain rehearsal)"
  fi
  echo "preflight ok ($([ -n "$REAL" ] && echo real || echo rehearsal), output $(findmnt -n -o FSTYPE -T "$parent"))"
}
preflight
[ -z "${M1_PREFLIGHT_ONLY:-}" ] || exit 0

mkdir "$OUT"; OUT=$(cd "$OUT" && pwd); mkdir "$OUT/run" "$OUT/log" "$OUT/release"
BUILD=$(mktemp -d); mkdir "$BUILD/bin"   # binaries and, in a rehearsal, the stand-in's synthetic answer
ID=m1-slice-$$
cleanup() {
  docker rm -f "$ID-relay" "$ID-stub" "$ID-vault" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
  rm -rf "$BUILD"
}
trap cleanup EXIT

go_run() { # <docker args...> -- <command>
  local args=()
  while [ "$1" != -- ]; do args+=("$1"); shift; done; shift
  # shellcheck disable=SC2086
  docker run --rm -i --log-driver none --ulimit core=0 -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false \
    -e GOTOOLCHAIN=local -e CGO_ENABLED=0 ${DOCKER_GO_FLAGS:-} -v "$REPO:/src:ro" -w /src "${args[@]}" "$IMAGE" sh -c "$1"
}
go_run -v "$BUILD/bin:/b" -- 'go build -trimpath -o /b/relay ./cmd/relay && go build -trimpath -o /b/o1verify ./cmd/o1verify' </dev/null

# --- the material for this one object ---
if [ -n "$REAL" ]; then
  TARGET=$REAL/target.json
else
  TARGET=$OUT/target.json
  r() { head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
  printf '{"region":"eu-frankfurt-1","resource_id":"ocid1.vcn.oc1.eu-frankfurt-1.%s","scope_id":"ocid1.compartment.oc1..%s","tenancy_id":"ocid1.tenancy.oc1..%s","user_id":"ocid1.user.oc1..%s","fingerprint":"%s"}' \
    "$(r)" "$(r)" "$(r)" "$(r)" "$(r | sed 's/../&:/g; s/:$//')" >"$TARGET"
fi
python3 -I "$REPO/scripts/m1_real_input.py" "$TARGET" "$OUT/vectors.json"
go_run --tmpfs /o:mode=1777 -v "$MODULE:/m:ro" -v "$ENGINE:/e:ro" -- \
  'umask 077; cat >/o/vectors.json && CIC_M1_VECTORS=/o/vectors.json CIC_M1_RELEASE_OUT=/o/release CIC_ORACLE_MODULE=/m CIC_ENGINE_BIN=/e go test -count=1 -run TestM1WriteSyntheticRelease ./cmd/relay/ >&2 && tar -C /o/release -cf - .' \
  <"$OUT/vectors.json" | tar -x -C "$OUT/release"
R=$OUT/release
val() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$R/env.json" "$1"; }
APITOKEN=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')

# --- the surroundings: the only part that differs between the rehearsal and the real run ---
NET=(); VAULT_LINES=; VAULT_CA=
if [ -n "$REAL" ]; then
  NET=(--add-host=host.docker.internal:host-gateway)
  [ ! -f "$REAL/vault-ca.pem" ] || VAULT_CA=$REAL/vault-ca.pem
  VAULT_LINES=$(grep -E '^(VAULT_ADDR|VAULT_TOKEN|CIC_OCI_SIGN_MOUNT|CIC_OCI_SIGN_KEY|CIC_VAULT_MOUNT|CIC_VAULT_KEY)=' "$REAL/vault.env")
else
  VTOKEN=$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')
  docker network create --internal --subnet 198.51.100.0/24 "$ID" >/dev/null
  NET=(--network "$ID")
  docker run -d --name "$ID-vault" --network "$ID" --network-alias vault --cap-add IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID="$VTOKEN" \
    --tmpfs /certs:mode=1777 hashicorp/vault:2.0.3 \
    server -dev -dev-tls -dev-tls-cert-dir=/certs -dev-tls-san=vault -dev-listen-address=0.0.0.0:8200 >/dev/null
  V() { docker exec -i -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/certs/vault-ca.pem -e VAULT_TOKEN="$VTOKEN" "$ID-vault" vault "$@"; }
  for _ in $(seq 1 30); do V status >/dev/null 2>&1 && break; sleep 1; done
  VAULT_CA=$BUILD/vault-ca.pem; docker exec "$ID-vault" cat /certs/vault-ca.pem >"$VAULT_CA"
  V secrets enable transit >/dev/null
  V write transit/keys/oci-read type=rsa-2048 exportable=false >/dev/null
  V write transit/keys/proof-sign type=ecdsa-p256 exportable=false >/dev/null
  printf 'path "transit/sign/oci-read" { capabilities=["update"] }\npath "transit/keys/oci-read" { capabilities=["read"] }\n' | V policy write m1 - >/dev/null
  printf 'path "transit/sign/proof-sign" { capabilities=["update"] }\npath "transit/sign/proof-sign/*" { capabilities=["update"] }\npath "transit/keys/proof-sign" { capabilities=["read"] }\n' | V policy write m1-record - >/dev/null
  NARROW=$(V token create -policy=m1 -policy=m1-record -no-default-policy -field=token)
  V read -field=keys -format=json transit/keys/oci-read >"$OUT/run/oci-public-key.json"
  VAULT_LINES=$(printf 'VAULT_ADDR=https://vault:8200\nVAULT_TOKEN=%s\nCIC_OCI_SIGN_MOUNT=transit\nCIC_OCI_SIGN_KEY=oci-read\nCIC_VAULT_MOUNT=transit\nCIC_VAULT_KEY=proof-sign\nSSL_CERT_FILE=/pki/stub-ca.pem\n' "$NARROW")
  cp -r "$R/stub" "$BUILD/stub"; cp "$R/stub/ca.pem" "$R/pki/stub-ca.pem"
  cat >"$BUILD/stub.py" <<'PY'
import http.server, json, ssl, sys
answer = open("/stub/" + sys.argv[1] + ".json", "rb").read()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/log/stub-requests.jsonl", "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}}) + "\n")
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(answer)))
        self.send_header("etag", "e1")
        self.send_header("opc-request-id", "r1")
        self.end_headers()
        self.wfile.write(answer)
s = http.server.HTTPServer(("0.0.0.0", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("/stub/server.pem")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
  mkdir "$BUILD/log"
  docker run -d --name "$ID-stub" --network "$ID" --network-alias "$(val HOST)" -v "$BUILD/stub:/stub:ro" -v "$BUILD/log:/log" -v "$BUILD/stub.py:/stub.py:ro" \
    python:3.11 python3 -I /stub.py "${M1_ANSWER:-conformant}" >/dev/null
fi

# --- the relay, in memory ---
T="rw,mode=0700,uid=$(id -u),gid=$(id -g)"
docker run -d --name "$ID-relay" "${NET[@]}" --log-driver none --ulimit core=0 --read-only -u "$(id -u):$(id -g)" \
  -e HTTP_PROXY= -e HTTPS_PROXY= -e http_proxy= -e https_proxy= \
  --tmpfs "/run-m1:$T" --tmpfs "/etc/cic-relay/components.d:$T" --tmpfs "/operator:$T" --tmpfs "/pki:$T" --tmpfs "/secret:$T" --tmpfs "/tmp:$T" \
  -v "$BUILD/bin:/bin-m1:ro" -v "$ENGINE:/engine:ro" -w /run-m1 -e HOME=/tmp "$IMAGE" \
  sh -c 'umask 077; mkdir state trace audit; while [ ! -f /secret/go ]; do sleep 0.2; done; set -a; . /secret/env; set +a; exec /bin-m1/relay >/run-m1/relay.log 2>&1' >/dev/null
push() { tar -C "$1" -cf - . | docker exec -i "$ID-relay" tar -C "$2" --no-same-owner --no-overwrite-dir -xf -; }
push "$R/components" /etc/cic-relay/components.d
push "$R/operator" /operator
push "$R/pki" /pki
[ -z "$VAULT_CA" ] || docker exec -i "$ID-relay" sh -c 'cat >/pki/vault-ca.pem' <"$VAULT_CA"
{
  cat <<ENV
CIC_TRUST_MODE=prod
CIC_CRL_REQUIRED_ISSUERS=none
CIC_PLATFORM_CA_BUNDLE=/pki/platform-ca.pem
CIC_SOURCE_CA_BUNDLE=/pki/source-ca.pem
CIC_TRUST_BUNDLE=/operator/trust-bundle.json
CIC_TRUST_BUNDLE_PIN=$(val CIC_TRUST_BUNDLE_PIN)
CIC_TRUST_BUNDLE_STATE=/run-m1/state/trust-bundle.state
CIC_ABI_OPERATOR_CONFIG=/operator/operator.json
CIC_ABI_GENERIC_DISPATCH=true
CIC_ABI_ALLOWED_EFFECTS=local,external-read
CIC_HOSTSIGN_POLICY=/operator/send-policy.json
CIC_REALIZATION_CONTEXT=/operator/realization.json
CIC_REALIZATION_CONTEXT_PIN=$(val CIC_REALIZATION_CONTEXT_PIN)
CIC_EVALUATOR_PATH=/engine
CIC_EVALUATOR_SHA256=$(val CIC_EVALUATOR_SHA256)
CIC_EVALUATOR_POLICY=/operator/evaluator-policy.json
CIC_EVIDENCE_REQUIRED=true
CIC_TRACE_V2_DIR=/run-m1/trace
CIC_TRACE_V2_RECORDER_KEY=/operator/recorder.pem
CIC_AUDIT_REPO_PATH=/run-m1/audit
CIC_OCI_SIGN_KEY_ID=$(val KEY_ID)
CIC_API_TOKEN=$APITOKEN
CIC_API_PRINCIPAL_ID=observer-1
CIC_API_PRINCIPAL_TYPE=service
ENV
  printf '%s\n' "$VAULT_LINES"
  [ -z "$VAULT_CA" ] || echo VAULT_CACERT=/pki/vault-ca.pem
} | docker exec -i "$ID-relay" sh -c 'cat >/secret/env'
printf 'Authorization: Bearer %s\n' "$APITOKEN" | docker exec -i "$ID-relay" sh -c 'cat >/secret/auth && touch /secret/go'

collect() { docker exec "$ID-relay" tar -C /run-m1 -cf - . 2>/dev/null | tar -x -C "$OUT/run"; [ ! -d "$BUILD/log" ] || cp "$BUILD/log/"* "$OUT/log/" 2>/dev/null || true; }
UP=
for _ in $(seq 1 60); do
  docker exec "$ID-relay" curl -s -o /dev/null http://127.0.0.1:8080/ 2>/dev/null && { UP=1; break; }
  docker exec "$ID-relay" grep -q '"level":"fatal"' /run-m1/relay.log 2>/dev/null && break
  sleep 1
done
[ -n "$UP" ] || { collect || true; grep -E '"level":"fatal"' "$OUT/run/relay.log" 2>/dev/null | head -3 >&2; echo "FAIL: the relay did not come up" >&2; exit 1; }
CODE=$(docker exec -i "$ID-relay" curl -s -o /run-m1/response.json -w '%{http_code}' -H @/secret/auth -H 'Content-Type: application/json' \
  --data-binary @- http://127.0.0.1:8080/set <"$R/request.json")
echo "POST /set: HTTP $CODE"
collect
cp "$BUILD/bin/o1verify" "$OUT/o1verify"
[ "$CODE" = 200 ] || { echo "FAIL: see run/response.json and run/relay.log in the output" >&2; exit 1; }
python3 -I -B "$REPO/scripts/m1_check_run.py" "$OUT" "$REPO" "$OUT/o1verify"
