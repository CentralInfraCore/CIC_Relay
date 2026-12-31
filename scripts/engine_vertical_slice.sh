#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
# The WP4 acceptance with the REAL evaluator: build it twice from the Engine repository at a pinned commit and require one
# binary, build the binding module twice likewise, run the Relay's end-to-end tests that execute the module in the
# production runtime and sign the chain, then judge the exported runs with the o1verify command in separate processes.
# The composed-input acceptance runs here too: the REAL Oracle module (its committed wasm at a pinned commit, a stub
# provider) with the same evaluator. Fails (never skips) if a test did not run or the module was not given.
#   usage: engine_vertical_slice.sh <engine-repo-dir> <engine-commit> [go-image]
#   ORACLE_MODULE_DIR, ORACLE_MODULE_COMMIT: required, the checkout of cic-module-oracle-cloud and the commit to take
#   DOCKER_GO_FLAGS: extra `docker run` flags (e.g. module and build cache volumes)
#   ENGINE_SHA256:   the expected sha256:<hex> of the engine binary; if set, another binary fails
#   WP4_OUT:         a new directory the packages, digests and test log are copied to
#   V0_MODULE_COMMIT, V0_DEMO_COMMIT: also run all cmd/relay tests with the f04 inputs from v0-module and v0-demo
set -euo pipefail
: "${ORACLE_MODULE_DIR:?the Oracle module checkout is required}" "${ORACLE_MODULE_COMMIT:?the Oracle module commit is required}"
MODULE_DIR=$(cd "$ORACLE_MODULE_DIR" && pwd)
ENGINE_DIR=$(cd "$1" && pwd); COMMIT=$2; IMAGE=${3:-golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93} # golang:1.26.11
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/out/packages"
git -C "$ENGINE_DIR" cat-file -e "$COMMIT^{commit}"
git -C "$MODULE_DIR" cat-file -e "$ORACLE_MODULE_COMMIT^{commit}"
mkdir "$WORK/module"; git -C "$MODULE_DIR" archive "$ORACLE_MODULE_COMMIT" | tar -x -C "$WORK/module"
test -s "$WORK/module/module/module.wasm" && test -s "$WORK/module/project.yaml"
echo "oracle module commit: $ORACLE_MODULE_COMMIT"
echo "oracle module wasm: sha256:$(sha256sum "$WORK/module/module/module.wasm" | cut -d' ' -f1)"
go_in() { # <mounted dir> <workdir> <command>
  # shellcheck disable=SC2086
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
    ${DOCKER_GO_FLAGS:-} -v "$1:/w" -v "$REPO:/src:ro" -w "$2" "$IMAGE" sh -c "$3"
}
for n in 1 2; do
  mkdir "$WORK/engine$n"; git -C "$ENGINE_DIR" archive "$COMMIT" | tar -x -C "$WORK/engine$n"
  go_in "$WORK/engine$n" /w/go 'go build -trimpath -o /w/cic-primitive-eval ./cmd/cic-primitive-eval'
done
cmp "$WORK/engine1/cic-primitive-eval" "$WORK/engine2/cic-primitive-eval" || { echo "FAIL: the engine build is not reproducible" >&2; exit 1; }
ENGINE_GOT="sha256:$(sha256sum "$WORK/engine1/cic-primitive-eval" | cut -d' ' -f1)"
echo "engine commit: $COMMIT"; echo "engine binary: $ENGINE_GOT"
if [ -n "${ENGINE_SHA256:-}" ] && [ "$ENGINE_GOT" != "$ENGINE_SHA256" ]; then
  echo "FAIL: the engine binary is not the pinned $ENGINE_SHA256" >&2; exit 1
fi
for n in 1 2; do
  mkdir "$WORK/tools$n"
  go_in "$WORK/tools$n" /src 'GOOS=wasip1 GOARCH=wasm go build -trimpath -buildmode=c-shared -o /w/bind.wasm ./cmd/cic-bind-module && GOOS=wasip1 GOARCH=wasm go build -trimpath -buildmode=c-shared -o /w/reference.wasm ./cmd/cic-reference-module && go build -trimpath -o /w/o1verify ./cmd/o1verify'
done
cmp "$WORK/tools1/bind.wasm" "$WORK/tools2/bind.wasm" || { echo "FAIL: the binding module build is not reproducible" >&2; exit 1; }
cmp "$WORK/tools1/reference.wasm" "$WORK/tools2/reference.wasm" || { echo "FAIL: the reference module build is not reproducible" >&2; exit 1; }
cmp "$WORK/tools1/o1verify" "$WORK/tools2/o1verify" || { echo "FAIL: the verifier build is not reproducible" >&2; exit 1; }
MODULE_GOT="sha256:$(sha256sum "$WORK/tools1/bind.wasm" | cut -d' ' -f1)"
echo "binding module: $MODULE_GOT"
REFERENCE_GOT="sha256:$(sha256sum "$WORK/tools1/reference.wasm" | cut -d' ' -f1)"
echo "reference module: $REFERENCE_GOT"
echo "verifier: sha256:$(sha256sum "$WORK/tools1/o1verify" | cut -d' ' -f1)"
# the tests see the repository read-only; only the packages directory is writable
OUT=$(DOCKER_GO_FLAGS="${DOCKER_GO_FLAGS:-} -v $WORK/engine1:/e:ro -e CIC_ENGINE_BIN=/e/cic-primitive-eval -v $WORK/module:/m:ro -e CIC_ORACLE_MODULE=/m -e CIC_WP4_EXPORT=/w" \
      go_in "$WORK/out/packages" /src 'CGO_ENABLED=0 go test -count=1 -v -run "TestWP4E2E_RealEngine|TestComposedE2E_" ./cmd/relay/ && go test -count=1 -v -run "TestTheRecordOfARealEvaluationVerifies|TestAnAgreeingFieldDoesNotHideAnUnobservedList" ./pkg/boundrecord/' 2>&1) || { echo "$OUT"; exit 1; }
echo "$OUT" | grep -E '^ *--- |^ok|^FAIL'
if echo "$OUT" | grep -q -- '--- SKIP'; then echo "FAIL: an acceptance test was skipped" >&2; exit 1; fi
for t in TestWP4E2E_RealEngineBindingModule TestWP4E2E_RealEngineUngrantedModule TestWP4E2E_RealEngineTwoExecutionsOfOneInput \
         TestWP4E2E_RealEngineSecondBinaryNeedsAPolicyEntry TestWP4E2E_RealEngineAnotherInputWithTheSameVerdict \
         TestWP4E2E_RealEngineObservationOrigin TestComposedE2E_RealEngineAndOracleModule \
         TestTheRecordOfARealEvaluationVerifies TestAnAgreeingFieldDoesNotHideAnUnobservedList; do
  echo "$OUT" | grep -q -- "--- PASS: $t " || { echo "FAIL: $t did not pass" >&2; exit 1; }
done
[ "$(cat "$WORK/out/packages/binding-module.sha256")" = "$MODULE_GOT" ] || { echo "FAIL: the tests ran another binding module" >&2; exit 1; }
[ "$(cat "$WORK/out/packages/reference-module.sha256")" = "$REFERENCE_GOT" ] || { echo "FAIL: the tests ran another reference module" >&2; exit 1; }
python3 -I "$REPO/scripts/wp4_verify_packages.py" "$WORK/out/packages" "$WORK/tools1/o1verify" "$IMAGE" | tee "$WORK/out/verification.txt"
# The legacy module above is still required by WP4. The v0 proposals need a separate WASM.
# Reuse the verified evaluator, without the WP4 export directory or its legacy module mount.
if [[ ${GITHUB_ACTIONS:-} == true || -n ${V0_MODULE_COMMIT:-} || -n ${V0_DEMO_COMMIT:-} ]]; then
  : "${V0_MODULE_COMMIT:?missing v0 module pin}" "${V0_DEMO_COMMIT:?missing v0 demonstration pin}"
  mkdir "$WORK/v0" "$WORK/results"
  git -C "$REPO/v0-module" archive "$V0_MODULE_COMMIT" | tar -x -C "$WORK/v0"
  git -C "$REPO/v0-demo" show "$V0_DEMO_COMMIT:harness/artifacts/oracle-module-e135.wasm" > "$WORK/v0.wasm"
  V0_SHA=3b8bd8f9a9b1cbac287c4e150a1a2d30885ddf5c831e82b9a191be4fee0f389f
  echo "$V0_SHA  $WORK/v0.wasm" | sha256sum -c -
  echo "oracle-v0 module $V0_MODULE_COMMIT demo $V0_DEMO_COMMIT wasm sha256:$V0_SHA" | tee "$WORK/out/oracle-v0.txt"
  DOCKER_GO_FLAGS="${DOCKER_GO_FLAGS:-} -v $WORK/engine1:/e:ro -e CIC_ENGINE_BIN=/e/cic-primitive-eval -v $WORK/v0:/m:ro -e CIC_ORACLE_MODULE=/m -v $WORK/v0.wasm:/v0.wasm:ro -e CIC_ORACLE_WASM=/v0.wasm" \
    go_in "$WORK/results" /src 'go test -list "^Test" ./cmd/relay > /w/tests && go test -count=1 -json ./cmd/relay' \
    > "$WORK/events.jsonl" || { tail -100 "$WORK/events.jsonl" >&2; exit 1; }
  python3 -I "$REPO/scripts/oracle_v0.py" "$WORK/results/tests" < "$WORK/events.jsonl" | tee -a "$WORK/out/oracle-v0.txt"
fi
if [ -n "${WP4_OUT:-}" ]; then
  mkdir "$WP4_OUT"
  if [ -f "$WORK/out/oracle-v0.txt" ]; then
    # the raw events and the test inventory, so the summary can be re-derived from them; the SHA256SUMS below covers them
    cp "$WORK/out/oracle-v0.txt" "$WP4_OUT/"
    cp "$WORK/events.jsonl" "$WP4_OUT/oracle-v0-events.jsonl"
    cp "$WORK/results/tests" "$WP4_OUT/oracle-v0-tests.txt"
  fi
  cp -r "$WORK/out/packages" "$WORK/out/verification.txt" "$WORK/tools1/bind.wasm" "$WORK/tools1/reference.wasm" "$WORK/tools1/o1verify" "$WP4_OUT/"
  echo "$OUT" > "$WP4_OUT/test.log"
  { echo "relay $(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"; echo "engine $COMMIT"; echo "engine-binary $ENGINE_GOT"; echo "oracle-module $ORACLE_MODULE_COMMIT"; echo "image $IMAGE"; } > "$WP4_OUT/provenance.txt"
  (cd "$WP4_OUT" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
fi
echo "WP4 VERTICAL SLICE ACCEPTANCE: PASS"
