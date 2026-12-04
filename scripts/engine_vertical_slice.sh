#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
# The WP4 vertical slice with the REAL evaluator: build it from the Engine repository at a pinned commit, then run the Relay's
# end-to-end tests that compile the binding module, run it in the production runtime and verify the signed chain. Fails (never
# skips) if a test did not run.
#   usage: engine_vertical_slice.sh <engine-repo-dir> <engine-commit> [go-image]
#   DOCKER_GO_FLAGS: extra `docker run` flags (e.g. module and build cache volumes)
set -euo pipefail
ENGINE_DIR=$(cd "$1" && pwd); COMMIT=$2; IMAGE=${3:-golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93} # golang:1.26.11
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
git -C "$ENGINE_DIR" cat-file -e "$COMMIT^{commit}"
git -C "$ENGINE_DIR" archive "$COMMIT" | tar -x -C "$WORK"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  -v "$WORK:/e" -w /e/go "$IMAGE" go build -trimpath -o /e/cic-primitive-eval ./cmd/cic-primitive-eval
echo "engine commit: $COMMIT"; echo "engine binary sha256: $(sha256sum "$WORK/cic-primitive-eval" | cut -d' ' -f1)"
REPO=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC2086
OUT=$(docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local ${DOCKER_GO_FLAGS:-} \
      -e CIC_ENGINE_BIN=/e/cic-primitive-eval -v "$WORK:/e:ro" -v "$REPO:/src" -w /src "$IMAGE" \
      sh -c 'go test -count=1 -v -run "TestWP4E2E_RealEngine" ./cmd/relay/ && go test -count=1 -v -run "TestTheRecordOfARealEvaluationVerifies" ./pkg/boundrecord/' 2>&1) || { echo "$OUT"; exit 1; }
echo "$OUT" | grep -E '^ *--- |^ok|^FAIL'
if echo "$OUT" | grep -q -- '--- SKIP'; then echo "FAIL: an acceptance test was skipped" >&2; exit 1; fi
for t in TestWP4E2E_RealEngineBindingModule TestWP4E2E_RealEngineUngrantedModule TestWP4E2E_RealEngineTwoExecutionsOfOneInput \
         TestWP4E2E_RealEngineSecondBinaryNeedsAPolicyEntry TestTheRecordOfARealEvaluationVerifies; do
  echo "$OUT" | grep -q -- "--- PASS: $t " || { echo "FAIL: $t did not pass" >&2; exit 1; }
done
echo "WP4 VERTICAL SLICE ACCEPTANCE: PASS"
