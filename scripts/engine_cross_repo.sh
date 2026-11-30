#!/usr/bin/env bash
# Cross-repository acceptance of the evaluator boundary: build the REAL evaluator from the Engine repository at a pinned commit and
# run the Relay client's acceptance tests against that binary. Fails (never skips) if the tests did not run.
#   usage: engine_cross_repo.sh <engine-repo-dir> <engine-commit> [go-image]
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
      -e CIC_ENGINE_BIN=/e/cic-primitive-eval -e CIC_ENGINE_CORPUS=/e/conformance/differential/verdict \
      -v "$WORK:/e:ro" -v "$REPO:/src" -w /src "$IMAGE" go test -count=1 -v -run 'TestTheRealEngine' ./pkg/enginecli/ 2>&1) || { echo "$OUT"; exit 1; }
echo "$OUT"
if echo "$OUT" | grep -q -- '--- SKIP'; then echo "FAIL: the acceptance tests were skipped" >&2; exit 1; fi
[ "$(echo "$OUT" | grep -c -- '--- PASS: TestTheRealEngine')" -ge 2 ] || { echo "FAIL: fewer acceptance tests passed than expected" >&2; exit 1; }
echo "ENGINE CROSS-REPO ACCEPTANCE: PASS"
