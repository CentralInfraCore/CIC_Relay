#!/usr/bin/env bash
# O-1 INT-04/INT-13: the cross-repository acceptance as ONE reproducible command.
#
#   scripts/o1_int04_acceptance.sh <path-to-cic-module-oracle-cloud-checkout>
#
# 1. builds the pinned wasmcanon command (scripts/o1_build_tools.sh: reproducible, in the pinned Go image);
# 2. runs the module's REAL release producer (tools/releaselib, with the executed bytes taken from that command) over the module's
#    committed wasm and manifest, with test keys, producing two accepted and ten refused releases;
# 3. runs this repository's REAL admission (verifyEnvelope) over that bundle (cmd/relay TestInt04_*), which is otherwise skipped
#    because the bundle is another repository's output.
# Everything runs in pinned images; nothing is signed with a real key and nothing leaves the machine.
set -euo pipefail

MODULE="${1:?usage: o1_int04_acceptance.sh <module checkout>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODULE="$(cd "$MODULE" && pwd)"
GO_IMAGE="golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93"
PY_IMAGE="python:3.12-slim"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

"$ROOT/scripts/o1_build_tools.sh" "$WORK/tools" >"$WORK/provenance.log"
WASMCANON="$WORK/tools/a/wasmcanon"
"$WASMCANON" version

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONUSERBASE=/tmp/pyu -e PYTHONPATH=/m \
	-v "$MODULE:/m:ro" -v "$WORK:/w" -w /m "$PY_IMAGE" sh -c '
		pip install -q --user cryptography==46.0.2 >/dev/null 2>&1
		python tests/int04/make_bundle.py /w/tools/a/wasmcanon module/module.wasm project.yaml /w/int04-bundle.json'

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod -e CIC_INT04_BUNDLE=/w/int04-bundle.json \
	-v "$ROOT:/src:ro" -v "$WORK:/w:ro" -w /src "$GO_IMAGE" \
	go test -count=1 -v -run 'TestInt04_ProducedReleasesThroughAdmission' ./cmd/relay/ | grep -E '^(---|ok|FAIL|PASS)'
