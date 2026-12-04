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
# 4. runs the module's committed wasm through this repository's send boundary (cmd/relay TestRealOracleModule_*): a stub provider
#    answers, the host signs with a stub signer, retains the answer and the verifier checks the evidence.
# Everything runs in pinned images; nothing is signed with a real key and nothing leaves the machine.
set -euo pipefail

# check_output <go-test-output-file>: the acceptance counts only if the producer-made bundle test RAN and PASSED. A skipped test
# (the bundle was not provided) or a missing one is a failure, never a silent pass.
check_output() {
	local f="$1"
	if ! grep -q -- '^--- PASS: TestInt04_ProducedReleasesThroughAdmission' "$f"; then
		echo "o1_int04_acceptance: the producer-to-admission test did not pass" >&2
		return 1
	fi
	if grep -qE -- '^--- (SKIP|FAIL)|^SKIP|--- SKIP' "$f"; then
		echo "o1_int04_acceptance: the producer-to-admission test was skipped or failed" >&2
		return 1
	fi
	for n in 12; do
		[ "$(grep -c -- '^    --- PASS: TestInt04_ProducedReleasesThroughAdmission/' "$f")" -eq "$n" ] || {
			echo "o1_int04_acceptance: expected $n passing cases (2 accepted + 10 refused)" >&2
			return 1
		}
	done
}
# check_module_output <go-test-output-file>: both real-module tests RAN and PASSED, none skipped.
check_module_output() {
	local f="$1" t
	for t in ObserveThroughTheSendBoundary AnUnboundResourceIsNotRead; do
		grep -q -- "^--- PASS: TestRealOracleModule_$t " "$f" || {
			echo "o1_int04_acceptance: the real module test $t did not pass" >&2
			return 1
		}
	done
	if grep -qE -- '^--- (SKIP|FAIL)|--- SKIP' "$f"; then
		echo "o1_int04_acceptance: a real module test was skipped or failed" >&2
		return 1
	fi
}
if [ "${1:-}" = "--check-module-output" ]; then
	check_module_output "${2:?usage: --check-module-output <file>}"
	exit $?
fi
if [ "${1:-}" = "--check-output" ]; then
	check_output "${2:?usage: --check-output <file>}"
	exit $?
fi

MODULE="${1:?usage: o1_int04_acceptance.sh <module checkout>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODULE="$(cd "$MODULE" && pwd)"
# both repositories are pinned: this repository is the checkout the script lives in, the module is named by the caller
if [ -n "${O1_MODULE_COMMIT:-}" ] && [ "$(git -C "$MODULE" rev-parse HEAD)" != "$O1_MODULE_COMMIT" ]; then
	echo "o1_int04_acceptance: the module checkout is $(git -C "$MODULE" rev-parse HEAD), not the pinned $O1_MODULE_COMMIT" >&2
	exit 2
fi
echo "relay  $(git -C "$ROOT" rev-parse HEAD)"
echo "module $(git -C "$MODULE" rev-parse HEAD)"
GO_IMAGE="golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93"
PY_IMAGE="python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b" # python:3.12-slim
CRYPTOGRAPHY="cryptography==46.0.2"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

"$ROOT/scripts/o1_build_tools.sh" "$WORK/tools" >"$WORK/provenance.log"
WASMCANON="$WORK/tools/a/wasmcanon"
"$WASMCANON" version

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONUSERBASE=/tmp/pyu -e PYTHONPATH=/m \
	-e CRYPTOGRAPHY="$CRYPTOGRAPHY" -v "$MODULE:/m:ro" -v "$WORK:/w" -w /m "$PY_IMAGE" sh -c '
		pip install -q --user "$CRYPTOGRAPHY" >/dev/null 2>&1
		python tests/int04/make_bundle.py /w/tools/a/wasmcanon module/module.wasm project.yaml /w/int04-bundle.json'

python3 - "$WORK/int04-bundle.json" <<'PY'
import json, sys
cases = json.load(open(sys.argv[1]))["cases"]
accepted = sum(1 for c in cases if c["expect"] is None)
refused = len(cases) - accepted
if (accepted, refused) != (2, 10):
    sys.exit(f"the bundle holds {accepted} accepted and {refused} refused cases, expected 2 and 10")
PY

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod -e CIC_INT04_BUNDLE=/w/int04-bundle.json \
	-v "$ROOT:/src:ro" -v "$WORK:/w:ro" -w /src "$GO_IMAGE" \
	go test -count=1 -v -run 'TestInt04_ProducedReleasesThroughAdmission' ./cmd/relay/ >"$WORK/go-test.out" 2>&1 || {
	cat "$WORK/go-test.out" >&2
	exit 1
}
grep -E '^(---|    ---|ok|FAIL|PASS)' "$WORK/go-test.out"
check_output "$WORK/go-test.out"

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod -e CIC_ORACLE_MODULE=/m \
	-v "$ROOT:/src:ro" -v "$MODULE:/m:ro" -w /src "$GO_IMAGE" \
	go test -count=1 -v -run 'TestRealOracleModule' ./cmd/relay/ >"$WORK/module-test.out" 2>&1 || {
	cat "$WORK/module-test.out" >&2
	exit 1
}
grep -E '^(---|ok|FAIL|PASS)|module raw' "$WORK/module-test.out"
check_module_output "$WORK/module-test.out"
