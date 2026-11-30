#!/usr/bin/env bash
# Reproduce the fixture-based PoC baseline from public repositories at pinned commits, without any merge and without any credential.
#
#   scripts/poc_reproduce.sh <empty-work-dir>
#
# Needs: git, docker, network access to github.com. Every Go step runs in the digest-pinned image of scripts/poc-baseline.env.
# It writes <work-dir>/REPORT.md: the commit of every repository, each step's result, and the sha256 of the evaluator binary.
# Nothing is signed with a real key; the test keys are public constants. A failed or skipped step makes the whole run fail.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=poc-baseline.env
. "$HERE/scripts/poc-baseline.env"
WORK="${1:?usage: poc_reproduce.sh <empty work dir>}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
[ -z "$(ls -A "$WORK")" ] || { echo "the work directory must be empty: $WORK" >&2; exit 2; }
REPORT="$WORK/REPORT.md"
RELAY_COMMIT="$(git -C "$HERE" rev-parse HEAD)"
[ -z "$(git -C "$HERE" status --porcelain)" ] || { echo "the Relay checkout has local changes; the report would not describe it" >&2; exit 2; }

fetch_pinned() { # <repository> <commit> <dir>
	git init -q "$3"
	git -C "$3" fetch -q --depth 1 "https://github.com/$1.git" "$2"
	git -C "$3" checkout -q FETCH_HEAD
	[ "$(git -C "$3" rev-parse HEAD)" = "$2" ] || { echo "fetched $(git -C "$3" rev-parse HEAD), pinned $2" >&2; exit 2; }
}
fetch_pinned "$MODULE_REPOSITORY" "$MODULE_COMMIT" "$WORK/module"
fetch_pinned "$ENGINE_REPOSITORY" "$ENGINE_COMMIT" "$WORK/engine"

RESULTS=()
step() { # <name> <command...>
	local name="$1"; shift
	echo "=== $name"
	if "$@" >"$WORK/$name.log" 2>&1; then RESULTS+=("| $name | PASS |"); echo "PASS $name"; else RESULTS+=("| $name | FAIL (see $name.log) |"); echo "FAIL $name" >&2; fi
}

go_in_image() { docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local -e GOMODCACHE=/tmp/gomod -e GOCACHE=/tmp/gocache \
	-v "$HERE:/src" -w /src "$GO_IMAGE" "$@"; }
step relay-vet-and-unit-tests go_in_image sh -c 'go vet ./... && go test -count=1 ./...'
step o1-cross-repo-producer-to-admission env O1_MODULE_COMMIT="$MODULE_COMMIT" "$HERE/scripts/o1_int04_acceptance.sh" "$WORK/module"
step engine-cross-repo-evaluator-boundary "$HERE/scripts/engine_cross_repo.sh" "$WORK/engine" "$ENGINE_COMMIT" "$GO_IMAGE"

BIN_SHA="$(grep -o 'engine binary sha256: [0-9a-f]*' "$WORK/engine-cross-repo-evaluator-boundary.log" | head -1 | cut -d' ' -f4 || true)"
{
	echo "# PoC baseline reproduction"
	echo
	echo "Run at $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -sr)."
	echo
	echo "| repository | commit |"; echo "|---|---|"
	echo "| CentralInfraCore/CIC_Relay (this checkout) | $RELAY_COMMIT |"
	echo "| $MODULE_REPOSITORY | $MODULE_COMMIT |"
	echo "| $ENGINE_REPOSITORY | $ENGINE_COMMIT |"
	echo "| $REGISTRY_REPOSITORY (policy-change check, not run here) | $REGISTRY_POLICY_CHECK_COMMIT |"
	echo "| $REGISTRY_REPOSITORY (main, measured for CICYAMLv1) | $REGISTRY_MAIN_MEASURED |"
	echo "| $FORMS_REPOSITORY (pin of the Forms survey, not run here) | $FORMS_COMMIT |"
	echo
	echo "Go image: $GO_IMAGE"
	echo "Evaluator binary sha256: ${BIN_SHA:-unknown}"
	echo
	echo "| step | result |"; echo "|---|---|"
	printf '%s\n' "${RESULTS[@]}"
} >"$REPORT"
cat "$REPORT"
if printf '%s\n' "${RESULTS[@]}" | grep -q FAIL; then echo "REPRODUCTION: FAIL" >&2; exit 1; fi
echo "REPRODUCTION: PASS"
