#!/usr/bin/env bash
# O-1 INT-13: build the O-1 command-line tools (o1verify, wasmcanon) reproducibly and write an UNSIGNED build-provenance statement.
#
#   scripts/o1_build_tools.sh <out-dir>
#
# Both tools are built twice, from two different source directories, in the pinned Go image (by digest) with -trimpath and
# -buildvcs=false; the script fails if the two builds differ. The statement binds each artifact digest to the source commit and the
# toolchain image digest. It is NOT a signature: signing it is a release action that needs the owner's approval. What it makes
# possible: an operator can pin an artifact's digest (cmd/o1verify --pinned-implementation, attest.VerifyResult) and anyone can
# rebuild from the named commit in the named image and compare.
set -euo pipefail

OUT="${1:?usage: o1_build_tools.sh <out-dir>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE_DIGEST="golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93" # golang:1.26.11
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]; then
	echo "o1_build_tools: the working tree has uncommitted changes: a provenance statement must name a commit" >&2
	exit 2
fi
COMMIT="$(git -C "$ROOT" rev-parse HEAD)"

build() { # build <source-dir> <out-subdir>
	docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod -e CGO_ENABLED=0 \
		-v "$1:/src:ro" -v "$OUT/$2:/out" -w /src "$IMAGE_DIGEST" \
		sh -c 'for t in o1verify wasmcanon; do go build -trimpath -buildvcs=false -o /out/$t ./cmd/$t || exit 1; done'
}

mkdir -p "$OUT/a" "$OUT/b"
SECOND="$(mktemp -d)"
trap 'chmod -R u+w "$SECOND" 2>/dev/null; rm -rf "$SECOND"' EXIT
git -C "$ROOT" archive HEAD | tar -x -C "$SECOND"
build "$ROOT" a
build "$SECOND" b

status=0
for t in o1verify wasmcanon; do
	a="$(sha256sum "$OUT/a/$t" | cut -d' ' -f1)"
	b="$(sha256sum "$OUT/b/$t" | cut -d' ' -f1)"
	if [ "$a" != "$b" ]; then
		echo "o1_build_tools: $t is NOT reproducible ($a != $b)" >&2
		status=1
	fi
done
[ "$status" -eq 0 ] || exit 1

python3 - "$OUT" "$COMMIT" "$IMAGE_DIGEST" <<'PY'
import hashlib, json, sys
out, commit, image = sys.argv[1:4]
def sha(p):
    return "sha256:" + hashlib.sha256(open(p, "rb").read()).hexdigest()
doc = {
    "kind": "CICBuildProvenance",
    "version": 1,
    "signed": False,
    "source": {"repository": "CIC_Relay", "commit": commit},
    "toolchain": {"image": image, "flags": ["-trimpath", "-buildvcs=false"], "env": {"CGO_ENABLED": "0"}},
    "reproducibility": {"builds": 2, "source_directories": "different", "identical": True},
    "artifacts": [{"name": n, "sha256": sha(f"{out}/a/{n}")} for n in ("o1verify", "wasmcanon")],
}
open(f"{out}/o1-tools.provenance.json", "w").write(json.dumps(doc, indent=1) + "\n")
print(json.dumps(doc, indent=1))
PY
