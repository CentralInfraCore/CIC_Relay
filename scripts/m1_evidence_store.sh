#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
# The protected store of real provider data: a gocryptfs directory, one directory per run, raw data kept 30 days.
# What outlives the raw data is the list of its sha256 digests, written outside the encrypted directory; acceptance
# decisions are kept in Git and are not touched here.
#   usage: m1_evidence_store.sh init|open|close|new-run|seal <run>|purge
#   M1_STORE (default ~/.local/share/cic-m1): cipher/ (encrypted), plain/ (mount point), digests/
#   M1_PASSFILE: read the store password from this file instead of asking
#   M1_PLAIN_TEST=1: no encryption, for testing the retention logic only
set -euo pipefail
umask 077
STORE=${M1_STORE:-$HOME/.local/share/cic-m1}
KEEP_DAYS=30
mounted() { [ "${M1_PLAIN_TEST:-}" = 1 ] || mountpoint -q "$STORE/plain"; }
need_open() { mounted || { echo "the store is not open" >&2; exit 1; }; }
case ${1:-} in
  init)
    mkdir -p "$STORE/cipher" "$STORE/plain" "$STORE/digests"
    [ "${M1_PLAIN_TEST:-}" = 1 ] || gocryptfs -q -init ${M1_PASSFILE:+-passfile "$M1_PASSFILE"} "$STORE/cipher" ;;
  open) mounted || gocryptfs -q ${M1_PASSFILE:+-passfile "$M1_PASSFILE"} "$STORE/cipher" "$STORE/plain" ;;
  close) fusermount -u "$STORE/plain" ;;
  new-run)
    need_open
    run=$(date -u +%Y%m%dT%H%M%SZ)
    mkdir -p "$STORE/plain/runs/$run"/{trace,client,packages,logs}
    echo "$STORE/plain/runs/$run" ;;
  seal)
    need_open
    run=$(basename "${2:?the run directory}")
    (cd "$STORE/plain/runs/$run" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) > "$STORE/digests/$run.sha256" ;;
  purge)
    need_open
    limit=$(date -u -d "$KEEP_DAYS days ago" +%Y%m%dT%H%M%SZ)
    for dir in "$STORE"/plain/runs/*/; do
      [ -d "$dir" ] || continue
      run=$(basename "$dir")
      [[ $run < $limit ]] || continue
      [ -s "$STORE/digests/$run.sha256" ] || { echo "not purged, not sealed: $run" >&2; continue; }
      rm -rf -- "$dir"
      echo "purged $run"
    done ;;
  *) sed -n '4,10p' "$0" >&2; exit 2 ;;
esac
