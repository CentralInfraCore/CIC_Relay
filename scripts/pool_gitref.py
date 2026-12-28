#!/usr/bin/env python3
"""The log of scripts/mutation_pool.py on git refs, so that workers on several machines share one task log.

A record is a blob, its name a ref under refs/<namespace>/ on a remote. A record is created with a create-only push
(--force-with-lease=<ref>:), which the server refuses atomically when the ref exists: of two workers that claim the same
epoch exactly one wins (CIR-01, measured on the research fork: 6 concurrent creates, 1 winner). A ref is never moved or
replaced; a record whose digest does not match is ignored and remembered. Everything else of the pool is unchanged:
the record format, the fold that derives a task's state, the claim and its fencing (a newer epoch makes every older one
dead), the content check of a result.

Time: a lease is judged by the wall clock across machines. A lease that runs out too early (clock skew, a slow push)
only costs a repeated measurement: the newer epoch fences the older one, so a result is never accepted twice.

Origin: the GitRefLog of CentralInfraResearch/CIC_Relay scripts/object_queue.py (375a248), with the mirror prefix as a
parameter.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess  # nosec B404 - git only, argv lists
import sys
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutation_pool as mp  # noqa: E402

SAVED_SCHEMA = "pool-gitref-log/1"


class GitRefLog(mp.Log):
    """mutation_pool.Log on a git remote: write_once, records, one and sealed, read from a refreshed snapshot."""

    def __init__(
        self,
        repo: str | Path,
        remote: str,
        namespace: str,
        clock: Callable[[], float] = time.time,
        git: Callable[..., subprocess.CompletedProcess] | None = None,
        mirror: str = "refs/pool-mirror/",
        auth: dict[str, str] | None = None,
    ):
        """repo: a local clone that holds the objects; remote: where the refs live; namespace: refs/<namespace>/;
        mirror: the local prefix the remote records are fetched to; auth: git config given as environment to this
        log's own git calls only (the object queue's job token: object_queue.take_git_auth).
        """
        super().__init__(repo, clock=clock, wall=clock)
        self.repo, self.remote, self.ns = str(repo), remote, namespace.strip("/")
        self.auth = dict(auth or {})
        self.mirror = mirror.rstrip("/") + "/" + self.ns
        self.snapshot: dict[str, dict] = {}
        self._git = git or self._run

    def _run(
        self, *args: str, data: bytes | None = None
    ) -> subprocess.CompletedProcess:
        """git in the repo, output captured."""
        return subprocess.run(  # nosec B603 B607 - git, argv list, no shell
            ["git", "-C", self.repo, *args],
            input=data,
            capture_output=True,
            check=False,
            env={**os.environ, **self.auth} if self.auth else None,
        )

    def ref(self, rel: str) -> str:
        """The remote ref of a record."""
        return f"refs/{self.ns}/{rel}"

    def write_once(self, rel: str, body: dict) -> bool:
        """Create the record rel with body (stamped, digested); False if it exists already. Retried, then refused."""
        rec = {
            "schema": mp.RECORD_SCHEMA,
            **body,
            "at": self.clock(),
            "wall": self.wall(),
        }
        rec["digest"] = mp.digest(rec)
        blob = self._git("hash-object", "-w", "--stdin", data=mp.canon(rec))
        if blob.returncode:
            raise mp.PoolError(
                "LOG_IO",
                f"{rel}: hash-object: {blob.stderr.decode(errors='replace').strip()}",
            )
        sha, ref = blob.stdout.decode().strip(), self.ref(rel)
        for attempt in range(5):
            r = self._git(
                "push",
                "--porcelain",
                self.remote,
                f"--force-with-lease={ref}:",
                f"{sha}:{ref}",
            )
            text = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
            line = next(
                (x for x in text.splitlines() if ref in x and x[:1] in "*!= "), ""
            )
            if line.startswith("*") or line.startswith("="):
                # "=": the ref already names this very blob - an earlier attempt of this write reached the server
                # and only its answer was lost. The blob is content-addressed, so the record is ours, byte for byte.
                self.snapshot[rel] = rec
                return True
            if line.startswith("!") and (
                "already exists" in line or "stale info" in line
            ):
                return False
            if attempt == 4:
                raise mp.PoolError("LOG_IO", f"{rel}: push: {text.strip()[-400:]}")
            time.sleep(1.0 * (attempt + 1))
        return False  # not reached

    def refresh(self) -> None:
        """Read every record of the namespace from the remote (one fetch), verifying each digest."""
        f = self._git(
            "fetch",
            "--no-tags",
            "--prune",
            self.remote,
            f"+refs/{self.ns}/*:{self.mirror}/*",
        )
        if f.returncode:
            raise mp.PoolError(
                "LOG_IO", f"fetch: {f.stderr.decode(errors='replace').strip()[-400:]}"
            )
        listing = self._git(
            "for-each-ref", "--format=%(objectname) %(refname)", self.mirror + "/"
        )
        pairs = [ln.split(" ", 1) for ln in listing.stdout.decode().splitlines() if ln]
        if not pairs:
            self.snapshot = {}
            return
        cat = self._git(
            "cat-file", "--batch", data="".join(sha + "\n" for sha, _ in pairs).encode()
        )
        out, snap, pos = cat.stdout, {}, 0
        for sha, name in pairs:
            nl = out.index(b"\n", pos)
            header = out[pos:nl].decode().split()
            size = int(header[2]) if len(header) == 3 else -1
            content = out[nl + 1 : nl + 1 + size] if size >= 0 else b""
            pos = nl + 1 + max(size, 0) + (1 if size >= 0 else 0)
            rel = name[len(self.mirror) + 1 :]
            rec = self._parse(content, rel)
            if rec is not None:
                snap[rel] = rec
        self.snapshot = snap

    def _parse(self, content: bytes, rel: str) -> dict | None:
        """A record from its bytes, or None if it is not one (remembered in corrupt)."""
        try:
            rec = json.loads(content)
        except ValueError:
            rec = None
        if not isinstance(rec, dict) or rec.get("digest") != mp.digest(
            {k: v for k, v in rec.items() if k != "digest"}
        ):
            self.corrupt.append(rel)
            return None
        return rec

    def records(self, rel: str) -> dict[str, dict]:
        """{name: record} of the records directly under rel."""
        pre = rel.rstrip("/") + "/"
        return {
            k[len(pre) :]: v
            for k, v in sorted(self.snapshot.items())
            if k.startswith(pre) and "/" not in k[len(pre) :]
        }

    def one(self, rel: str) -> dict | None:
        """The record at rel, if it exists and is valid."""
        return self.snapshot.get(rel)

    def delete_all(self) -> int:
        """Delete every ref of the namespace on the remote (after the log was saved); the count deleted."""
        self.refresh()
        refs = [self.ref(rel) for rel in self.snapshot]
        for i in range(0, len(refs), 200):
            r = self._git("push", self.remote, *(":" + x for x in refs[i : i + 200]))
            if r.returncode:
                raise mp.PoolError(
                    "LOG_IO",
                    f"delete: {r.stderr.decode(errors='replace').strip()[-400:]}",
                )
        return len(refs)


def save_and_delete(log: GitRefLog, out: str | Path) -> dict[str, Any]:
    """Write every record of the namespace (and the names of the corrupt ones) to out, then delete the refs."""
    log.refresh()
    doc: dict[str, Any] = {
        "schema": SAVED_SCHEMA,
        "namespace": log.ns,
        "records": dict(sorted(log.snapshot.items())),
        "corrupt": sorted(log.corrupt),
    }
    Path(out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    doc["deleted"] = log.delete_all()
    return doc


def main(argv: list[str] | None = None) -> int:
    """Command line: save-and-delete. A refusal prints its code and exits 2."""
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser(
        "save-and-delete", help="save the log of a run, then delete its refs"
    )
    p.add_argument("--repo", required=True)
    p.add_argument("--remote", required=True)
    p.add_argument("--namespace", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        doc = save_and_delete(GitRefLog(a.repo, a.remote, a.namespace), a.out)
    except mp.PoolError as exc:
        print(f"REFUSED {exc}")
        return 2
    records, corrupt = doc["records"], doc["corrupt"]
    assert isinstance(records, dict) and isinstance(
        corrupt, list
    )  # nosec B101 - typing only
    print(
        f"{len(records)} records of refs/{doc['namespace']}/ saved to {a.out}, "
        f"{len(corrupt)} corrupt, {doc['deleted']} refs deleted"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
