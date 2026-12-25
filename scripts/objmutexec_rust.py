#!/usr/bin/env python3
"""CIR-01 P3: objmutexec for Rust — cargo-mutants behind the objmutexec protocol (JSON lines on stdin/stdout).

  serve --root DIR [--cargo CARGO]

1. Prepares once: the listing (`cargo mutants --workspace --list --json`, the repository's .cargo/mutants.toml
   applies) and a test build (`cargo test --workspace --no-run --locked`), then writes the prepared line: the
   catalogue (rust-mutant-id/1, object_queue_rust.mutant_id) and the PreparedDigest (listing, tree, toolchain, tool).
2. Reads ONE setup line: {"compute": true} runs cargo-mutants' own baseline (with one mutant: cargo-mutants does not
   run a baseline without one) and sets the test timeout by cargo-mutants' rule, max(20 s, ceil(5 x the baseline's test
   phase)); {"shared": {...}} takes the timeout of another worker's identical session (refused for another
   PreparedDigest). Writes the ready line (with "shared" when computed).
3. Answers one request per line, {"task": "...", "mutants": [ids]}: `cargo mutants --workspace --in-place
   --baseline skip --timeout T -F '^(names)$'`, the outcomes read by quality_gate.rust_verdicts (a tampered or
   inconsistent outcomes.json is refused) and mapped caught/missed/timeout/unviable -> KILLED/LIVED/TIMED OUT/NOT
   VIABLE. Every requested mutant gets exactly one verdict, or the answer is an error (the task fails, never a
   partial result).

--in-place: one worker's checkout, one mutant at a time (cargo-mutants restores the file after each), as the
production shards run with --jobs 1; the build directory is reused across tasks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import object_queue_rust as oqr  # noqa: E402
import quality_gate as qg  # noqa: E402

TO_STATUS = {
    "caught": "KILLED",
    "missed": "LIVED",
    "timeout": "TIMED OUT",
    "unviable": "NOT VIABLE",
}
MINIMUM_TEST_TIMEOUT_S = (
    20.0  # cargo-mutants 27.1.0 options.rs: minimum_test_timeout default
)
TEST_TIMEOUT_MULTIPLIER = (
    5.0  # cargo-mutants 27.1.0 timeouts.rs: test_timeout_multiplier default
)
# cargo-mutants 27.1.0 (visit.rs, visit_expr_struct) adds every struct-literal field deletion (genre StructField)
# without its name filter: -F and exclude_re never drop one. A file filter (-f) does apply (a file outside it is not
# visited), so a task runs with -f for its own files, and a StructField mutant of those files that it did not ask for
# (a listed one, its own task measures it) is run but not answered; any other unrequested verdict is an error.
FILTER_BYPASS = {"StructField"}
REGEX_META = set("\\.+*?()|[]{}^$#&-~")


class ExecError(Exception):
    """A refusal of the executor (the session ends, or the task's answer is an error)."""


def test_timeout_s(baseline_test_s: float) -> float:
    """cargo-mutants' rule: max(minimum_test_timeout, ceil(baseline test duration x multiplier)), in seconds."""
    return max(
        MINIMUM_TEST_TIMEOUT_S,
        float(math.ceil(baseline_test_s * TEST_TIMEOUT_MULTIPLIER)),
    )


def exact_regex(names: list[str]) -> str:
    """A regex (Rust regex syntax) matching exactly these mutant names."""

    def esc(s: str) -> str:
        return "".join("\\" + c if c in REGEX_META else c for c in s)

    return "^(" + "|".join(esc(n) for n in sorted(names)) + ")$"


class Session:
    """One prepared cargo-mutants session of a workspace."""

    def __init__(self, root: str, cargo: str = "cargo"):
        """Hold the root and the cargo command; nothing runs yet."""
        self.root = root
        self.cargo = cargo
        self.listing: list[dict] = []
        self.by_id: dict[str, dict] = {}
        self.by_name: dict[str, dict] = {}
        self.timeout_s = 0.0
        self.prepared: dict = {}

    def _run(self, args: list[str], what: str) -> subprocess.CompletedProcess:
        """Run cargo; refuse an exit code other than cargo-mutants' 0, 2 (missed) and 3 (timeout)."""
        r = subprocess.run(
            [self.cargo, *args], cwd=self.root, capture_output=True, text=True
        )
        if r.returncode not in (
            0,
            2,
            3,
        ):  # 2: missed, 3: timeout (cargo-mutants exit codes)
            raise ExecError(f"{what}: exit {r.returncode}: {r.stderr.strip()[-400:]}")
        return r

    def _version(self, args: list[str]) -> str:
        """The stdout of a version command; empty if the program is missing."""
        try:
            r = subprocess.run(args, cwd=self.root, capture_output=True, text=True)
        except FileNotFoundError:
            return ""
        return r.stdout.strip()

    def prepare(self) -> dict:
        """The listing, a test build, the prepared line."""
        t0 = time.time()
        r = self._run(["mutants", "--workspace", "--list", "--json"], "listing")
        self.listing = json.loads(r.stdout)
        cat = oqr.catalogue(self.listing)
        self.by_id = {c["id"]: m for c, m in zip(cat, self.listing)}
        self.by_name = {m["name"]: m for m in self.listing}
        b = subprocess.run(
            [self.cargo, "test", "--workspace", "--no-run", "--locked"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        if b.returncode:
            # the whole cause to stderr (the worker shows its tail); the refusal names the first error
            sys.stderr.write(b.stderr[-6000:])
            first = next(
                (ln for ln in b.stderr.splitlines() if ln.startswith("error")),
                b.stderr.strip()[-400:],
            )
            raise ExecError(f"test build: {first}")
        # in the task sandbox the worktree's .git is hidden (#337): the worker, which made the worktree at the commit
        # under test, names its tree instead
        tree = os.environ.get("OBJMUTEXEC_TREE") or self._version(
            ["git", "rev-parse", "HEAD^{tree}"]
        )
        toolchain = self._version(["rustc", "--version"])
        tool = self._version([self.cargo, "mutants", "--version"])
        digest = oqr.catalogue_digest(self.listing)
        prepared = hashlib.sha256(
            json.dumps([digest, tree, toolchain, tool]).encode()
        ).hexdigest()
        self.prepared = {
            "schema": "objmutexec-prepared/1",
            "catalog_digest": digest,
            "prepared_digest": prepared,
            "toolchain": toolchain,
            "tool": tool,
            "prepare_ms": int((time.time() - t0) * 1000),
            "mutants": [
                {
                    "id": c["id"],
                    "path": c["path"],
                    "package": c["package"],
                    "line": c["line"],
                }
                for c in cat
            ],
        }
        return self.prepared

    def _mutants(self, names: list[str], timeout_s: float | None) -> dict:
        """One cargo-mutants run of these mutants (with -f for their files), its outcomes.json."""
        out = tempfile.mkdtemp(prefix="objmutexec-rust-")
        files = sorted({self.by_name[n]["file"] for n in names})
        try:
            args = ["mutants", "--workspace", "--in-place", "--no-shuffle"]
            args += [a for f in files for a in ("-f", f)]  # see FILTER_BYPASS
            args += ["-F", exact_regex(names), "-o", out]
            args += (
                ["--baseline", "skip", "--timeout", str(timeout_s)] if timeout_s else []
            )
            self._run(args, "cargo mutants")
            with open(os.path.join(out, "mutants.out", "outcomes.json")) as f:
                return json.load(f)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def compute(self) -> float:
        """cargo-mutants' own baseline, with the first mutant of the listing; the test timeout by its rule."""
        outcomes = self._mutants([self.listing[0]["name"]], None)
        base = [
            r for r in outcomes.get("outcomes", []) if r.get("scenario") == "Baseline"
        ]
        if len(base) != 1 or base[0].get("summary") != "Success":
            raise ExecError(f"the baseline did not succeed: {base[:1]}")
        test = [p for p in base[0].get("phase_results", []) if p.get("phase") == "Test"]
        if len(test) != 1:
            raise ExecError("the baseline has no test phase")
        d = test[0]["duration"]
        secs = d["secs"] + d["nanos"] / 1e9 if isinstance(d, dict) else float(d)
        self.timeout_s = test_timeout_s(secs)
        return secs

    def measure(self, task: str, ids: list[str]) -> dict:
        """One task: every requested mutant one verdict, or an error."""
        unknown = [i for i in ids if i not in self.by_id]
        if unknown:
            return {
                "task": task,
                "error": f"{unknown[0][:20]}: not in the prepared catalogue",
            }
        names = {self.by_id[i]["name"]: i for i in ids}
        if len(names) != len(ids):
            return {"task": task, "error": "two requested mutants with one name"}
        t0 = time.time()
        try:
            outcomes = self._mutants(list(names), self.timeout_s)
            verdicts = qg.rust_verdicts(outcomes, f"task {task[:20]}")
        except (ExecError, qg.GateError, OSError, ValueError) as e:
            return {"task": task, "error": str(e)}
        missing = sorted(set(names) - set(verdicts))
        extra = sorted(set(verdicts) - set(names))
        bypassed = [
            n for n in extra if self.by_name.get(n, {}).get("genre") in FILTER_BYPASS
        ]
        if missing or len(bypassed) != len(extra):
            extra = sorted(set(extra) - set(bypassed))
            return {
                "task": task,
                "error": f"verdicts do not match the request: missing {missing[:2]}, extra {extra[:2]}",
            }
        dur = {}
        for row in outcomes["outcomes"]:
            mut = (
                (row.get("scenario") or {}).get("Mutant")
                if isinstance(row.get("scenario"), dict)
                else None
            )
            if mut:
                ps = row.get("phase_results", [])
                dur[mut["name"]] = sum(
                    (
                        (p["duration"]["secs"] + p["duration"]["nanos"] / 1e9)
                        if isinstance(p["duration"], dict)
                        else p["duration"]
                    )
                    for p in ps
                )
        return {
            "task": task,
            "mutants": [
                {
                    "id": names[n],
                    "status": TO_STATUS[v],
                    "outcome": v,
                    "duration_ms": int(dur.get(n, 0) * 1000),
                }
                for n, v in sorted(verdicts.items())
                if n in names
            ],
            # the bypassing mutants of the task's files that it did not ask for: measured, not answered
            "filter_bypassed": len(bypassed),
            "seconds": round(time.time() - t0, 3),
        }


def serve(root: str, cargo: str, inp, out) -> int:
    """The protocol (module docstring)."""

    def emit(obj: dict) -> None:
        out.write(json.dumps(obj) + "\n")
        out.flush()

    s = Session(root, cargo)
    s.prepare()
    emit(s.prepared)
    line = inp.readline()
    if not line:
        raise ExecError("no setup line")
    setup = json.loads(line)
    ready = {
        "schema": "objmutexec-ready/2",
        "prepared_digest": s.prepared["prepared_digest"],
        "prepare_ms": s.prepared["prepare_ms"],
    }
    if setup.get("shared"):
        sh = setup["shared"]
        if sh.get("prepared_digest") != s.prepared["prepared_digest"]:
            raise ExecError(
                f"shared setup of prepared session {sh.get('prepared_digest')!r}, this is {s.prepared['prepared_digest']!r}"
            )
        if not sh.get("timeout_ms"):
            raise ExecError("shared setup without a timeout")
        s.timeout_s = sh["timeout_ms"] / 1000
        ready["shared_from_another_session"] = True
    elif setup.get("compute"):
        t1 = time.time()
        base = s.compute()
        ready["control_ms"] = int((time.time() - t1) * 1000)
        ready["baseline_test_ms"] = int(base * 1000)
        ready["shared"] = {
            "prepared_digest": s.prepared["prepared_digest"],
            "tests": [],
            "covering": {},
            "timeout_ms": int(s.timeout_s * 1000),
        }
    else:
        raise ExecError("setup names neither compute nor shared")
    ready["timeout_ms"] = int(s.timeout_s * 1000)
    emit(ready)
    for line in inp:
        if not line.strip():
            continue
        req = json.loads(line)
        emit(s.measure(req["task"], req["mutants"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI: serve."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve")
    sv.add_argument("--root", default=".")
    sv.add_argument("--cargo", default=os.environ.get("OBJMUTEXEC_RUST_CARGO", "cargo"))
    sv.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="accepted for the objmutexec command line; in-place runs one",
    )
    a = ap.parse_args(argv)
    try:
        return serve(a.root, a.cargo, sys.stdin, sys.stdout)
    except ExecError as e:
        print(f"objmutexec_rust: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
