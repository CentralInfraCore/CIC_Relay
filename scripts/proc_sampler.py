#!/usr/bin/env python3
"""CIR-01 P2: a passive sampler of the processes of a runner, the same in both arms of the A/B measurement.

    python3 scripts/proc_sampler.py run --out FILE [--interval 0.1]      (until SIGTERM / SIGINT)

It reads /proc only (stat and cmdline, which every user may read) and changes nothing the measurement runs. Every
process is put in one class by its program: `build` (the Go toolchain's compile, asm, link, cgo, cover, vet, pack,
buildid), `test` (a `*.test` binary), `gremlins`, `go`, `git`, `other`. Per class it reports the wall time during
which at least one such process was alive, the CPU time they used (as last seen), and the number of processes; per
second, the share of samples with a build process and with a test binary alive, so that the time can be attributed to
the windows of tasks. `compiles_per_link` (compile processes per linked binary) is a proxy of build cache reuse: the
fewer packages compiled for each test binary, the more came from the cache.

It is a sample: a process that lives less than one interval may be missed, and its CPU time is what it had used at
its last sample. A process is classified again when its name changes (an exec after a fork); its CPU time is then
counted in its last class. Both arms are sampled the same way.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import time
from pathlib import Path
from typing import Any

SCHEMA = "proc-sample/1"
BUILD_TOOLS = {"compile", "asm", "link", "cgo", "cover", "vet", "pack", "buildid"}
CLASSES = ("build", "test", "gremlins", "go", "git", "other")


def classify(argv0: str) -> tuple[str, str]:
    """(class, program) of a process by the first word of its command line."""
    base = os.path.basename(argv0)
    if base in BUILD_TOOLS and "/pkg/tool/" in argv0:
        return "build", base
    if base.endswith(".test"):
        return "test", "test"
    if base in ("gremlins", "go", "git"):
        return base, base
    return "other", base


def read_proc(pid: str) -> tuple[int, float, bytes] | None:
    """(start time in ticks, CPU seconds so far, name) of a process, None if it is gone."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    close = raw.rfind(b")")  # the name may hold spaces and parentheses
    rest = raw[close + 2 :].split()
    utime, stime, start = int(rest[11]), int(rest[12]), int(rest[19])
    return start, (utime + stime) / CLK, raw[raw.find(b"(") + 1 : close]


def argv0_of(pid: str) -> str | None:
    """The first word of a process's command line ('' for a kernel thread), None if it is gone."""
    try:
        return (
            Path(f"/proc/{pid}/cmdline")
            .read_bytes()
            .split(b"\0")[0]
            .decode(errors="replace")
        )
    except OSError:
        return None


CLK = os.sysconf("SC_CLK_TCK")


class Sampler:
    """The state of one sampling run."""

    def __init__(self, interval: float):
        """Sample every interval seconds."""
        self.interval = interval
        self.me = str(os.getpid())
        self.seen: dict[tuple[str, int], dict[str, Any]] = {}
        self.wall = {c: 0.0 for c in CLASSES}
        self.ticks = 0
        self.per_second: dict[int, list[int]] = (
            {}
        )  # second -> [samples, with build, with test]
        self.started = time.time()

    def tick(self, dt: float) -> None:
        """One sample of every process."""
        now = time.time()
        alive: set[str] = set()
        for pid in os.listdir("/proc"):
            if not pid.isdigit() or pid == self.me:
                continue
            st = read_proc(pid)
            if st is None:
                continue
            key = (pid, st[0])
            rec = self.seen.get(key)
            if (
                rec is None or rec["comm"] != st[2]
            ):  # new, or exec'd since (a fork of go becomes compile)
                argv0 = argv0_of(pid)
                if argv0 is None or argv0 == "":
                    continue
                cls, prog = classify(argv0)
                rec = {"class": cls, "program": prog, "cpu": 0.0, "comm": st[2]}
                self.seen[key] = rec
            rec["cpu"] = st[1]
            alive.add(rec["class"])
        for c in alive:
            self.wall[c] += dt
        self.ticks += 1
        s = self.per_second.setdefault(int(now), [0, 0, 0])
        s[0] += 1
        s[1] += "build" in alive
        s[2] += "test" in alive

    def report(self) -> dict[str, Any]:
        """What was sampled."""
        cpu = {c: 0.0 for c in CLASSES}
        count = {c: 0 for c in CLASSES}
        programs: dict[str, int] = {}
        for rec in self.seen.values():
            cpu[rec["class"]] += rec["cpu"]
            count[rec["class"]] += 1
            if rec["class"] == "build":
                programs[rec["program"]] = programs.get(rec["program"], 0) + 1
        links = programs.get("link", 0)
        return {
            "schema": SCHEMA,
            "interval": self.interval,
            "started": self.started,
            "ended": time.time(),
            "ticks": self.ticks,
            "wall_seconds": {c: round(v, 3) for c, v in self.wall.items()},
            "cpu_seconds": {c: round(v, 3) for c, v in cpu.items()},
            "processes": count,
            "build_programs": programs,
            "compiles_per_link": (
                round(programs.get("compile", 0) / links, 3) if links else None
            ),
            "per_second": [[k, *v] for k, v in sorted(self.per_second.items())],
        }


def run(out: str, interval: float) -> int:
    """Sample until SIGTERM or SIGINT, then write the report to out."""
    smp = Sampler(interval)
    stop = {"now": False}

    def halt(*_: object) -> None:
        stop["now"] = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    last = time.monotonic()
    while not stop["now"]:
        t = time.monotonic()
        smp.tick(t - last if smp.ticks else interval)
        last = t
        time.sleep(max(0.0, interval - (time.monotonic() - t)))
    tmp = Path(out + ".tmp")
    tmp.write_text(json.dumps(smp.report()), encoding="utf-8")
    tmp.rename(out)
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="sample until SIGTERM, then write the report")
    r.add_argument("--out", required=True)
    r.add_argument("--interval", type=float, default=0.1)
    a = ap.parse_args(argv)
    return run(a.out, a.interval)


if __name__ == "__main__":
    raise SystemExit(main())
