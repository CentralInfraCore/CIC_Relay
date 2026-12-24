"""scripts/proc_sampler.py: classification, and a real sampling run that sees a process of each kind it is shown."""

import json
import os
import signal
import subprocess
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import proc_sampler as ps  # noqa: E402


def test_the_classes_of_programs():
    assert ps.classify("/usr/local/go/pkg/tool/linux_amd64/compile") == (
        "build",
        "compile",
    )
    assert ps.classify("/usr/local/go/pkg/tool/linux_amd64/link") == ("build", "link")
    assert ps.classify("/tmp/go-build1/b001/o1verify.test") == ("test", "test")
    assert ps.classify("/home/u/go/bin/gremlins") == ("gremlins", "gremlins")
    assert ps.classify("go") == ("go", "go")
    assert ps.classify("/usr/bin/git") == ("git", "git")
    assert ps.classify("/usr/bin/compile") == (
        "other",
        "compile",
    )  # not the Go toolchain's
    assert ps.classify("/bin/sleep") == ("other", "sleep")


def test_a_sampling_run_sees_a_test_binary_and_reports_it(tmp_path):
    fake = str(
        tmp_path / "pkg.test"
    )  # argv[0] of a test binary; the program itself is this Python
    out = tmp_path / "s.json"
    smp = subprocess.Popen(
        [sys.executable, ps.__file__, "run", "--out", str(out), "--interval", "0.05"]
    )
    time.sleep(0.3)
    child = subprocess.Popen(
        [fake, "-c", "import time; time.sleep(1.2)"], executable=sys.executable
    )
    child.wait()
    time.sleep(0.2)
    smp.send_signal(signal.SIGTERM)
    assert smp.wait(timeout=10) == 0
    rep = json.loads(out.read_text())
    assert rep["schema"] == ps.SCHEMA and rep["ticks"] > 10, (
        rep["ticks"],
        rep["ended"] - rep["started"],
    )
    assert rep["processes"]["test"] >= 1
    assert 0.5 < rep["wall_seconds"]["test"] < 2.5
    assert any(row[3] for row in rep["per_second"])
    assert rep["compiles_per_link"] is None  # no link sampled
