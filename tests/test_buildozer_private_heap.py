"""Tests of the worker's private heap with a static-CRT program.

    set BUILDOZER_EXE=...\\release\\buildozer.exe
    set BUILDOZER_TEST_HEAP_DIR=<a work folder of its own; emptied first>
    python tests\\test_buildozer_private_heap.py       (inside vcvars64: it compiles a program)

Skipped without BUILDOZER_TEST_HEAP_DIR, which must be a folder where compiling and
running programs is allowed: not the temporary folder, which an antivirus may watch.
Compiles tests\\private_heap_test.cpp there with BUILDOZER_TEST_CC (default: clang-cl on
PATH, else cl) as /MT without a replacement allocator, so that its malloc is HeapAlloc,
and starts its own server with one worker per image, which BUILDOZER_PRIVATE_HEAP_IMAGES
tells to give the program a private heap: its folder holds no LLVM tool. Every job runs
warm and then cold, and the two must agree byte for byte.

    BUILDOZER_TEST_HEAP_JOBS=<N>   jobs of the memory test (default 300)
"""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lit"))
import buildozer_client as bc  # noqa: E402

WORK = os.environ.get("BUILDOZER_TEST_HEAP_DIR", "")
EXE = os.environ.get("BUILDOZER_EXE") or os.path.join(HERE, "..", "target", "release", "buildozer.exe")
JOBS = int(os.environ.get("BUILDOZER_TEST_HEAP_JOBS", "300"))
PROGRAM = os.path.join(WORK, "private_heap_test.exe") if WORK else ""


def compile_program():
    cc = os.environ.get("BUILDOZER_TEST_CC") or shutil.which("clang-cl") or shutil.which("cl")
    if not cc:
        raise unittest.SkipTest("no compiler: set BUILDOZER_TEST_CC, or run inside vcvars64")
    src = os.path.join(HERE, "private_heap_test.cpp")
    r = subprocess.run([cc, "/nologo", "/O2", "/MT", "/EHsc", src, "/Fe" + PROGRAM, "/Fo" + WORK + "\\"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compiling {src} failed:\n{r.stdout}\n{r.stderr}")


class Server:
    def __init__(self, env=None):
        if env is None:
            env = dict(os.environ, BUILDOZER_PRIVATE_HEAP_IMAGES=PROGRAM)
        self.pipe = f"bz-heap-test-{os.getpid()}-{time.monotonic_ns()}"
        self.full = bc.full_pipe_name(self.pipe)
        self.proc = subprocess.Popen([EXE, "serve", "--pipe", self.pipe, "--per-image", "1",
                                      "--parent", str(os.getpid())],
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 15
        while not os.path.exists(self.full):
            if time.monotonic() > deadline:
                raise RuntimeError("the server did not start")
            time.sleep(0.05)

    def status(self):
        r = subprocess.run([EXE, "serve", "--pipe", self.pipe, "--status"], capture_output=True, check=True)
        return json.loads(r.stdout)

    def pools(self):
        """The program's pools. Usually one; a new one starts when the file's time
        changes, which an antivirus marking a new executable can do."""
        return [p for p in self.status()["pools"] if os.path.normcase(p["image"]) == os.path.normcase(PROGRAM)]

    def pool(self):
        """The program's pools, added up: counters, the refusal, and every idle worker."""
        ps = self.pools()
        if not ps:
            return None
        total = {k: sum(p[k] for p in ps) for k in ("live", "idle", "jobs", "launches", "retirements")}
        total["refused"] = " ".join(p["refused"] or "" for p in ps)
        total["idle_workers"] = [w for p in ps for w in p["idle_workers"]]
        return total

    def settle(self):
        """Wait until no worker of the program is busy: a reset, and a retirement with its
        replacement, run after the job's exit code has been sent."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            p = self.pool()
            if p and p["live"] >= 1 and p["live"] == p["idle"]:
                return p
            time.sleep(0.02)
        raise RuntimeError(f"the pool did not settle: {self.pool()}")

    def stop(self):
        subprocess.run([EXE, "serve", "--pipe", self.pipe, "--stop"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        self.proc.wait(30)


server = None


def setUpModule():
    global server
    if not WORK:
        raise unittest.SkipTest("BUILDOZER_TEST_HEAP_DIR is not set")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    compile_program()
    server = Server()


def tearDownModule():
    if server is not None:
        server.stop()


def warm_and_cold(test, srv, mode, seed):
    argv = [PROGRAM, mode, str(seed)]
    warm = bc.run_capture(argv, cwd=WORK, pipe=srv.full)
    test.assertIsNotNone(warm, f"{mode} {seed} was not served warm: {srv.pool()}")
    cold = subprocess.run(argv, cwd=WORK, capture_output=True)
    test.assertEqual(warm, (cold.returncode, cold.stdout, cold.stderr), f"{mode} {seed}")
    test.assertNotIn(b"FAILED", warm[1], f"{mode} {seed}")
    srv.settle()
    return warm


class PrivateHeap(unittest.TestCase):
    def counters(self):
        p = server.settle()
        return (p["launches"], p["retirements"]) if p else (0, 0)

    def test_a_job_matches_cold_and_keeps_its_worker(self):
        warm_and_cold(self, server, "basic", 0)  # the first worker, if there is none yet
        _, retirements = self.counters()
        for seed in range(1, 11):
            code, out, _ = warm_and_cold(self, server, "basic", seed)
            self.assertEqual(code, 0, out)
        for seed in range(3):
            warm_and_cold(self, server, "threads", seed)
        for seed in range(2):
            warm_and_cold(self, server, "lookup", seed)
        for seed in range(2):
            code, out, _ = warm_and_cold(self, server, "exit", seed)
            self.assertEqual(code, 7, out)
        self.assertEqual(self.counters()[1], retirements, "no job retired its worker")

    def test_what_the_reset_cannot_undo_retires_the_worker(self):
        warm_and_cold(self, server, "basic", 0)
        for mode in ["foreign", "lookup-unknown", "exit-thread"]:
            launches, retirements = self.counters()
            warm_and_cold(self, server, mode, 1)
            self.assertEqual(self.counters()[1], retirements + 1, f"{mode} retired its worker")
            # And the next job, on a new worker, is right.
            warm_and_cold(self, server, "basic", 2)
            self.assertGreater(self.counters()[0], launches, mode)

    def test_memory_is_flat_over_many_jobs(self):
        argv = [PROGRAM, "basic", "5"]
        warm_and_cold(self, server, "basic", 5)
        _, retirements = self.counters()
        samples = {}  # worker pid -> [(its jobs, its private bytes)]
        for i in range(JOBS):
            r = bc.run_capture(argv, cwd=WORK, pipe=server.full)
            self.assertIsNotNone(r)
            self.assertEqual(r[0], 0, r[1])
            p = server.settle()
            if i == 20 or i == JOBS - 1 or (i + 1) % max(JOBS // 10, 1) == 0:
                for w in p["idle_workers"]:
                    samples.setdefault(w["pid"], []).append((w["jobs"], w["private_bytes"]))
                print(f"  job {i + 1}: " + ", ".join(f"worker {w['pid']} after {w['jobs']} jobs: "
                      f"{w['private_bytes'] / 2**20:.1f} MB private" for w in p["idle_workers"]), file=sys.stderr)
        self.assertEqual(self.counters()[1], retirements)
        # The worker that served the most: each job leaks about 45 MB and commits 100 MB
        # more; what stays is the kept 64 MB, not the sum.
        s = max(samples.values(), key=lambda v: v[-1][0])
        s = [x for x in s if x[0] > 20] or s
        self.assertGreaterEqual(s[-1][0], JOBS // 2, samples)
        self.assertLess(s[-1][1] - s[0][1], 8 << 20, f"jobs and private bytes: {s}")
        self.assertLess(s[-1][1], 256 << 20, s)

    def test_a_program_that_is_no_llvm_tool_and_is_not_listed_runs_cold(self):
        env = dict(os.environ)
        env.pop("BUILDOZER_PRIVATE_HEAP_IMAGES", None)
        unlisted = Server(env)
        try:
            for _ in range(2):  # refused each time, and asked about each time
                self.assertIsNone(bc.run_capture([PROGRAM, "basic", "1"], cwd=WORK, pipe=unlisted.full))
            p = unlisted.pool()
            self.assertIn("well-known LLVM tool", p["refused"])
            self.assertEqual(p["launches"], 0)
        finally:
            unlisted.stop()

    def test_switched_off_it_runs_cold(self):
        env = dict(os.environ, BUILDOZER_PRIVATE_HEAP="off", BUILDOZER_PRIVATE_HEAP_IMAGES=PROGRAM)
        off = Server(env)
        try:
            self.assertIsNone(bc.run_capture([PROGRAM, "basic", "1"], cwd=WORK, pipe=off.full))
            self.assertIn("switched off", str(off.pool()["refused"]))
        finally:
            off.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
