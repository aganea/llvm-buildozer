"""Tests of what a warm worker does with the jobs `buildozer serve` gives it.

    set BUILDOZER_EXE=...\\release\\buildozer.exe
    set BUILDOZER_TEST_BIN=<an LLVM bin folder whose clang-cl, lld-link, llvm-objdump,
                            llvm-rc and llvm-ml64 are links to one llvm.exe, poolable>
    set BUILDOZER_TEST_SERVE_DIR=<a work folder of its own; emptied first>
    python tests\\test_buildozer_serve.py

Skipped without BUILDOZER_TEST_BIN or BUILDOZER_TEST_SERVE_DIR, which must be a folder
where compiling and linking is allowed: not the temporary folder, which an antivirus may
watch. TEMP and TMP should point under it too: clang-cl writes its temporary files there.
Nothing includes a system header and nothing links a library, so no Developer Command
Prompt is needed.

Each test starts a server of its own with one worker per pool (`--per-image 1`), so that
the jobs of a pool run one after the other in the same worker: the tools are links to one
executable, and so share a pool. Every job runs warm and then cold, in the same folder,
and the two must agree: exit code, what the job printed, and the files it wrote. Objects
and links take /Brepro: without it they carry the time they were made. Each warm job's
reply says how it ended and which worker ran it, and the server's status counts launches,
retirements and resets, which are checked too: a test that passes because everything
ran cold, or on a new worker each time, proves nothing.
"""
import json
import msvcrt
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
import _winapi

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lit"))
import buildozer_client as bc  # noqa: E402

WORK = os.environ.get("BUILDOZER_TEST_SERVE_DIR", "")
BIN = os.environ.get("BUILDOZER_TEST_BIN", "")
EXE = os.environ.get("BUILDOZER_EXE") or os.path.join(HERE, "..", "target", "release", "buildozer.exe")
TOOLS = ("clang-cl", "lld-link", "llvm-objdump", "llvm-rc", "llvm-ml64")
CLANG_CL, LLD_LINK, OBJDUMP, LLVM_RC, ML64 = (os.path.join(BIN, t + ".exe") for t in TOOLS)

# Templated, so that a compile allocates enough for a leak from one job to the next to show.
TEMPLATES_H = """\
template <int N> struct Sum { static constexpr long long v = N + Sum<N - 1>::v; };
template <> struct Sum<0> { static constexpr long long v = 0; };
template <typename T, int N> struct Chain { using next = Chain<T, N - 1>; static constexpr int d = next::d + 1; };
template <typename T> struct Chain<T, 0> { static constexpr int d = 0; };
template <int N> constexpr long long walk() { return Sum<N>::v + Chain<double, N>::d; }
"""
# Compiles of the one-worker test whose memory is sampled.
TUS = 60


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(text)


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def remove(paths):
    for p in paths:
        try:
            os.remove(p)
        except FileNotFoundError:
            pass


def fresh_dir(name):
    d = os.path.join(WORK, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


def alive(pid):
    try:
        h = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    except OSError:
        return False
    try:
        return _winapi.WaitForSingleObject(h, 0) != 0
    finally:
        _winapi.CloseHandle(h)


def without(env, *names):
    return {k: v for k, v in env.items() if k.upper() not in names}


def compile_argv(source, obj, *extra):
    return [CLANG_CL, "/nologo", "/Brepro", "/c", source, "/Fo" + obj] + list(extra)


def link_argv(out, *objs, extra=("/threads:1",)):
    # No entry point and no library, so nothing needs LIB. One thread, so that no
    # thread of lld's is still running when it ends the process.
    return [LLD_LINK, "/Brepro", "/dll", "/noentry", *extra, "/out:" + out, *objs]


class Server:
    def __init__(self, name, env=None):
        self.pipe = f"bz-serve-test-{name}-{os.getpid()}-{time.monotonic_ns()}"
        self.full = bc.full_pipe_name(self.pipe)
        self.log_path = os.path.join(WORK, f"serve-{name}.log")
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen([EXE, "serve", "--pipe", self.pipe, "--per-image", "1",
                                      "--parent", str(os.getpid()), "--verbose"],
                                     env=env or os.environ, stdin=subprocess.DEVNULL, stdout=self.log,
                                     stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while not os.path.exists(self.full):
            if time.monotonic() > deadline:
                raise RuntimeError("the server did not start")
            time.sleep(0.05)

    def status(self):
        r = subprocess.run([EXE, "serve", "--pipe", self.pipe, "--status"], capture_output=True, check=True)
        return json.loads(r.stdout)

    def pool(self):
        """The pools of llvm.exe, added up: one per environment the requests came with."""
        ps = [p for p in self.status()["pools"]
              if os.path.normcase(p["image"]) == os.path.normcase(os.path.realpath(CLANG_CL))]
        keys = ("live", "idle", "jobs", "launches", "retirements", "returned", "exited",
                "survived_exits", "crashed", "lost")
        total = {k: sum(p[k] for p in ps) for k in keys}
        total["resets"] = sum(p["resets"]["count"] for p in ps)
        total["idle_workers"] = [w for p in ps for w in p["idle_workers"]]
        return total

    def settle(self, seconds=60):
        """Wait until no worker is busy: the reset after a job, and the replacement of a
        worker that a job retired, happen after the job's exit reply."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            p = self.pool()
            if p["live"] >= 1 and p["live"] == p["idle"]:
                return p
            time.sleep(0.02)
        raise RuntimeError(f"the server did not settle: {self.pool()}")

    def stop(self):
        if self.proc.poll() is None:
            subprocess.run([EXE, "serve", "--pipe", self.pipe, "--stop"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            self.proc.wait(60)
        self.log.close()


class Ran:
    def __init__(self, code, out, err, files, outcome=None, pid=None):
        self.code, self.out, self.err, self.files = code, out, err, files
        self.outcome, self.pid = outcome, pid

    def __repr__(self):
        return (f"exit {self.code:#x} {self.outcome or 'cold'} pid {self.pid}: "
                f"{(self.out + self.err)[-600:].decode('utf-8', 'replace')!r}")


def run_warm(test, srv, argv, cwd, outputs, env=None, job_only_env=()):
    """Run a job through the server, which must take it: a Ran with the reply's outcome
    and the worker's pid."""
    in_r, in_w = _winapi.CreatePipe(None, 0)
    out_r, out_w = _winapi.CreatePipe(None, 0)
    err_r, err_w = _winapi.CreatePipe(None, 0)
    job, why = bc.start(argv, in_r, out_w, err_w, cwd=cwd, env=env, pipe=srv.full, job_only_env=job_only_env)
    for h in (in_r, out_w, err_w, in_w):
        _winapi.CloseHandle(h)
    if job is None:
        _winapi.CloseHandle(out_r)
        _winapi.CloseHandle(err_r)
        test.fail(f"not served warm ({why}): {argv}")
    outs = {}

    def drain(h, key):
        with open(msvcrt.open_osfhandle(h, os.O_RDONLY), "rb") as f:
            outs[key] = f.read()

    readers = [threading.Thread(target=drain, args=(out_r, "out")),
               threading.Thread(target=drain, args=(err_r, "err"))]
    for t in readers:
        t.start()
    reply = bc._recv(job.conn)
    job.conn.close()
    for t in readers:
        t.join()
    test.assertEqual((reply or {}).get("kind"), "exit", reply)
    srv.settle()
    return Ran(reply["code"], outs["out"], outs["err"], {o: read(o) for o in outputs},
               reply["outcome"], job.worker_pid)


def run_cold(argv, cwd, outputs, env=None):
    r = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True)
    return Ran(r.returncode, r.stdout, r.stderr, {o: read(o) for o in outputs})


class ServeTest(unittest.TestCase):
    def server(self, name, env=None):
        srv = Server(f"{self._testMethodName}-{name}", env)
        self.addCleanup(srv.stop)
        return srv

    def both(self, srv, argv, cwd, outputs=(), env=None, job_only_env=(), streams=True):
        """Run `argv` warm and then cold, each with its outputs removed first, and check
        that the two agree. Returns the warm run; the cold run's files stay."""
        outputs = [os.path.join(cwd, o) for o in outputs]
        remove(outputs)
        warm = run_warm(self, srv, argv, cwd, outputs, env, job_only_env)
        remove(outputs)
        cold = run_cold(argv, cwd, outputs, env)
        name = os.path.basename(argv[0]) + " " + " ".join(os.path.basename(a) for a in argv[1:])
        self.assertEqual(warm.code, cold.code, f"{name}\n  warm: {warm}\n  cold: {cold}")
        if streams:
            self.assertEqual((warm.out, warm.err), (cold.out, cold.err), name)
        for o in outputs:
            self.assertEqual(warm.files[o] is None, cold.files[o] is None, f"{name}: {o} written by one run only")
            self.assertTrue(warm.files[o] == cold.files[o], f"{name}: {o} differs from cold")
        if cold.code == 0:
            for o in outputs:
                self.assertIsNotNone(warm.files[o], f"{name}: {o} not written")
        return warm

    def expect(self, ran, outcome, pid=None, code=None):
        self.assertEqual(ran.outcome, outcome, ran)
        if pid is not None:
            self.assertEqual(ran.pid, pid, f"not the same worker: {ran}")
        if code is not None:
            self.assertEqual(ran.code, code, ran)

    def test_01_failures_and_ends_of_the_process_keep_the_worker(self):
        d = fresh_dir("worker")
        write(os.path.join(d, "a.cpp"), "int a_fn() { return 1; }\n")
        write(os.path.join(d, "b.cpp"), "int b_fn() { return 2; }\n")
        write(os.path.join(d, "c.cpp"), "int c_fn() { return 3; }\n")
        write(os.path.join(d, "bad.cpp"), "int bad_fn() { return no_such_identifier; }\n")
        # Compiles only when INCLUDE names inc\.
        write(os.path.join(d, "probe.cpp"), "#include <probe.h>\nint probe_fn() { return PROBE_VALUE; }\n")
        write(os.path.join(d, "inc", "probe.h"), "#define PROBE_VALUE 7\n")
        # A crash that clang's own recovery catches, in-process.
        write(os.path.join(d, "clang-crash.cpp"), "#pragma clang __debug crash\nint crash_fn() { return 0; }\n")

        # No INCLUDE but the one a job sets, and INCLUDE named as varying per job, so
        # that every job here goes to the same pool and so to the same worker.
        env = without(os.environ, "INCLUDE")
        with_inc = dict(env, INCLUDE=os.path.join(d, "inc"))
        srv = self.server("main", env)

        def run(argv, outputs=(), job_env=env, streams=True):
            return self.both(srv, argv, d, outputs, job_env, ("INCLUDE",), streams)

        first = run(compile_argv("a.cpp", "a.obj"), ["a.obj"])
        self.expect(first, "returned", code=0)
        pid = first.pid
        self.expect(run(compile_argv("b.cpp", "b.obj"), ["b.obj"]), "returned", pid, 0)
        self.expect(run(compile_argv("c.cpp", "c.obj"), ["c.obj"]), "returned", pid, 0)

        failed = run(compile_argv("bad.cpp", "bad.obj"), ["bad.obj"])
        self.expect(failed, "returned", pid)
        self.assertNotEqual(failed.code, 0)
        self.expect(run(compile_argv("a.cpp", "a-again.obj"), ["a-again.obj"]), "returned", pid, 0)

        # A job's INCLUDE reaches the tool, and is gone for the next job.
        self.expect(run(compile_argv("probe.cpp", "probe.obj"), ["probe.obj"], with_inc), "returned", pid, 0)
        leaked = run(compile_argv("probe.cpp", "probe-noenv.obj"), ["probe-noenv.obj"])
        self.expect(leaked, "returned", pid)
        self.assertNotEqual(leaked.code, 0)

        # lld ends the process when it is done, whether it succeeded or not.
        self.expect(run(link_argv("ok.dll", "a.obj", "b.obj", "c.obj"), ["ok.dll"]), "exited", pid, 0)
        self.expect(run(compile_argv("b.cpp", "b-after-link.obj"), ["b-after-link.obj"]), "returned", pid, 0)
        fatal = run(link_argv("missing.dll", "no-such-object.obj"), ["missing.dll"])
        self.expect(fatal, "exited", pid)
        self.assertNotEqual(fatal.code, 0)
        self.expect(run(compile_argv("c.cpp", "c-after-fatal.obj"), ["c-after-fatal.obj"]), "returned", pid, 0)

        # A tool's exit(1): llvm-objdump on an input that does not exist.
        objdump = run([OBJDUMP, "-h", "no-such-input.o"])
        self.expect(objdump, "exited", pid, 1)
        self.expect(run(compile_argv("a.cpp", "a-after-exit.obj"), ["a-after-exit.obj"]), "returned", pid, 0)

        # The crash report holds addresses, which differ from run to run.
        crash = run(compile_argv("clang-crash.cpp", "clang-crash.obj", "/clang:-fno-crash-diagnostics"),
                    ["clang-crash.obj"], streams=False)
        self.expect(crash, "returned", pid)
        self.assertNotEqual(crash.code, 0)
        self.expect(run(compile_argv("b.cpp", "b-after-crash.obj"), ["b-after-crash.obj"]), "returned", pid, 0)

        p = srv.pool()
        print(f"\n  one worker: {p['jobs']} jobs, {p['returned']} returned, {p['exited']} exited "
              f"({p['survived_exits']} kept the worker), {p['resets']} resets", file=sys.stderr)
        self.assertEqual((p["launches"], p["retirements"], p["crashed"], p["lost"]), (1, 0, 0, 0), p)
        self.assertEqual(p["jobs"], 15, p)
        self.assertEqual((p["exited"], p["survived_exits"]), (3, 3), p)
        self.assertEqual(p["resets"], p["jobs"], "a reset after every job")

    def test_02_a_crash_is_reported_and_the_next_job_runs_on_a_new_worker(self):
        d = fresh_dir("crash")
        write(os.path.join(d, "a.cpp"), "int a_fn() { return 1; }\n")
        # lld traps before anything else when this is set. It is read when the C runtime
        # starts, so it is part of the environment the worker is launched with.
        env = dict(os.environ, FORCE_LLD_DIAGNOSTICS_CRASH="1")
        srv = self.server("crash", env)
        first = self.both(srv, compile_argv("a.cpp", "a.obj"), d, ["a.obj"], env)
        self.expect(first, "returned", code=0)
        crash = self.both(srv, link_argv("crash.dll", "a.obj"), d, ["crash.dll"], env, streams=False)
        self.expect(crash, "crashed", first.pid)
        self.assertNotEqual(crash.code, 0)
        self.assertFalse(alive(first.pid), "the crashed worker still runs")
        after = self.both(srv, compile_argv("a.cpp", "a-after-crash.obj"), d, ["a-after-crash.obj"], env)
        self.expect(after, "returned", code=0)
        self.assertNotEqual(after.pid, first.pid)
        p = srv.pool()
        print(f"\n  crash {crash.code:#x}: workers {first.pid} then {after.pid}, pool {p['launches']} launches, "
              f"{p['retirements']} retirements", file=sys.stderr)
        self.assertEqual((p["crashed"], p["retirements"], p["launches"]), (1, 1, 2), p)

    def test_03_many_jobs_on_one_worker_match_cold_and_its_memory_stays_flat(self):
        d = fresh_dir("many")
        write(os.path.join(d, "templates.h"), TEMPLATES_H)
        # A copy of its own for the precompiled header, so that the plain compiles
        # cannot use it.
        write(os.path.join(d, "pch.h"), TEMPLATES_H)
        for i in range(TUS):
            write(os.path.join(d, f"tu{i:03}.cpp"),
                  f'#include "templates.h"\nlong long tu{i:03}() {{ return walk<120>() + {i}; }}\n')
        write(os.path.join(d, "pchmake.cpp"), '#include "pch.h"\n')
        write(os.path.join(d, "pchuse.cpp"), '#include "pch.h"\nlong long pch_use() { return walk<120>(); }\n')
        write(os.path.join(d, "res.rc"), '1 24 { "buildozer" }\n')
        write(os.path.join(d, "asm.asm"), ".code\nasm_fn proc\n  mov eax, 7\n  ret\nasm_fn endp\nend\n")
        srv = self.server("many")

        samples = []  # (the worker's jobs, its private bytes after the reset)
        pid = None
        for i in range(TUS):
            ran = self.both(srv, compile_argv(f"tu{i:03}.cpp", f"tu{i:03}.obj"), d, [f"tu{i:03}.obj"])
            self.expect(ran, "returned", pid, 0)
            pid = ran.pid
            (w,) = srv.pool()["idle_workers"]
            samples.append((w["jobs"], w["private_bytes"]))
        jobs = [
            (compile_argv("pchmake.cpp", "pchmake.obj", "/Ycpch.h", "/Fppch.pch"), ["pch.pch", "pchmake.obj"]),
            (compile_argv("pchuse.cpp", "pchuse.obj", "/Yupch.h", "/Fppch.pch"), ["pchuse.obj"]),
            ([LLVM_RC, "/nologo", "/fo", "res.res", "res.rc"], ["res.res"]),
            ([ML64, "-c", "-Fo", "asm.obj", "asm.asm"], ["asm.obj"]),
        ]
        for argv, outputs in jobs:
            self.expect(self.both(srv, argv, d, outputs), "returned", pid, 0)
        link = self.both(srv, link_argv("many.dll", "tu000.obj", "tu001.obj", "pchuse.obj", "asm.obj"), d, ["many.dll"])
        self.expect(link, "exited", pid, 0)

        p = srv.pool()
        self.assertEqual((p["launches"], p["retirements"]), (1, 0), p)
        self.assertEqual(p["jobs"], TUS + len(jobs) + 1, p)
        self.assertEqual(p["resets"], p["jobs"], "a reset after every job")

        # The growth over the second half, as a least-squares slope: the first jobs
        # grow the worker into its steady state.
        half = samples[len(samples) // 2:]
        n = len(half)
        mx = sum(x for x, _ in half) / n
        my = sum(y for _, y in half) / n
        slope = sum((x - mx) * (y - my) for x, y in half) / sum((x - mx) ** 2 for x, _ in half)
        print(f"\n  {TUS} compiles on worker {pid}: private bytes {samples[0][1] / 2**20:.1f} MB after the first, "
              f"{samples[-1][1] / 2**20:.1f} MB after the last, {slope / 2**20:.3f} MB/job over the second half",
              file=sys.stderr)
        self.assertLess(slope, 1 << 20, samples)

    def objdump_object(self, d):
        write(os.path.join(d, "f.cpp"), "int f(int *p, int i) { return p[i] * 3 + i; }\n")
        r = subprocess.run(compile_argv("f.cpp", "f.obj", "/O2"), cwd=d, capture_output=True)
        self.assertEqual(r.returncode, 0, r)

    def test_04_a_command_line_option_does_not_outlive_its_job(self):
        d = fresh_dir("option")
        self.objdump_object(d)
        srv = self.server("option")
        # --x86-asm-syntax is an LLVM command-line option, kept in a global registry.
        intel = self.both(srv, [OBJDUMP, "-d", "--x86-asm-syntax=intel", "f.obj"], d)
        plain = self.both(srv, [OBJDUMP, "-d", "f.obj"], d)
        self.expect(intel, "returned", code=0)
        self.expect(plain, "returned", intel.pid, 0)
        self.assertNotEqual(intel.out, plain.out, "the option changes nothing: the test cannot see a leak")
        self.assertEqual(srv.pool()["launches"], 1)

    def test_05_a_link_that_uses_the_thread_pool_keeps_its_worker(self):
        d = fresh_dir("threadpool")
        self.objdump_object(d)
        # lld returns from main rather than ending the process, so the worker resets
        # after it; and its inputs are opened on the Windows thread pool, which the
        # worker runs on threads of its own.
        env = dict(os.environ, LLD_IN_TEST="1")
        argv = link_argv("pool.dll", "f.obj", extra=())
        srv = self.server("emulated", env)
        first = self.both(srv, argv, d, ["pool.dll"], env)
        self.expect(first, "returned", code=0)
        self.expect(self.both(srv, argv, d, ["pool.dll"], env), "returned", first.pid, 0)
        self.expect(self.both(srv, compile_argv("f.cpp", "f-after.obj"), d, ["f-after.obj"], env),
                    "returned", first.pid, 0)
        p = srv.pool()
        self.assertEqual((p["launches"], p["retirements"]), (1, 0), p)


def setUpModule():
    if not BIN or not WORK:
        raise unittest.SkipTest("BUILDOZER_TEST_BIN or BUILDOZER_TEST_SERVE_DIR is not set")
    images = {os.path.normcase(os.path.realpath(os.path.join(BIN, t + ".exe"))) for t in TOOLS}
    if len(images) != 1:
        raise unittest.SkipTest(f"{', '.join(TOOLS)} in {BIN} are not links to one executable")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)


if __name__ == "__main__":
    unittest.main(verbosity=2)
