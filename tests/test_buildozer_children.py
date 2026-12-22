"""Tests of the processes warm jobs start, run in other warm workers.

    set BUILDOZER_EXE=...\\release\\buildozer.exe
    set BUILDOZER_TEST_BIN=<an LLVM bin folder: clang-cl, lld-link, llvm-reduce, FileCheck>
    set BUILDOZER_TEST_CHILDREN_DIR=<a work folder of its own; emptied first>
    python tests\\test_buildozer_children.py       (inside vcvars64: clang-cl links programs)

Skipped without BUILDOZER_TEST_BIN or BUILDOZER_TEST_CHILDREN_DIR, which must be a folder
where compiling and running programs is allowed: not the temporary folder, which an
antivirus may watch. TEMP and TMP should point under it too: clang-cl and llvm-reduce
write their temporary files there.

Every case runs a command warm, through a server of its own, and cold, and compares
them. The server's status counts the children: run warm, or started cold and why.
"""
import ctypes
import ctypes.wintypes as wt
import json
import msvcrt
import os
import re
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

WORK = os.environ.get("BUILDOZER_TEST_CHILDREN_DIR", "")
BIN = os.environ.get("BUILDOZER_TEST_BIN", "")
EXE = os.environ.get("BUILDOZER_EXE") or os.path.join(HERE, "..", "target", "release", "buildozer.exe")
CLANG_CL = os.path.join(BIN, "clang-cl.exe")
LLVM_REDUCE = os.path.join(BIN, "llvm-reduce.exe")
FILECHECK = os.path.join(BIN, "FileCheck.exe")

A_C = '#include <stdio.h>\nint b(void);\nint main(void) { printf("a+b=%d\\n", 1 + b()); return 0; }\n'
B_C = "int b(void) { return 2; }\n"
BAD_C = "int b(void) { return ; }\nint c(void) { return undeclared; }\n"
PCH_H = "#include <stdio.h>\ninline int twice(int x) { return 2 * x; }\n"
PCH_CPP = '#include "pch.h"\n'
USE_CPP = '#include "pch.h"\nint use() { return twice(21); }\n'
# A compile that takes seconds: constant evaluation of a long loop.
SLOW_CPP = """
constexpr unsigned long long spin(unsigned long long n) {
  unsigned long long s = 0;
  for (unsigned long long i = 0; i < n; ++i) s += i ^ (s >> 3);
  return s;
}
static_assert(spin(SPIN) != 1, "");
int slow() { return 0; }
"""
# About 2 us an iteration on an optimized clang: 8 s.
SLOW_FLAGS = ["/DSPIN=4000000ULL", "/clang:-fconstexpr-steps=2000000000"]
REDUCE_LL = """; CHECK-INTERESTINGNESS: define void @keep
define void @keep() {
  call void @a()
  call void @b()
  ret void
}
define void @a() {
  %x = add i32 1, 2
  call void @b()
  ret void
}
define void @b() {
  %y = mul i32 3, 4
  ret void
}
define i32 @c(i32 %p) {
  %z = add i32 %p, 1
  %w = mul i32 %z, %z
  ret i32 %w
}
define i32 @d(i32 %p) {
  %r = call i32 @c(i32 %p)
  ret i32 %r
}
"""


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(text)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def fresh_dir(name):
    d = os.path.join(WORK, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


# --- processes, by Toolhelp ---------------------------------------------------

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
_k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
_k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_k32.CloseHandle.argtypes = [wt.HANDLE]


def processes():
    """(pid, parent pid, exe) of every process."""
    snap = _k32.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    out = []
    e = PROCESSENTRY32W()
    e.dwSize = ctypes.sizeof(e)
    ok = _k32.Process32FirstW(snap, ctypes.byref(e))
    while ok:
        out.append((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
        ok = _k32.Process32NextW(snap, ctypes.byref(e))
    _k32.CloseHandle(snap)
    return out


def alive(pid):
    try:
        h = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    except OSError:
        return False
    try:
        return _winapi.WaitForSingleObject(h, 0) != 0
    finally:
        _winapi.CloseHandle(h)


def wait_gone(pids, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        left = [p for p in pids if alive(p)]
        if not left:
            return []
        time.sleep(0.05)
    return [p for p in pids if alive(p)]


# --- the server -----------------------------------------------------------------

class Server:
    def __init__(self, name, per_image=4, env=None):
        self.pipe = f"bz-children-test-{name}-{os.getpid()}-{time.monotonic_ns()}"
        self.full = bc.full_pipe_name(self.pipe)
        self.log = open(os.path.join(WORK, f"serve-{name}.log"), "wb")
        self.proc = subprocess.Popen([EXE, "serve", "--pipe", self.pipe, "--per-image", str(per_image),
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

    def children(self):
        """{(parent, program, warm, cold_because): count}"""
        return {(c["parent"], c["program"], bool(c.get("warm")), c.get("cold_because", "")): c["count"]
                for c in self.status().get("children", [])}

    def busy(self):
        return sum(p["live"] - p["idle"] for p in self.status()["pools"])

    def settle(self, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.busy() == 0:
                return
            time.sleep(0.05)
        raise RuntimeError(f"the server did not settle: {self.status()['pools']}")

    def workers(self):
        """Pids of the server's processes: its workers."""
        return {pid for pid, ppid, _ in processes() if ppid == self.proc.pid}

    def idle_pids(self):
        return {w["pid"] for p in self.status()["pools"] for w in p["idle_workers"]}

    def stop(self):
        if self.proc.poll() is None:
            subprocess.run([EXE, "serve", "--pipe", self.pipe, "--stop"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            self.proc.wait(60)
        self.log.close()


def delta(before, after):
    """What was counted between two `Server.children()`, without the zeros."""
    out = {}
    for k, v in after.items():
        d = v - before.get(k, 0)
        if d:
            out[k] = d
    return out


def warm_count(d):
    return sum(v for (_, _, warm, _), v in d.items() if warm)


def cold_count(d):
    return sum(v for (_, _, warm, _), v in d.items() if not warm)


def run_warm(test, srv, argv, cwd, env=None):
    got = bc.run_capture(argv, cwd=cwd, env=env, pipe=srv.full)
    test.assertIsNotNone(got, f"not served warm: {argv}")
    srv.settle()
    return got


def run_cold(argv, cwd, env=None):
    r = subprocess.run(argv, cwd=cwd, env=env, capture_output=True)
    return r.returncode, r.stdout, r.stderr


def start_job(argv, cwd, pipe):
    """The parent job, started with pipes this test drains: (Started, readers)."""
    in_r, in_w = _winapi.CreatePipe(None, 0)
    out_r, out_w = _winapi.CreatePipe(None, 0)
    err_r, err_w = _winapi.CreatePipe(None, 0)
    job, why = bc.start(argv, in_r, out_w, err_w, cwd=cwd, pipe=pipe)
    for h in (in_r, out_w, err_w):
        _winapi.CloseHandle(h)
    _winapi.CloseHandle(in_w)
    if job is None:
        _winapi.CloseHandle(out_r)
        _winapi.CloseHandle(err_r)
        raise AssertionError(f"not served warm: {why}")
    outs = {}

    def drain(h, key):
        with open(msvcrt.open_osfhandle(h, os.O_RDONLY), "rb") as f:
            outs[key] = f.read()

    readers = [threading.Thread(target=drain, args=(out_r, "out"), daemon=True),
               threading.Thread(target=drain, args=(err_r, "err"), daemon=True)]
    for t in readers:
        t.start()
    return job, readers, outs


def wait_busy(srv, n, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if srv.busy() >= n:
            return
        time.sleep(0.02)
    raise AssertionError(f"never {n} busy workers: {srv.status()['pools']}")


server = None


def setUpModule():
    global server
    if not BIN or not WORK:
        raise unittest.SkipTest("BUILDOZER_TEST_BIN or BUILDOZER_TEST_CHILDREN_DIR is not set")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    server = Server("main", per_image=6)


def tearDownModule():
    if server is not None:
        server.stop()


class Children(unittest.TestCase):
    def two_files(self, name):
        d = fresh_dir(name)
        write(os.path.join(d, "a.c"), A_C)
        write(os.path.join(d, "b.c"), B_C)
        return d

    def test_01_two_files_compiled_and_linked_run_their_children_warm(self):
        argv = [CLANG_CL, "/nologo", "-fuse-ld=lld", "a.c", "b.c", "/Fe:prog.exe"]
        results = {}
        for mode in ("warm", "children-cold", "cold"):
            d = self.two_files(f"link-{mode}")
            before = server.children()
            if mode == "cold":
                got = run_cold(argv, d)
            else:
                env = dict(os.environ, BUILDOZER_CHILDREN="cold") if mode == "children-cold" else None
                got = run_warm(self, server, argv, d, env)
            counted = delta(before, server.children())
            ran = run_cold([os.path.join(d, "prog.exe")], d)
            results[mode] = (got, ran, counted)
            print(f"\n  {mode}: clang-cl {got[0]}, prog {ran}, children {counted}", file=sys.stderr)
        (got, ran, counted) = results["warm"]
        self.assertEqual(got[0], 0, got)
        self.assertEqual(ran, (0, b"a+b=3\r\n", b""))
        self.assertEqual(warm_count(counted), 3, counted)
        self.assertEqual(cold_count(counted), 0, counted)
        programs = sorted(k[1] for k in counted for _ in range(counted[k]))
        self.assertEqual(len([p for p in programs if p.startswith("lld")]), 1, programs)
        for mode in ("children-cold", "cold"):
            self.assertEqual(results[mode][0], got, mode)
            self.assertEqual(results[mode][1], ran, mode)
        counted = results["children-cold"][2]
        self.assertEqual(warm_count(counted), 0, counted)
        self.assertEqual(cold_count(counted), 3, counted)
        for k in counted:
            self.assertIn("BUILDOZER_CHILDREN=cold", k[3])

    def test_02_a_pch_made_warm_is_used_and_its_object_matches_cold(self):
        yc = [CLANG_CL, "/nologo", "/c", "/Brepro", "/Ycpch.h", "pch.cpp", "/Fppch.pch", "/Fopch.obj"]
        yu = [CLANG_CL, "/nologo", "/c", "/Brepro", "/Yupch.h", "use.cpp", "/Fppch.pch", "/Fouse.obj"]
        objs = {}
        for mode in ("warm", "cold"):
            d = fresh_dir(f"pch-{mode}")
            write(os.path.join(d, "pch.h"), PCH_H)
            write(os.path.join(d, "pch.cpp"), PCH_CPP)
            write(os.path.join(d, "use.cpp"), USE_CPP)
            before = server.children()
            for argv in (yc, yu):
                got = run_warm(self, server, argv, d) if mode == "warm" else run_cold(argv, d)
                self.assertEqual(got, (0, b"", b""), (mode, argv))
            counted = delta(before, server.children())
            if mode == "warm":
                print(f"\n  /Yc then /Yu warm: children {counted}", file=sys.stderr)
                self.assertEqual(warm_count(counted), 2, counted)
                self.assertEqual(cold_count(counted), 0, counted)
            objs[mode] = [read(os.path.join(d, n)) for n in ("pch.obj", "use.obj")]
        self.assertEqual(objs["warm"][0], objs["cold"][0], "pch.obj")
        self.assertEqual(objs["warm"][1], objs["cold"][1], "use.obj")

    def test_03_an_error_in_the_second_file_reads_as_cold(self):
        argv = [CLANG_CL, "/nologo", "/c", "a.c", "bad.c"]
        got = {}
        for mode in ("warm", "cold"):
            d = fresh_dir("error")  # the same folder: the diagnostics name it
            write(os.path.join(d, "a.c"), A_C)
            write(os.path.join(d, "bad.c"), BAD_C)
            before = server.children()
            got[mode] = run_warm(self, server, argv, d) if mode == "warm" else run_cold(argv, d)
            if mode == "warm":
                counted = delta(before, server.children())
                print(f"\n  error: {got[mode][0]}, children {counted}", file=sys.stderr)
                self.assertEqual(warm_count(counted), 2, counted)
        self.assertNotEqual(got["cold"][0], 0)
        self.assertIn(b"error", got["cold"][2] + got["cold"][1])
        self.assertEqual(got["warm"], got["cold"])

    def test_04_a_parent_reporting_process_statistics_starts_them_cold(self):
        argv = [CLANG_CL, "/nologo", "/c", "a.c", "b.c", "/clang:-fproc-stat-report"]
        got = {}
        for mode in ("warm", "cold"):
            d = self.two_files("stats")
            before = server.children()
            got[mode] = run_warm(self, server, argv, d) if mode == "warm" else run_cold(argv, d)
            if mode == "warm":
                counted = delta(before, server.children())
                print(f"\n  -fproc-stat-report: children {counted}\n{got[mode][1].decode()}", file=sys.stderr)
                self.assertEqual(warm_count(counted), 0, counted)
                self.assertEqual(cold_count(counted), 2, counted)
                for k in counted:
                    self.assertEqual(k[3], "the parent reports process statistics")
        shape = lambda b: re.sub(rb"\d+(\.\d+)?", b"N", b)
        self.assertEqual(got["warm"][0], 0)
        self.assertEqual(got["warm"][0], got["cold"][0])
        self.assertEqual(shape(got["warm"][1]), shape(got["cold"][1]))
        self.assertEqual(got["warm"][1].count(b"output="), 2, got["warm"][1])

    def test_05_a_full_pool_starts_the_child_cold_and_the_job_succeeds(self):
        srv = Server("full", per_image=1)
        try:
            argv = [CLANG_CL, "/nologo", "/c", "a.c", "b.c"]
            d = self.two_files("full")
            before = srv.children()
            got = run_warm(self, srv, argv, d)
            counted = delta(before, srv.children())
            print(f"\n  one worker per image: children {counted}", file=sys.stderr)
            self.assertEqual(got, (0, b"", b""))
            self.assertTrue(os.path.isfile(os.path.join(d, "a.obj")) and os.path.isfile(os.path.join(d, "b.obj")))
            self.assertEqual(warm_count(counted), 0, counted)
            self.assertEqual(cold_count(counted), 2, counted)
            for k in counted:
                self.assertIn("the server: busy", k[3])
        finally:
            srv.stop()

    def slow_job(self, srv, name):
        d = fresh_dir(name)
        write(os.path.join(d, "slow.cpp"), SLOW_CPP)
        write(os.path.join(d, "b.c"), B_C)
        argv = [CLANG_CL, "/nologo", "/c", "slow.cpp", "b.c"] + SLOW_FLAGS
        srv.settle()
        job, readers, outs = start_job(argv, d, srv.full)
        wait_busy(srv, 2)
        busy = srv.workers() - srv.idle_pids()
        return job, readers, outs, busy

    def test_06_a_cancelled_parent_leaves_no_process_and_no_busy_worker(self):
        before = server.status()["cancelled"]
        job, readers, _, busy = self.slow_job(server, "cancel")
        print(f"\n  busy workers while the child runs: {sorted(busy)}", file=sys.stderr)
        self.assertGreaterEqual(len(busy), 2, busy)
        t = time.monotonic()
        job.cancel()
        left = wait_gone(busy, 30)
        gone_ms = (time.monotonic() - t) * 1e3
        self.assertEqual(left, [], "workers still running after the cancel")
        server.settle()
        for r in readers:
            r.join(10)
        print(f"  all gone {gone_ms:.0f} ms after the cancel", file=sys.stderr)
        self.assertGreaterEqual(server.status()["cancelled"], before + 1)
        # Every process the server has is an idle worker.
        self.assertEqual(server.workers() - server.idle_pids(), set())

    def test_07_llvm_reduce_with_filecheck_reduces_as_cold(self):
        for jobs in ([], ["-j", "4"]):
            outs = {}
            for mode in ("warm", "cold"):
                d = fresh_dir("reduce" + "".join(jobs))
                write(os.path.join(d, "in.ll"), REDUCE_LL)
                argv = [LLVM_REDUCE, "--test", FILECHECK, "--test-arg", "--check-prefix=CHECK-INTERESTINGNESS",
                        "--test-arg", "in.ll", "--test-arg", "--input-file", "in.ll", "-o", "out.ll"] + jobs
                before = server.children()
                t = time.monotonic()
                got = run_warm(self, server, argv, d) if mode == "warm" else run_cold(argv, d)
                ms = (time.monotonic() - t) * 1e3
                counted = delta(before, server.children())
                self.assertEqual(got[0], 0, got)
                outs[mode] = read(os.path.join(d, "out.ll"))
                print(f"\n  llvm-reduce {' '.join(jobs)} {mode}: {ms:.0f} ms, children {counted}", file=sys.stderr)
                if mode == "warm":
                    self.assertGreater(warm_count(counted), 0, counted)
                    self.assertEqual(cold_count(counted), 0, counted)
            self.assertEqual(outs["warm"], outs["cold"], jobs)
            self.assertIn(b"define void @keep", outs["warm"])

    def test_08_the_off_switch_runs_every_child_cold(self):
        srv = Server("off", env=dict(os.environ, BUILDOZER_CHILDREN="cold"))
        try:
            argv = [CLANG_CL, "/nologo", "/c", "a.c", "b.c"]
            d = self.two_files("off")
            got = run_warm(self, srv, argv, d)
            counted = srv.children()
            print(f"\n  BUILDOZER_CHILDREN=cold at the server: children {counted}", file=sys.stderr)
            self.assertEqual(got, (0, b"", b""))
            self.assertEqual(warm_count(counted), 0, counted)
            self.assertEqual(cold_count(counted), 2, counted)
            for k in counted:
                self.assertIn("runs children cold", k[3])
        finally:
            srv.stop()

    def test_09_a_server_that_dies_takes_the_waiting_parent_with_it(self):
        srv = Server("dies")
        try:
            job, readers, _, busy = self.slow_job(srv, "dies")
            workers = srv.workers()
            print(f"\n  server {srv.proc.pid}, workers {sorted(workers)}, busy {sorted(busy)}", file=sys.stderr)
            ended = {}

            def wait():
                try:
                    ended["code"] = job.wait()
                except Exception as e:  # the server went away
                    ended["error"] = str(e)

            waiter = threading.Thread(target=wait, daemon=True)
            waiter.start()
            t = time.monotonic()
            srv.proc.kill()
            srv.proc.wait(30)
            left = wait_gone(workers, 30)
            waiter.join(30)
            print(f"  {(time.monotonic() - t) * 1e3:.0f} ms: left {left}, client {ended}", file=sys.stderr)
            self.assertEqual(left, [], "workers outlived their server")
            self.assertFalse(waiter.is_alive(), "the client still waits")
            self.assertIn("error", ended)
        finally:
            srv.log.close()

    def event_request(self, srv, argv, cwd):
        """A run request asking for an exit event, as a worker's hook sends it:
        (connection, event handle in this process, the request's pipes)."""
        in_r, in_w = _winapi.CreatePipe(None, 0)
        out_r, out_w = _winapi.CreatePipe(None, 0)
        conn = bc.connect(srv.full)
        bc._send(conn, {"kind": "run", "version": bc.PROTOCOL_VERSION, "program": argv[0], "argv": argv,
                        "cwd": cwd, "env": bc.environment_block(), "stdin": in_r, "stdout": out_w,
                        "stderr": out_w, "exit_event": True})
        reply = bc._recv(conn)
        self.assertEqual(reply["kind"], "accepted", reply)
        self.assertIn("exit_event", reply)
        for h in (in_r, out_w, in_w):
            _winapi.CloseHandle(h)
        return conn, reply["exit_event"], out_r

    def test_10_the_exit_event_follows_the_exit_reply_and_a_cancel(self):
        d = self.two_files("event")
        write(os.path.join(d, "slow.cpp"), SLOW_CPP)
        server.settle()
        # Signalled once the job has ended, with the reply already in the pipe.
        conn, event, out_r = self.event_request(server, [CLANG_CL, "/nologo", "/c", "b.c"], d)
        self.assertEqual(_winapi.WaitForSingleObject(event, 60_000), 0)
        reply = bc._recv(conn)
        self.assertEqual((reply["kind"], reply["code"]), ("exit", 0), reply)
        conn.close()
        _winapi.CloseHandle(event)
        _winapi.CloseHandle(out_r)
        server.settle()
        # Not signalled while the job runs; signalled once the connection closes.
        conn, event, out_r = self.event_request(server, [CLANG_CL, "/nologo", "/c", "slow.cpp"] + SLOW_FLAGS, d)
        self.assertEqual(_winapi.WaitForSingleObject(event, 1000), 0x102, "signalled while the job runs")
        conn.close()
        t = time.monotonic()
        self.assertEqual(_winapi.WaitForSingleObject(event, 30_000), 0, "not signalled after the cancel")
        print(f"\n  signalled {(time.monotonic() - t) * 1e3:.0f} ms after the connection closed", file=sys.stderr)
        _winapi.CloseHandle(event)
        _winapi.CloseHandle(out_r)
        server.settle()


if __name__ == "__main__":
    unittest.main(verbosity=2)
