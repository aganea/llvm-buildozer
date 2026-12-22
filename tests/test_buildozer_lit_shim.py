"""Tests of the lit shim's warm path against a real `buildozer serve`.

    set BUILDOZER_EXE=...\\release\\buildozer.exe
    set BUILDOZER_TEST_BIN=C:\\llvm\\build\\bin      (FileCheck.exe and not.exe, poolable)
    python tests\\test_buildozer_lit_shim.py

Skipped without BUILDOZER_TEST_BIN. Starts its own server on a pipe of its own and
stops it at the end. What it covers is how lit waits for a warm job: poll, wait
with and without a timeout, terminate from lit's thread and from another one, a
pipeline, `not`, whose job keeps a thread of its own, and a Popen lit drops without
waiting for it.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
import weakref
import _winapi

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("BUILDOZER_TEST_BIN", "")
PIPE = f"bz-shim-test-{os.getpid()}"
os.environ["BUILDOZER_LIT_PIPE"] = "\\\\.\\pipe\\" + PIPE
sys.path.insert(0, os.path.join(HERE, "..", "lit"))
import buildozer_lit_shim as shim  # noqa: E402

ORIGINAL_POPEN = subprocess.Popen
server = None


def setUpModule():
    global server
    if not BIN:
        raise unittest.SkipTest("BUILDOZER_TEST_BIN is not set")
    exe = os.environ.get("BUILDOZER_EXE") or os.path.join(HERE, "..", "target", "release", "buildozer.exe")
    server = ORIGINAL_POPEN([exe, "serve", "--pipe", PIPE, "--parent", str(os.getpid())],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 15
    while not os.path.exists(os.environ["BUILDOZER_LIT_PIPE"]):
        if time.monotonic() > deadline:
            raise RuntimeError("the server did not start")
        time.sleep(0.05)
    shim.install()


def tearDownModule():
    subprocess.Popen = ORIGINAL_POPEN
    if server is not None:
        exe = server.args[0]
        ORIGINAL_POPEN([exe, "serve", "--pipe", PIPE, "--stop"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL).wait()
        server.wait(30)


def tool(name):
    return os.path.join(BIN, name + ".exe")


class WarmWait(unittest.TestCase):
    def setUp(self):
        self.check = os.path.join(os.environ.get("TEMP", "."), f"bz-shim-check-{os.getpid()}.txt")
        with open(self.check, "w") as f:
            f.write("CHECK: hello\n")

    def tearDown(self):
        os.unlink(self.check)

    def popen(self, argv, **kw):
        p = subprocess.Popen(argv, **kw)
        self.assertIsNotNone(p._bz, f"{argv[0]} was not served warm: {dict(shim._reasons)}")
        return p

    def test_communicate_has_no_thread_per_job(self):
        before = threading.active_count()
        p = self.popen([tool("FileCheck"), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertIsNone(p._bz.thread)
        self.assertEqual(threading.active_count(), before, "no thread was started for the job")
        out, err = p.communicate()
        self.assertEqual(p.returncode, 0)
        self.assertIn(b"LLVM", out)

    def test_poll_then_wait(self):
        p = self.popen([tool("FileCheck"), self.check], stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # FileCheck reads its input to the end first: still running.
        self.assertIsNone(p.poll())
        p.stdin.write(b"hello\n")
        p.stdin.close()
        self.assertEqual(p.wait(30), 0)
        self.assertEqual(p.poll(), 0)

    def test_wait_times_out_then_terminate(self):
        p = self.popen([tool("FileCheck"), self.check], stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            p.wait(0.3)
        self.assertGreaterEqual(time.monotonic() - t, 0.25)
        p.terminate()
        self.assertEqual(p.wait(30), 1, "a cancelled job reports 1, as TerminateProcess(h, 1)")
        p.stdin.close()

    def test_terminate_from_another_thread_wakes_the_waiter(self):
        p = self.popen([tool("FileCheck"), self.check], stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        threading.Timer(0.3, p.terminate).start()
        t = time.monotonic()
        self.assertEqual(p.wait(), 1)
        self.assertLess(time.monotonic() - t, 10)
        p.stdin.close()

    def test_pipeline(self):
        a = self.popen([tool("FileCheck"), "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        check = os.path.join(os.path.dirname(self.check), f"bz-shim-check2-{os.getpid()}.txt")
        with open(check, "w") as f:
            f.write("CHECK: LLVM\n")
        try:
            b = self.popen([tool("FileCheck"), check], stdin=a.stdout, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
            a.stdout.close()
            out, err = b.communicate()
            self.assertEqual((b.returncode, a.wait()), (0, 0), err)
        finally:
            os.unlink(check)

    def test_not_keeps_its_thread_and_its_rules(self):
        p = self.popen([tool("not"), tool("FileCheck"), self.check], stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.assertIsNotNone(p._bz.thread)
        _, err = p.communicate(b"goodbye\n")
        self.assertEqual(p.returncode, 0, "FileCheck failed, so `not` succeeds")


class Abandoned(unittest.TestCase):
    """A Popen lit drops without waiting for it: a pipeline whose next command is not
    found, where TestRunner.py raises after it started the earlier ones. A shim that
    kept such a Popen in `_running` until the same worker ran another job of this lit
    process would release it inside `_running_lock` when replacing the entry, and
    Popen.__del__ would read the old job's exit and take the lock again, so the lit
    worker would hang. Each case here lets go of the last reference inside that lock,
    on a thread of its own so that a deadlock fails the test instead of hanging it."""

    def drop_inside_the_lock(self, argv, **kw):
        result = {}

        def body():
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
            job = p._bz
            if job is None:
                result["cold"] = dict(shim._reasons)
                return
            # The exit reply arrives on the read posted when the job was accepted.
            if job.conn._ov is not None:
                _winapi.WaitForSingleObject(job.conn._ov.event, 30000)
            result["job"] = job
            ref, pid = weakref.ref(p), p.pid
            with shim._running_lock, warnings.catch_warnings():
                # Its pipes are dropped unread, as lit drops them.
                warnings.simplefilter("ignore", ResourceWarning)
                del p
                # What `_running[pid] = <the next job>` did when this worker ran
                # another job of the same lit process.
                shim._running.pop(pid, None)
            result["gone"] = ref() is None

        t = threading.Thread(target=body, daemon=True)
        t.start()
        t.join(30)
        if t.is_alive():
            # The thread waits for the lock it holds. Release it from here, or every
            # later test would wait for it too.
            shim._running_lock.release()
            self.fail("releasing the Popen inside _running_lock deadlocked")
        self.assertNotIn("cold", result, f"{argv[0]} was not served warm")
        self.assertTrue(result["gone"], "nothing in the shim keeps a Popen lit has dropped")
        return result["job"]

    def test_a_dropped_job_is_let_go_without_a_lock(self):
        before = len(getattr(shim, "_abandoned", ()))
        job = self.drop_inside_the_lock([tool("FileCheck"), "--version"])
        self.assertEqual(len(shim._abandoned), before + 1)
        self.assertTrue(job.cancelled and job.conn.closed, "its connection is closed, the protocol's cancel")
        # The worker is fine: the job had ended, so closing cancelled nothing.
        p = subprocess.Popen([tool("FileCheck"), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, _ = p.communicate()
        self.assertEqual((p.returncode, b"LLVM" in out), (0, True))

    def test_a_dropped_not_job_is_finished_by_its_thread(self):
        job = self.drop_inside_the_lock([tool("not"), tool("FileCheck"), "--version"])
        self.assertIsNotNone(job.thread)
        self.assertTrue(job.done.wait(30), "the thread finished the job")
        job.thread.join(30)
        self.assertFalse(job.thread.is_alive())


class WrittenSinceLit(unittest.TestCase):
    """The rule that runs a program written after lit started cold, on
    plain files: what counts is the later of their creation and modification times."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="bz-shim-since-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.since = shim.SINCE
        self.addCleanup(setattr, shim, "SINCE", self.since)

    def write(self, name):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(name)
        return path

    def test_the_later_of_creation_and_modification_counts(self):
        self.assertLess(self.since, time.time_ns(), "set when the module was loaded")
        old = self.write("old.txt")
        shim.SINCE = time.time_ns() + 1
        time.sleep(0.05)
        self.assertFalse(shim.written_since_lit(old), "there before lit started")
        self.assertTrue(shim.written_since_lit(self.write("new.txt")), "created since")
        # `cp -p`: a new file with the old file's modification time.
        copy = os.path.join(self.dir, "copy.txt")
        shutil.copy2(old, copy)
        self.assertLess(os.stat(copy).st_mtime_ns, shim.SINCE)
        self.assertTrue(shim.written_since_lit(copy), "copied since, the time kept")
        # Written again in place: created before, modified since.
        with open(old, "a") as f:
            f.write("again")
        self.assertTrue(shim.written_since_lit(old), "rewritten since")
        self.assertFalse(shim.written_since_lit(os.path.join(self.dir, "missing.txt")))

    def test_lit_s_workers_inherit_when_lit_started(self):
        self.assertEqual(os.environ.get("BUILDOZER_LIT_SINCE"), str(self.since))
        self.assertIn("BUILDOZER_LIT_SINCE", shim.JOB_ONLY_ENV, "not part of a pool's environment")


if __name__ == "__main__":
    unittest.main(verbosity=2)
