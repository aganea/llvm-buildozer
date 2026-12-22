"""Route lit's child processes through `buildozer serve`, from inside lit.

Loaded into lit's processes (the main one and its workers) by `sitecustomize.py`
in `lit/buildozer_lit/`, which `lit/buildozer_lit.py` puts on PYTHONPATH. Nothing
in the llvm-project checkout changes.

How: `subprocess.Popen` is replaced by a subclass whose `_execute_child` is the only
real difference. Popen has already prepared the three child handles (pipes, files,
NUL) by the time it is called; the subclass sends them with the job to the server
and, if the server says "fallback", calls the original `_execute_child` with the same
arguments, so a cold child is created exactly as it would have been. A warm job is
then waited for through the connection instead of a process handle.

`not` (llvm/utils/not/not.cpp) is emulated here rather than run: lit starts a real
`not.exe` for `not --crash` and for a `| not` that a substitution turned into a path,
and that `not.exe` would start the tool it wraps cold. The emulation applies not.cpp's
rules to the wrapped tool's warm result; whenever it cannot be exact (the tool is not
found, nothing to run, the tool is not poolable) the real `not.exe` runs instead.

Environment, read once per process:
  BUILDOZER_LIT_PIPE     the server's pipe; without it this module does nothing
  BUILDOZER_LIT_EXCLUDE  tools to always run cold, by name: "llc,opt" (case and
                         ".exe" ignored); "*" for every tool, which with
                         BUILDOZER_LIT_TRACE traces a cold run
  BUILDOZER_LIT_SINCE    when lit started, ns since 1970: set by lit's process for
                         its workers; programs written later run cold
  BUILDOZER_LIT_STATS    a directory; each process writes <pid>.json there at exit
  BUILDOZER_LIT_TRACE    a directory; each process appends one JSON line per child,
                         warm or cold, to <pid>.jsonl: worker pid, argv, cwd, the exit
                         reply, and clock readings (QueryPerformanceCounter ticks, the
                         clock the server's and worker's readings use; see
                         `buildozer serve --timing`) at: Popen entered, the shim
                         entered, the job accepted (or the cold child created), Popen
                         returned, the exit reply read, and lit's wait returned
"""
import atexit
import collections
import ctypes
import ctypes.wintypes as wt
import json
import os
import signal
import subprocess
import sys
import threading
import time
import _winapi
import weakref

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import buildozer_client as bc  # noqa: E402

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetFileType.argtypes = [wt.HANDLE]
_k32.GetFileType.restype = wt.DWORD
_k32.GetConsoleMode.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
_k32.WriteFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
_k32.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_int64)]
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, ctypes.c_void_p]
_k32.CreateEventW.restype = wt.HANDLE
_k32.SetEvent.argtypes = [wt.HANDLE]
_k32.CloseHandle.argtypes = [wt.HANDLE]


def _qpc():
    t = ctypes.c_int64()
    _k32.QueryPerformanceCounter(ctypes.byref(t))
    return t.value

PIPE = os.environ.get("BUILDOZER_LIT_PIPE", "")
EXCLUDE = {n.strip().lower().removesuffix(".exe") for n in os.environ.get("BUILDOZER_LIT_EXCLUDE", "").split(",") if n.strip()}
# Variables lit sets per test (TestRunner.py). The server launches a worker with the
# job's environment, so that static constructors read what they would cold, and keeps
# a pool per environment; these would make that a pool per test. No LLVM tool reads
# them, before `main` or after.
JOB_ONLY_ENV = ["LIT_CURRENT_TESTCASE", "BUILDOZER_LIT_SINCE"]

# When lit started, in ns since 1970. A program created or written after
# that runs cold: a test built or copied it, and may build it again or delete it, which
# a warm worker would prevent, since it keeps its image mapped (`lld-link: error:
# failed to write output ... permission denied`). The later of the creation and the
# modification time counts, as `cp -p` keeps the modification time. Set by the first
# process that loads this module, lit's own, and inherited by its workers. An
# antivirus that marks a new executable can change its modification time a moment
# after the link (about 80 ms with one product), so a tool linked just before lit started
# may run cold for the whole run: slower, not wrong.
SINCE = int(os.environ.get("BUILDOZER_LIT_SINCE") or 0)
if not SINCE and PIPE:
    SINCE = time.time_ns()
    os.environ["BUILDOZER_LIT_SINCE"] = str(SINCE)

# Tools that always run cold, and why.
#
# JIT tools: the code they generate is linked against the process's
# symbols at run time, and `printf` and friends resolve to the C runtime DLL already
# loaded in the process (msvcrt.dll), not to the tool's static CRT. That DLL set up
# its own standard streams when the worker started, from the worker's own handles,
# and the worker does not repoint them for a job: a warm `lli` would print its
# program's output into the server's log (ExecutionEngine/MCJIT/frem.ll and four
# others in check-llvm). They run cold until the worker redirects that CRT too.
#
# c-index-test: 7 tests of clang's Index directory end differently warm,
# also on a worker's first job, so not from state left by an earlier one: diagnostics
# printed with source ranges (keep-going.cpp), no LIBCLANG_TIMING report
# (complete-preamble.cpp), libclang's crash message missing
# (crash-recovery-modules.m), and four preamble or PCH tests. Not root-caused.
_JIT = "jit: runs generated code against msvcrt.dll's stdio"
COLD_TOOLS = {
    "lli": _JIT,
    "lli-child-target": _JIT,
    "llvm-jitlink": _JIT,
    "llvm-jitlink-executor": _JIT,
    "clang-repl": _JIT,
    "c-index-test": "libclang: 7 Index tests differ warm, not root-caused",
}
_NEW = "new: written after lit started; a warm worker would keep it from being rebuilt or deleted"
STATS_DIR = os.environ.get("BUILDOZER_LIT_STATS", "")
TRACE_DIR = os.environ.get("BUILDOZER_LIT_TRACE", "")
_trace_lock = threading.Lock()


def written_since_lit(program):
    """Whether `program` was created or written after lit started (see SINCE)."""
    try:
        st = os.stat(program)
    except OSError:
        return False
    born = getattr(st, "st_birthtime_ns", None) or st.st_ctime_ns  # creation, on Windows
    return max(born, st.st_mtime_ns) >= SINCE


def _trace(record):
    """One JSON line per warm job, in <TRACE_DIR>/<pid>.jsonl: which worker ran what,
    when, and how it ended. For finding what a worker ran before a job that failed."""
    try:
        line = json.dumps(record) + "\n"
        with _trace_lock, open(os.path.join(TRACE_DIR, f"{os.getpid()}.jsonl"), "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass

_OriginalPopen = subprocess.Popen
_stats = collections.Counter()
_reasons = collections.Counter()
_stats_lock = threading.Lock()
# Worker pid -> Popen, for the jobs running now: lit's timeout kills by pid.
#
# Weak: lit drops a Popen without waiting for it when a pipeline's next
# command is not found (TestRunner.py raises "command not found" after starting the
# earlier ones). A strong reference here would keep that Popen until the same worker
# ran another job of this lit process; replacing the entry would then release it
# inside `_running_lock`, and Popen.__del__ would read the old job's exit and take the
# lock again: the lit worker would hang for good. See PooledPopen.__del__.
_running = weakref.WeakValueDictionary()
# Jobs whose Popen went away unwaited, one entry each: appended without a lock (see
# `_bz_abandon`).
_abandoned = []
# Held to change `_running`: a worker can start this lit's next job, on another
# thread, before the previous job's Popen has removed itself.
_running_lock = threading.Lock()


_last_reason = threading.local()


def _count(key, reason=None):
    _last_reason.value = reason or key
    with _stats_lock:
        _stats[key] += 1
        if reason:
            _reasons[reason[:160]] += 1


def _write_stats():
    if not STATS_DIR:
        return
    try:
        with _stats_lock:
            stats = dict(_stats)
            abandoned = len(_abandoned)
            if abandoned:
                stats["job_abandoned"] = abandoned
            data = {"pid": os.getpid(), "argv": sys.argv[:3], "stats": stats, "reasons": dict(_reasons)}
        path = os.path.join(STATS_DIR, f"{os.getpid()}.json")
        with open(path + ".tmp", "w") as f:
            json.dump(data, f)
        os.replace(path + ".tmp", path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Command lines
# ---------------------------------------------------------------------------

def parse_command_line(line):
    """argv as the UCRT's start-up code splits `line` (what `main` would get)."""
    argv, i, n = [], 0, len(line)
    # argv[0]: quotes toggle, no escapes, ends at unquoted space or tab.
    arg, quoted = [], False
    while i < n:
        c = line[i]
        if c == '"':
            quoted = not quoted
            i += 1
            continue
        if not quoted and c in " \t":
            break
        arg.append(c)
        i += 1
    argv.append("".join(arg))
    quoted = False
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n:
            break
        arg = []
        while True:
            backslashes = 0
            while i < n and line[i] == "\\":
                backslashes += 1
                i += 1
            copy = True
            if i < n and line[i] == '"':
                if backslashes % 2 == 0:
                    if quoted and i + 1 < n and line[i + 1] == '"':
                        i += 1
                    else:
                        copy = False
                        quoted = not quoted
                backslashes //= 2
            arg.append("\\" * backslashes)
            if i >= n or (not quoted and line[i] in " \t"):
                break
            if copy:
                arg.append(line[i])
            i += 1
        argv.append("".join(arg))
    return argv


def _needs_quotes(arg):
    return arg == "" or any(c in arg for c in "\t \"&'()*<>\\`^|\n")


def _quote_single(arg):
    out, i = ['"'], 0
    while i < len(arg):
        j = i
        while j < len(arg) and arg[j] == "\\":
            j += 1
        count = j - i
        if j == len(arg):
            out.append("\\" * (count * 2))
            break
        if arg[j] == '"':
            out.append("\\" * (count * 2 + 1) + '"')
        else:
            out.append("\\" * count + arg[j])
        i = j + 1
    out.append('"')
    return "".join(out)


def llvm_flatten(argv):
    """llvm::sys::flattenWindowsCommandLine: what `not` passes to CreateProcessW."""
    return "".join((_quote_single(a) if _needs_quotes(a) else a) + " " for a in argv)


# ---------------------------------------------------------------------------
# not.cpp
# ---------------------------------------------------------------------------

def _not_find_program(name, not_exe, cwd, env):
    """llvm::sys::findProgramByName(name) as not.exe runs it: a name with a slash
    as is; otherwise SearchPathW with no path (not.exe's directory, the current
    directory, the system directories, PATH) for "", ".exe", then each PATHEXT."""
    if "/" in name or "\\" in name:
        return name
    get = lambda k: next((v for kk, v in env.items() if kk.upper() == k), None)
    exts = ["", ".exe"] + [e for e in (get("PATHEXT") or "").split(";") if e]
    windir = get("SYSTEMROOT") or get("WINDIR") or os.environ.get("SYSTEMROOT", r"C:\Windows")
    dirs = [os.path.dirname(not_exe), cwd, os.path.join(windir, "System32"), os.path.join(windir, "System"), windir]
    dirs += [d for d in (get("PATH") or "").split(";") if d]
    for ext in exts:
        for d in dirs:
            p = os.path.join(d, name + ext)
            if os.path.isfile(p):
                # SearchPathW gives the full path; make_preferred keeps backslashes.
                return os.path.abspath(p)
    return None


def _not_unwrap(argv, not_exe, cwd, env):
    """[(expect_crash, ...)], the wrapped command's argv and program, and its env;
    or None when only the real not.exe can answer (the error paths)."""
    layers = []
    env = dict(env)
    exe = not_exe
    while True:
        rest = argv[1:]
        crash = bool(rest) and rest[0] == "--crash"
        if crash:
            rest = rest[1:]
            # SetEnvironmentVariableA: overwrites, and the child inherits it.
            for k in [k for k in env if k.upper() in ("LLVM_DISABLE_CRASH_REPORT", "LLVM_DISABLE_SYMBOLIZATION")]:
                del env[k]
            env["LLVM_DISABLE_CRASH_REPORT"] = "1"
            env["LLVM_DISABLE_SYMBOLIZATION"] = "1"
        if not rest:
            return None
        program = _not_find_program(rest[0], exe, cwd, env)
        if program is None or not os.path.isfile(program):
            return None
        layers.append(crash)
        argv = rest
        if os.path.basename(program).lower() in ("not", "not.exe"):
            exe = program
            continue
        return layers, argv, program, env


def _not_result(layers, status):
    """Apply not.cpp to the wrapped tool's exit status, innermost layer first.
    Returns not.exe's exit code and what each layer wrote to stderr."""
    messages = []
    for crash in reversed(layers):
        # llvm::sys::Wait on Windows.
        if status == 0:
            result = 0
        elif (status & 0xBFFF0000) == 0x80000000:
            result = status - (1 << 32) if status & 0x80000000 else status
        elif status & 0xFF:
            result = status & 0x7FFFFFFF
        else:
            result = 1
        if crash and result == 3:
            result = -3
        if result < 0:
            messages.append(b"error: \r\n")
            status = 0 if crash else 1
        elif crash:
            status = 1
        else:
            status = 1 if result == 0 else 0
    return status, messages


# ---------------------------------------------------------------------------
# The Popen subclass
# ---------------------------------------------------------------------------

def _is_console(h):
    if h == -1 or h is None:
        return True
    if _k32.GetFileType(int(h)) != 2:  # FILE_TYPE_CHAR
        return False
    mode = wt.DWORD()
    return bool(_k32.GetConsoleMode(int(h), ctypes.byref(mode)))


def _write_all(h, data):
    done = wt.DWORD()
    view = memoryview(data)
    while view:
        buf = ctypes.create_string_buffer(bytes(view), len(view))
        if not _k32.WriteFile(int(h), buf, len(view), ctypes.byref(done), None) or done.value == 0:
            return
        view = view[done.value:]


class _Event:
    """A manual-reset Windows event, closed when no longer referenced."""

    def __init__(self):
        self.handle = _k32.CreateEventW(None, True, False, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())

    def set(self):
        _k32.SetEvent(self.handle)

    def __del__(self):
        if self.handle:
            _k32.CloseHandle(self.handle)
            self.handle = None


class _Job:
    """A warm job, waited for through its connection.

    The alternative, a thread started per job to read the exit reply with lit's
    thread waiting for it, is slow under load. Under lit at -j32 in check-llvm, Popen
    then took 4.0 ms on average from the job's acceptance to its return (0.15 ms on a
    quiet machine), and starting that thread is in that part: `Thread.start` waits
    until the new thread runs. Handing the reply over to lit's thread is another
    wake-up. So the read of the reply is posted when the job is
    accepted, and whichever thread waits (lit's) completes it. `not` keeps a thread:
    it must write and close the job's handles as soon as the job ends, before lit
    waits (lit reads the pipes to their end first).

    `waiter` is held by the one thread reading the connection; `cancel` wakes it.
    """
    __slots__ = ("conn", "worker_pid", "done", "code", "cancelled", "thread", "waiter", "cancel",
                 "closers", "devnull", "layers", "rec")


class PooledPopen(_OriginalPopen):
    """subprocess.Popen, with the child served by a warm worker when it can be."""

    _bz = None
    # With BUILDOZER_LIT_TRACE: this child's record, written when lit's wait returns.
    _bz_rec = None

    def __init__(self, *args, **kwargs):
        if TRACE_DIR:
            self._bz_rec = {"q_init": _qpc()}
        super().__init__(*args, **kwargs)
        if self._bz_rec is not None:
            self._bz_rec["q_popen_ret"] = _qpc()

    def _execute_child(self, args, executable, preexec_fn, close_fds, pass_fds, cwd, env,
                       startupinfo, creationflags, shell, p2cread, p2cwrite, c2pread, c2pwrite,
                       errread, errwrite, *rest):
        rec = self._bz_rec
        if rec is not None:
            rec["q_exec"] = _qpc()
            rec["test"] = (env or {}).get("LIT_CURRENT_TESTCASE") if env else os.environ.get("LIT_CURRENT_TESTCASE")
        _last_reason.value = None
        try:
            job = self._bz_try(args, executable, cwd, env, startupinfo, creationflags, shell,
                               p2cread, p2cwrite, c2pread, c2pwrite, errread, errwrite)
        except Exception as e:  # never let the shim turn a test into an error
            _count("shim_error", f"shim error: {type(e).__name__}: {e}")
            job = None
        if job is not None:
            return
        if rec is not None:
            rec["kind"] = "cold"
            rec["why"] = getattr(_last_reason, "value", None)
            rec["args"] = args if isinstance(args, str) else subprocess.list2cmdline(args)
            rec["q_cold0"] = _qpc()
        try:
            super()._execute_child(args, executable, preexec_fn, close_fds, pass_fds, cwd, env,
                                   startupinfo, creationflags, shell, p2cread, p2cwrite, c2pread,
                                   c2pwrite, errread, errwrite, *rest)
            # This pid is a child of ours now, so no worker has it any more: Windows
            # reuses pids, and a retired worker's left in `_worker_pids` would make
            # lit's timeout unable to kill this child.
            _worker_pids.discard(self.pid)
        finally:
            if rec is not None:
                rec["q_created"] = _qpc()

    def _bz_waited(self):
        """lit's wait has its answer: write this child's record, once."""
        rec = self._bz_rec
        if rec is None or "q_waited" in rec:
            return
        rec["q_waited"] = _qpc()
        rec["code"] = self.returncode
        _trace(rec)

    def _bz_try(self, args, executable, cwd, env, startupinfo, creationflags, shell,
                p2cread, p2cwrite, c2pread, c2pwrite, errread, errwrite):
        if not PIPE:
            return None
        if shell or creationflags or (startupinfo is not None and (startupinfo.dwFlags or startupinfo.lpAttributeList)):
            _count("cold_client", "client: shell, creation flags or startupinfo")
            return None
        if -1 in (p2cread, c2pwrite, errwrite):
            _count("cold_client", "client: a standard handle is inherited, not given")
            return None
        if isinstance(args, str):
            line = args
        elif isinstance(args, (list, tuple)):
            line = subprocess.list2cmdline(args)
        else:
            _count("cold_client", "client: args of another type")
            return None
        argv = parse_command_line(line)
        program = executable if executable is not None else bc.resolve(argv[0], cwd, (env or {}).get("PATH") if env else None)
        if not program:
            _count("cold_client", "client: program not found")
            return None
        program = os.fsdecode(program)
        if not os.path.isabs(program):
            program = os.path.abspath(os.path.join(cwd or os.getcwd(), program))
        stem = os.path.splitext(os.path.basename(program))[0].lower()
        if stem in EXCLUDE or "*" in EXCLUDE:
            _count("cold_excluded", f"excluded: {stem}")
            return None
        if stem in COLD_TOOLS:
            _count("cold_tool", f"{stem}: {COLD_TOOLS[stem]}")
            return None
        if not program.lower().endswith(".exe") or not os.path.isfile(program):
            _count("cold_client", "client: not an .exe file")
            return None
        if written_since_lit(program):
            _count("cold_new", _NEW)
            return None
        if any(_is_console(h) for h in (p2cread, c2pwrite, errwrite)):
            _count("cold_client", "client: a console handle")
            return None
        cwd = os.path.abspath(os.fsdecode(cwd)) if cwd is not None else os.getcwd()
        if env is not None:
            env = {os.fsdecode(k): os.fsdecode(v) for k, v in env.items()}
        # A GoogleTest shard (lit's googletest format sets GTEST_SHARD_INDEX,
        # GTEST_TOTAL_SHARDS and GTEST_OUTPUT): gtest reads those in static
        # constructors, so a worker would have to be launched with each shard's own
        # environment, and every shard has a different one. Nothing would be reused,
        # so it runs cold.
        if any(k.upper().startswith("GTEST_") for k in (os.environ if env is None else env)):
            _count("cold_gtest", "gtest: a unit-test shard, whose environment is its own")
            return None

        layers = None
        if stem == "not":
            # None is "inherit": the block as it is, which os.environ approximates
            # for the two variables --crash sets and for PATH and PATHEXT.
            unwrapped = _not_unwrap(argv, program, cwd, dict(os.environ) if env is None else env)
            if unwrapped is None:
                _count("cold_not", "not: only the real not.exe can answer")
                return None
            layers, argv, program, not_env = unwrapped
            if env is not None or any(layers):
                env = not_env
            line = llvm_flatten(argv)
            inner = os.path.splitext(os.path.basename(program))[0].lower()
            if inner in EXCLUDE:
                _count("cold_excluded", f"excluded: {inner}")
                return None
            if inner in COLD_TOOLS:
                _count("cold_tool", f"{inner}: {COLD_TOOLS[inner]}")
                return None
            if not program.lower().endswith(".exe"):
                _count("cold_not", "not: the wrapped program is not an .exe")
                return None
            if written_since_lit(program):
                _count("cold_new", _NEW)
                return None

        rec = self._bz_rec
        if rec is not None:
            rec["q_start"] = _qpc()
        started, why = bc.start(argv, int(p2cread), int(c2pwrite), int(errwrite), cwd=cwd, env=env,
                                pipe=PIPE, program=program, command_line=line, job_only_env=JOB_ONLY_ENV,
                                timing=rec, overlapped=True)
        if started is None:
            _count("cold_server", why)
            return None
        _count("warm_not" if layers is not None else "warm")

        job = _Job()
        job.conn, job.worker_pid = started.conn, started.worker_pid
        job.done = threading.Event()
        job.code = None
        job.cancelled = False
        job.thread = None
        job.waiter = threading.Lock()
        job.cancel = _Event()
        job.layers = layers
        job.rec = self._bz_rec
        job.devnull = None
        self._bz = job
        self._child_created = True
        self.pid = job.worker_pid
        self._handle = None
        with _running_lock:
            _running[job.worker_pid] = self
        _worker_pids.add(job.worker_pid)

        if layers is None:
            # The worker holds its own copies now; ours must go, or no reader
            # would ever see end-of-file.
            self._close_pipe_fds(p2cread, p2cwrite, c2pread, c2pwrite, errread, errwrite)
            job.closers = None
        else:
            # not.exe writes after its child is gone: keep the handles until then.
            job.closers = (p2cread, p2cwrite, c2pread, c2pwrite, errread, errwrite)
            job.devnull = getattr(self, "_devnull", None)
            self._closed_child_pipe_fds = True

        rec = job.rec
        if rec is not None:
            rec.update(kind="warm", worker=job.worker_pid, program=program, argv=argv, cwd=cwd,
                       q_accepted=_qpc())

        if job.closers is not None:
            # The job only, not this Popen: a thread holding the Popen would keep it
            # alive after lit dropped it, and its job would never be cancelled.
            def wait_for_exit(job=job):
                with job.waiter:
                    _bz_read(job, _winapi.INFINITE)

            job.thread = threading.Thread(target=wait_for_exit, daemon=True)
            job.thread.start()
        return job

    def _bz_collect(self, timeout):
        """Wait up to `timeout` seconds (None: no limit) for the job; True when done."""
        job = self._bz
        if job.done.is_set():
            return True
        if job.thread is not None:
            return job.done.wait(timeout)
        ms = _winapi.INFINITE if timeout is None else max(0, int(timeout * 1000))
        if not job.waiter.acquire(timeout=-1 if timeout is None else timeout):
            return job.done.is_set()
        try:
            return _bz_read(job, ms)
        finally:
            job.waiter.release()

    # Waiting, through the job rather than a process handle.
    def _internal_poll(self, _deadstate=None, **_kw):
        job = self._bz
        if job is None:
            code = super()._internal_poll(_deadstate)
            if code is not None and self._bz_rec is not None:
                self._bz_waited()
            return code
        if self.returncode is None:
            if not job.done.is_set() and job.thread is None and job.waiter.acquire(blocking=False):
                try:
                    _bz_read(job, 0)
                finally:
                    job.waiter.release()
            if job.done.is_set():
                self.returncode = job.code
        if self.returncode is not None and self._bz_rec is not None:
            self._bz_waited()
        return self.returncode

    def _wait(self, timeout):
        job = self._bz
        if job is None:
            code = super()._wait(timeout)
            if self._bz_rec is not None:
                self._bz_waited()
            return code
        if self.returncode is None:
            if not self._bz_collect(timeout):
                raise subprocess.TimeoutExpired(self.args, timeout)
            self.returncode = job.code
        if self._bz_rec is not None:
            self._bz_waited()
        return self.returncode

    def __del__(self, *args, **kwargs):
        # Popen.__del__ polls a child nobody waited for. For a warm job that read the
        # exit reply and finished the job, which takes this module's locks, from
        # wherever the Popen happened to be released: if that was inside
        # `_running_lock`, the lit worker would hang.
        job = self._bz
        if job is None:
            return super().__del__(*args, **kwargs)
        if self.returncode is None:
            _bz_abandon(job)

    def send_signal(self, sig):
        if self._bz is None:
            return super().send_signal(sig)
        if self.returncode is None:
            self.terminate()

    def terminate(self):
        job = self._bz
        if job is None:
            return super().terminate()
        if self.returncode is not None or job.done.is_set():
            return
        job.cancelled = True
        # A thread reading the connection wakes and closes it; with none reading,
        # close it here. Closing it is the protocol's cancel: the server kills the
        # worker.
        job.cancel.set()
        if job.waiter.acquire(blocking=False):
            try:
                if not job.done.is_set():
                    _bz_finish(job, None)
            finally:
                job.waiter.release()

    kill = terminate


def _bz_read(job, timeout_ms):
    """Read the exit reply, with `job.waiter` held; finish the job when it came,
    the connection ended or the job was cancelled. False on timeout."""
    if job.done.is_set():
        return True
    try:
        reply = job.conn.recv_message(timeout_ms, job.cancel.handle)
        if reply is None:
            return False
    except bc.Cancelled:
        reply = None
    except (EOFError, OSError):
        reply = None
    _bz_finish(job, reply)
    return True


def _bz_finish(job, reply):
    rec = job.rec
    if rec is not None:
        rec["q_reply"] = _qpc()
        rec["reply"] = reply
    try:
        # Closing is also the protocol's cancel: the server kills the worker if
        # the job is still running.
        job.conn.close()
    except OSError:
        pass
    if reply and reply.get("kind") == "exit":
        code = reply["code"]
        if reply.get("outcome") in ("exited", "crashed", "lost"):
            _count("job_" + reply["outcome"])
    else:
        # Cancelled (terminate) or the server went away: a cold child killed
        # with TerminateProcess(handle, 1) reports 1.
        code = 1
        _count("job_cancelled" if job.cancelled else "job_no_reply")
    if job.closers is not None:
        status, messages = _not_result(job.layers, code)
        for m in messages:
            _write_all(job.closers[5], m)
        code = status
        _close_child_ends(job)
    job.code = code
    # Only if it is still this job's: the worker may already be running a newer
    # job of this lit, whose entry lit's timeout still needs.
    with _running_lock:
        proc = _running.get(job.worker_pid)
        if proc is not None and proc._bz is job:
            del _running[job.worker_pid]
    # Done before letting go of the Popen: if that was its last reference,
    # PooledPopen.__del__ must see a finished job, not an abandoned one. And outside
    # the lock, whatever it holds.
    job.done.set()
    proc = None


def _close_child_ends(job):
    """What Popen._close_pipe_fds closes, for a `not` job: the child's ends and the
    null device, once not.exe's messages are written."""
    p2cread, _, _, c2pwrite, _, errwrite = job.closers
    for h in (p2cread, c2pwrite, errwrite):
        if h != -1:
            try:
                h.Close()
            except OSError:
                pass
    if job.devnull is not None:
        try:
            os.close(job.devnull)
        except OSError:
            pass


def _bz_abandon(job):
    """The job's Popen is being destroyed and nobody waited for it.

    Called from PooledPopen.__del__, so from wherever the last reference went or the
    garbage collector ran, which can be inside one of this module's locks on this very
    thread: nothing here takes a lock. Closing the connection is the protocol's
    cancel: the server kills the worker if the job still runs, and does nothing if it
    already ended. A cold child would run on, but lit has dropped its pipes, so it
    would get a broken pipe at its next write. A `not` job's thread is woken instead,
    and finishes the job itself."""
    if job.done.is_set():
        return
    _abandoned.append(None)
    job.cancelled = True
    job.cancel.set()
    if job.thread is None:
        try:
            job.conn.close()
        except OSError:
            pass


def _patch_lit_kill(module):
    """lit's timeout kills by pid (lit.util.killProcessAndChildren). A warm job's
    pid is its worker's, which outlives the job and may already be running another
    test's: cancel through the connection instead, and never kill a worker by pid."""
    original = module.killProcessAndChildren

    def killProcessAndChildren(pid):
        proc = _running.get(pid)
        if proc is not None:
            proc.terminate()
            return
        if pid in _worker_pids:
            return
        return original(pid)

    module.killProcessAndChildren = killProcessAndChildren


_worker_pids = set()


class _LitUtilFinder:
    """Patch lit.util when lit imports it."""

    def find_spec(self, name, path=None, target=None):
        if name != "lit.util":
            return None
        import importlib.machinery
        for finder in sys.meta_path:
            if finder is self:
                continue
            find = getattr(finder, "find_spec", None)
            spec = find(name, path, target) if find else None
            if spec is not None:
                break
        else:
            return None
        loader = spec.loader
        exec_module = loader.exec_module

        def patched(module):
            exec_module(module)
            _patch_lit_kill(module)

        loader.exec_module = patched
        return spec


def install():
    if not PIPE:
        return False
    if subprocess.Popen is PooledPopen:
        return True
    subprocess.Popen = PooledPopen
    if "lit.util" in sys.modules:
        _patch_lit_kill(sys.modules["lit.util"])
    else:
        sys.meta_path.insert(0, _LitUtilFinder())
    atexit.register(_write_stats)
    return True
