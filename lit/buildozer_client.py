"""Reference client for `buildozer serve`, in plain Python (no dependencies).

What a lit shim needs is `run_capture` (pipes, like `subprocess.run(capture_output=True)`)
or `run_with_handles` (handles you already have). Both return None when the server
did not take the job, in which case you run the program yourself; nothing was started.

    python buildozer_client.py run [--pipe NAME] -- <program> <args...>

The protocol (docs/design.md, section 4.6): one connection per job; every
message is a 4-byte little-endian length followed by that many bytes of UTF-8 JSON.
The client sends {"kind": "run", ...}; the server answers {"kind": "fallback"} or
{"kind": "accepted"} and then {"kind": "exit", "code": ...}. Closing the connection
before the exit cancels the job (the worker is killed).
"""
import ctypes
import ctypes.wintypes as wt
import json
import msvcrt
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
import _winapi

PROTOCOL_VERSION = 1
ERROR_PIPE_BUSY = 231

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_k32.GetEnvironmentStringsW.restype = ctypes.c_void_p
_k32.FreeEnvironmentStringsW.argtypes = [ctypes.c_void_p]
_k32.GetCurrentProcess.restype = wt.HANDLE
_k32.LocalFree.argtypes = [ctypes.c_void_p]
_k32.CloseHandle.argtypes = [wt.HANDLE]
_adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
_adv.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
_adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
_adv.GetSecurityInfo.argtypes = [wt.HANDLE, ctypes.c_int, wt.DWORD] + [ctypes.POINTER(ctypes.c_void_p)] * 5
_adv.GetSecurityInfo.restype = wt.DWORD
_k32.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_int64)]


def _qpc():
    t = ctypes.c_int64()
    _k32.QueryPerformanceCounter(ctypes.byref(t))
    return t.value


def default_pipe():
    name = os.environ.get("BUILDOZER_PIPE")
    if name:
        return full_pipe_name(name)
    # The server's rule exactly (crates/common `default_pipe_name`): ASCII letters and
    # digits, '-' and '_' kept, anything else '_'. Not str.isalnum, which keeps 'é' and
    # so names a pipe nobody listens on. A name that is not valid UTF-16 (a lone
    # surrogate) is "user" there, because Rust's env::var refuses it.
    user = os.environ.get("USERNAME", "user")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in user):
        user = "user"
    user = "".join(c if (c.isascii() and c.isalnum()) or c in "-_" else "_" for c in user)
    return r"\\.\pipe\llvm-buildozer-" + user


def full_pipe_name(name):
    return name if name.startswith("\\\\") else "\\\\.\\pipe\\" + name


def environment_block():
    """This process's environment exactly as a child given env=None inherits it
    (os.environ upper-cases names on Windows)."""
    p = _k32.GetEnvironmentStringsW()
    out, at = [], p
    try:
        while True:
            s = ctypes.wstring_at(at)
            if not s:
                break
            out.append(s)
            at += (len(s) + 1) * 2
    finally:
        _k32.FreeEnvironmentStringsW(p)
    return out


def _sid_string(psid):
    s = wt.LPWSTR()
    if not _adv.ConvertSidToStringSidW(psid, ctypes.byref(s)):
        return None
    try:
        return s.value
    finally:
        _k32.LocalFree(ctypes.cast(s, ctypes.c_void_p))


_SID = []


def _my_sid():
    if not _SID:
        _SID.append(_query_sid())
    return _SID[0]


def _query_sid():
    token = wt.HANDLE()
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        return None
    buf = ctypes.create_string_buffer(256)
    n = wt.DWORD()
    ok = _adv.GetTokenInformation(token, 1, buf, 256, ctypes.byref(n))  # TokenUser
    _k32.CloseHandle(token)
    return _sid_string(ctypes.c_void_p.from_buffer(buf).value) if ok else None


def _owned_by_me(handle):
    """Anyone can create a pipe of a given name first; a request carries the whole
    environment, so check who owns it."""
    owner, sd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = _adv.GetSecurityInfo(wt.HANDLE(handle), 6, 1, ctypes.byref(owner), None, None, None, ctypes.byref(sd))
    if rc != 0:
        return False
    try:
        return _sid_string(owner) == _my_sid()
    finally:
        _k32.LocalFree(sd)


def connect(pipe, overlapped=False):
    """An open pipe, or None when no server listens. With `overlapped`, an
    OverlappedPipe rather than a file."""
    for _ in range(50):
        try:
            if overlapped:
                f = OverlappedPipe(_winapi.CreateFile(
                    pipe, _winapi.GENERIC_READ | _winapi.GENERIC_WRITE, 0, _winapi.NULL,
                    _winapi.OPEN_EXISTING, _winapi.FILE_FLAG_OVERLAPPED, _winapi.NULL))
            else:
                f = open(pipe, "r+b", buffering=0)
        except FileNotFoundError:
            return None
        except OSError as e:
            if getattr(e, "winerror", None) == ERROR_PIPE_BUSY:
                _winapi.WaitNamedPipe(pipe, 2000)
                continue
            if getattr(e, "winerror", None) == 2:  # ERROR_FILE_NOT_FOUND from CreateFile
                return None
            raise
        handle = f.handle if overlapped else msvcrt.get_osfhandle(f.fileno())
        if not _owned_by_me(handle):
            f.close()
            raise PermissionError(f"{pipe} is not owned by this user")
        return f
    return None


class Cancelled(Exception):
    """OverlappedPipe.recv_message gave up because the cancel event was set."""


class OverlappedPipe:
    """The client end of a connection, opened for overlapped I/O.

    A job's exit reply can then be waited for by whichever thread asks, with a
    timeout and a cancel event, rather than by a thread started for each job. Under
    lit at -j32 that thread cost 4.0 ms per job in check-llvm (mean; starting it, and
    handing the reply from it to lit's thread). `post_read` starts the read as soon as
    the job is accepted, so the reply is already arriving while nobody waits.

    `read` and `write` behave like a raw file's, for `_send` and `_recv`. Not safe for
    concurrent use, except `close` from another thread while one waits, which wakes it
    through the cancel event first (see the shim's terminate).
    """

    def __init__(self, handle):
        self.handle = handle
        self.closed = False
        self._buf = b""
        self._ov = None  # the read in flight, if any
        self._eof = False

    def write(self, data):
        ov, err = _winapi.WriteFile(self.handle, data, overlapped=True)
        n, err = ov.GetOverlappedResult(True)
        if n != len(data):
            raise OSError(f"short write on the pipe: {n} of {len(data)} bytes")
        return n

    def post_read(self):
        """Start a read, if none is in flight."""
        if self._ov is None and not self._eof and not self.closed:
            try:
                self._ov, _ = _winapi.ReadFile(self.handle, 65536, overlapped=True)
            except BrokenPipeError:
                self._eof = True

    def _fill(self, timeout_ms, cancel):
        """Wait for the read in flight; True when it brought data or end-of-file,
        False on timeout. Raises Cancelled when `cancel` (an event handle) is set."""
        self.post_read()
        if self._ov is None:
            return True
        handles = [self._ov.event] + ([cancel] if cancel is not None else [])
        r = _winapi.WaitForMultipleObjects(handles, False, timeout_ms)
        if r == _winapi.WAIT_TIMEOUT:
            return False
        if r == _winapi.WAIT_OBJECT_0 + 1:
            raise Cancelled()
        ov, self._ov = self._ov, None
        try:
            n, err = ov.GetOverlappedResult(True)
        except BrokenPipeError:
            self._eof = True
            return True
        if n == 0:
            self._eof = True
        else:
            self._buf += bytes(ov.getbuffer())
        return True

    def read(self, n):
        while not self._buf and not self._eof:
            self._fill(_winapi.INFINITE, None)
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def recv_message(self, timeout_ms=_winapi.INFINITE, cancel=None):
        """One message, or None on timeout (the partial message stays buffered),
        or EOFError when the server closed first. Raises Cancelled."""
        deadline = None if timeout_ms == _winapi.INFINITE else time.monotonic() + timeout_ms / 1000.0
        while True:
            if len(self._buf) >= 4:
                (n,) = struct.unpack("<I", self._buf[:4])
                if len(self._buf) >= 4 + n:
                    body, self._buf = self._buf[4:4 + n], self._buf[4 + n:]
                    return json.loads(body)
            if self._eof:
                raise EOFError("the server closed the connection")
            left = _winapi.INFINITE if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
            if not self._fill(left, cancel) and deadline is not None and time.monotonic() >= deadline:
                return None

    def close(self):
        if self.closed:
            return
        self.closed = True
        ov, self._ov = self._ov, None
        if ov is not None:
            try:
                ov.cancel()
                ov.GetOverlappedResult(True)
            except OSError:
                pass
        _winapi.CloseHandle(self.handle)


def _send(f, obj):
    body = json.dumps(obj).encode("utf-8")
    f.write(struct.pack("<I", len(body)) + body)


def _recv(f):
    head = b""
    while len(head) < 4:
        chunk = f.read(4 - len(head))
        if not chunk:
            return None
        head += chunk
    (n,) = struct.unpack("<I", head)
    body = b""
    while len(body) < n:
        chunk = f.read(n - len(body))
        if not chunk:
            raise EOFError("connection closed mid-message")
        body += chunk
    return json.loads(body)


def resolve(argv0, cwd=None, path=None):
    found = shutil.which(argv0, path=path) if not os.path.dirname(argv0) else argv0
    if found is None:
        return None
    return os.path.normpath(os.path.join(cwd or os.getcwd(), found))


class Started:
    """A job the server accepted: wait() for its exit code."""

    def __init__(self, conn, worker_pid):
        self.conn, self.worker_pid = conn, worker_pid

    def wait(self):
        reply = _recv(self.conn)
        self.conn.close()
        if not reply or reply.get("kind") != "exit":
            raise RuntimeError(f"the server went away during the job: {reply}")
        return reply["code"]

    def cancel(self):
        self.conn.close()


def start(argv, stdin, stdout, stderr, cwd=None, env=None, pipe=None, program=None, command_line=None,
          job_only_env=None, timing=None, overlapped=False):
    """Ask the server to run `argv` on three handles of this process (ints, as from
    msvcrt.get_osfhandle). Returns a Started, or (None, reason) to run it yourself.

    `job_only_env` names variables that change per job and that nothing reads
    before `main` (lit's LIT_CURRENT_TESTCASE): the server launches workers, and
    picks a pool, by the environment without them.

    After a Started is returned the worker holds its own copies of the handles:
    close yours (a pipe's write end, say) so that a reader sees end-of-file when
    the job ends, exactly as after a cold child's exit.

    `timing`, a dict, gets clock readings (QueryPerformanceCounter): `q_connected`
    and `q_sent`. With `overlapped`, the Started's connection is an OverlappedPipe
    with the read of the exit reply already posted."""
    cwd = os.path.abspath(cwd or os.getcwd())
    program = program or resolve(argv[0], cwd, (env or {}).get("PATH") if env else None)
    if program is None:
        return None, f"{argv[0]} not found"
    try:
        conn = connect(pipe or default_pipe(), overlapped=overlapped)
    except OSError as e:
        return None, str(e)
    if conn is None:
        return None, "no server"
    if timing is not None:
        timing["q_connected"] = _qpc()
    env_list = environment_block() if env is None else [f"{k}={v}" for k, v in env.items()]
    req = {"kind": "run", "version": PROTOCOL_VERSION, "program": program, "argv": list(argv),
           "cwd": cwd, "env": env_list, "stdin": int(stdin), "stdout": int(stdout), "stderr": int(stderr)}
    if command_line is not None:
        req["command_line"] = command_line
    if job_only_env:
        req["job_only_env"] = list(job_only_env)
    _send(conn, req)
    if timing is not None:
        timing["q_sent"] = _qpc()
    reply = _recv(conn)
    if not reply or reply.get("kind") != "accepted":
        conn.close()
        return None, (reply or {}).get("reason") or (reply or {}).get("message") or "no reply"
    if overlapped:
        conn.post_read()
    return Started(conn, reply["worker_pid"]), None


def run_capture(argv, input=None, cwd=None, env=None, pipe=None):
    """Like subprocess.run(argv, input=input, capture_output=True): returns
    (code, stdout, stderr), or None when the server did not take the job."""
    in_r, in_w = _winapi.CreatePipe(None, 0)
    out_r, out_w = _winapi.CreatePipe(None, 0)
    err_r, err_w = _winapi.CreatePipe(None, 0)
    job, why = start(argv, in_r, out_w, err_w, cwd=cwd, env=env, pipe=pipe)
    for h in (in_r, out_w, err_w):  # the worker has its own copies now, or none at all
        _winapi.CloseHandle(h)
    if job is None:
        for h in (in_w, out_r, err_r):
            _winapi.CloseHandle(h)
        return None
    outs = {}

    def drain(h, key):
        with open(msvcrt.open_osfhandle(h, os.O_RDONLY), "rb") as f:
            outs[key] = f.read()

    readers = [threading.Thread(target=drain, args=(out_r, "out")), threading.Thread(target=drain, args=(err_r, "err"))]
    for t in readers:
        t.start()
    with open(msvcrt.open_osfhandle(in_w, 0), "wb") as f:
        if input:
            try:
                f.write(input)
            except OSError:
                pass
    code = job.wait()
    for t in readers:
        t.join()
    return code, outs["out"], outs["err"]


def run_with_handles(argv, cwd=None, env=None, pipe=None):
    """This process's own standard handles; returns the exit code or None."""
    hs = [msvcrt.get_osfhandle(i) for i in range(3)]
    job, why = start(argv, *hs, cwd=cwd, env=env, pipe=pipe)
    return None if job is None else job.wait()


def main(args):
    pipe = default_pipe()
    cmd = args[0] if args else ""
    rest = args[1:]
    while rest and rest[0] != "--":
        a = rest.pop(0)
        if a == "--pipe":
            pipe = full_pipe_name(rest.pop(0))
        else:
            sys.exit(f"unknown option {a}")
    argv = rest[1:]
    if cmd == "run" and argv:
        code = run_with_handles(argv, pipe=pipe)
        if code is None:
            code = subprocess.call(argv)
        sys.exit(code)
    sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
