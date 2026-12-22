"""End-to-end tests of `buildozer ninja` against plain ninja.

    set BUILDOZER_TEST_BIN=C:\\llvm\\build\\bin     (clang-cl.exe and FileCheck.exe, poolable)
    set BUILDOZER_TEST_WORK=<a folder where compiling and running programs is allowed>
    set BUILDOZER_EXE=...\\release\\buildozer.exe   (default: target\\release of this checkout)
    set BUILDOZER_NINJA=...\\ninja.exe              (default: ninja.exe on PATH)
    python tests\\test_buildozer_ninja.py

Skipped without BUILDOZER_TEST_BIN, BUILDOZER_TEST_WORK or ninja. Every build tree goes
in a folder of its own under BUILDOZER_TEST_WORK, never the temporary folder: the tests
compile and run programs, which an antivirus may watch there.

Each test writes one build.ninja into two copies of the same tree, runs plain ninja in
one and `buildozer ninja` in the other, and compares exit codes, what ninja printed
(stdout and stderr, through a pipe) and the files the build wrote. The hook's own log
says how each command ran, which is checked too: a test that passes because everything
ran cold would prove nothing.

The cmd.exe cases need cmake.exe (BUILDOZER_TEST_CMAKE, else cmake on PATH) for
their `cmake -E` steps; without it those steps are left out. The test of the
environment a step sees builds a small program with rustc, and is skipped without it.

Optional, each skipped without its variable:
  BUILDOZER_TEST_CTRL_C=1    Ctrl+C in a console of its own, then a check that nothing
                             the run started is still running
  BUILDOZER_TEST_LIT=<dir>   a build tree with bin\\llvm-lit.py and test\\tools\\llvm-nm,
                             test\\tools\\llvm-cxxfilt: lit through a console-pool rule
"""
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("BUILDOZER_TEST_BIN", "")
WORK = os.environ.get("BUILDOZER_TEST_WORK", "")
EXE = os.environ.get("BUILDOZER_EXE") or os.path.abspath(os.path.join(HERE, "..", "target", "release", "buildozer.exe"))
NINJA = os.environ.get("BUILDOZER_NINJA") or shutil.which("ninja")
SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
CMAKE = os.environ.get("BUILDOZER_TEST_CMAKE") or shutil.which("cmake")
CMD = os.path.join(SYS32, "cmd.exe")


def setUpModule():
    if not BIN:
        raise unittest.SkipTest("BUILDOZER_TEST_BIN is not set")
    if not WORK:
        raise unittest.SkipTest("BUILDOZER_TEST_WORK is not set")
    os.makedirs(WORK, exist_ok=True)
    if not NINJA:
        raise unittest.SkipTest("no ninja: set BUILDOZER_NINJA or put ninja.exe on PATH")
    if not os.path.isfile(EXE):
        raise unittest.SkipTest(f"{EXE} is missing")


SOURCES = {
    "ok1.c": "int ok1(void) { return 1; }\n",
    "ok2.c": "int ok2(void) { return 2; }\n",
    "warn.c": "int warn(void) { int unused; return 0; }\n#warning this warns\n",
    "fail.c": "int fail(void) { return missing_symbol; }\n",
    "pp.c": "#define TWICE(x) ((x) + (x))\nint pp(void) { return TWICE(21); }\n",
    "inc.h": "#include \"inc2.h\"\n#define INC 1\n",
    "inc2.h": "#define INC2 2\n",
    "deps.c": "#include \"inc.h\"\nint deps(void) { return INC + INC2; }\n",
    "rsp.c": "int rsp(void) { return 3; }\n",
    "pattern.txt": "CHECK: hello\nCHECK-NEXT: world\n",
    "good.txt": "hello\nworld\n",
    "bad.txt": "hello\nthere\n",
    "words.txt": "int a\nchar b\nint c\n",
}


def build_ninja(many=0):
    cc = os.path.join(BIN, "clang-cl.exe")
    fc = os.path.join(BIN, "FileCheck.exe")
    lines = [
        f"cc = {cc}",
        f"fc = {fc}",
        "rule cc",
        "  command = $cc /nologo /Brepro /c $in /Fo$out",
        "  description = CC $out",
        "rule pp",
        "  command = $cc /nologo /E $in",
        "  description = PP $in",
        "rule rsp",
        "  command = $cc @$out.rsp /Fo$out",
        "  rspfile = $out.rsp",
        "  rspfile_content = /nologo /Brepro /c $in",
        "  description = RSP $out",
        "rule ccdeps",
        "  command = $cc /nologo /Brepro /showIncludes /c $in /Fo$out",
        "  deps = msvc",
        "  description = DEPS $out",
        "rule check",
        "  command = $fc pattern.txt --input-file $in",
        "  description = CHECK $in",
        "rule missing",
        "  command = C:\\nowhere\\missing-tool.exe $in",
        "  description = MISSING",
        "rule findstr",
        f"  command = {SYS32}\\findstr.exe /n $word words.txt",
        "  description = FINDSTR $word",
        "rule console",
        "  command = $cc --version",
        "  pool = console",
        "  description = CONSOLE",
        "rule cmd",
        "  command = cmd.exe /C \"echo from cmd && exit /b 0\"",
        "  description = CMD",
        "build ok1.obj: cc ok1.c",
        "build ok2.obj: cc ok2.c",
        "build warn.obj: cc warn.c",
        "build fail.obj: cc fail.c",
        "build pp.phony: pp pp.c",
        "build rsp.obj: rsp rsp.c",
        "build deps.obj: ccdeps deps.c | inc.h inc2.h",
        "build check-good: check good.txt",
        "build check-bad: check bad.txt",
        "build missing: missing ok1.c",
        "build findstr-int: findstr",
        "  word = int",
        "build findstr-char: findstr",
        "  word = char",
        "build console: console",
        "build cmd: cmd",
        # Not `missing`: ninja 1.13.1 itself goes wrong on the commands after a program
        # it cannot start (a stale completion of the failed command's pipe: "ReadFile:
        # The handle is invalid", or a wrong exit code for the next command). It is
        # built on its own below.
        "build basic: phony ok1.obj ok2.obj warn.obj fail.obj pp.phony rsp.obj deps.obj check-good check-bad "
        "findstr-int findstr-char console cmd",
    ]
    names = []
    for i in range(many):
        lines.append(f"build many-{i}: check good.txt")
        names.append(f"many-{i}")
    if names:
        lines.append("build many: phony " + " ".join(names))
    return "\n".join(lines) + "\n"


def make_tree(root, many=0):
    os.makedirs(root)
    for name, text in SOURCES.items():
        with open(os.path.join(root, name), "w", newline="\n") as f:
            f.write(text)
    with open(os.path.join(root, "build.ninja"), "w") as f:
        f.write(build_ninja(many))


def run(cmd, cwd, env, timeout=600):
    p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace").replace("\r\n", "\n")


def without_summary(text):
    """What ninja printed, without buildozer's summary at the end."""
    at = text.find("buildozer ninja: ninja exited")
    return text if at < 0 else text[:at]


def outputs(root):
    """Hash and read-only bit of every file the build wrote, by name (ninja's own files
    left out), in `root` and its `out` folder."""
    out = {}
    for sub in ("", "out"):
        d = os.path.join(root, sub)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if name in SOURCES or name.startswith(".ninja") or name == "build.ninja" or not os.path.isfile(p):
                continue
            if name.endswith(".jsonl") or name.endswith(".log"):
                continue
            with open(p, "rb") as f:
                out[os.path.join(sub, name)] = (hashlib.sha256(f.read()).hexdigest(), not os.access(p, os.W_OK))
    return out


def deps_of(root, env):
    """`ninja -t deps`, without the mtimes, which differ between the two trees."""
    _, text = run([NINJA, "-t", "deps"], root, env)
    return re.sub(r"deps mtime \d+", "deps mtime N", text)


def hook_log(root):
    p = os.path.join(root, "hook.jsonl")
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def process_alive(pid):
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = ctypes.c_void_p
    k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k.OpenProcess(0x00100000, 0, pid)  # SYNCHRONIZE
    if not h:
        return False
    try:
        return k.WaitForSingleObject(h, 0) != 0
    finally:
        k.CloseHandle(h)


def processes_since(t0_unix, names):
    """Processes of these image names (lower case) created after `t0_unix` and still
    running, as (pid, name, command line)."""
    ps = ("Get-CimInstance Win32_Process | ForEach-Object { "
          "'{0}|{1}|{2}|{3}' -f $_.ProcessId, $_.Name, "
          "([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds(), $_.CommandLine }")
    text = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True).stdout
    found = []
    for line in text.splitlines():
        parts = line.split("|", 3)
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        if parts[1].lower() in names and int(parts[2]) / 1000 >= t0_unix and os.getpid() not in (int(parts[0]),):
            found.append((int(parts[0]), parts[1], parts[3]))
    return found


def server_pid(log_path):
    with open(log_path, encoding="utf-8", errors="replace") as f:
        m = re.search(r"listening on \S+ \(pid (\d+)", f.read())
    return int(m.group(1)) if m else None


class Base(unittest.TestCase):
    many = 0

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="bz-ninja-test-", dir=WORK)
        self.plain = os.path.join(self.dir, "plain")
        self.hooked = os.path.join(self.dir, "hooked")
        make_tree(self.plain, self.many)
        make_tree(self.hooked, self.many)
        self.env = dict(os.environ)
        for k in ("BUILDOZER_PIPE", "BUILDOZER_NINJA_EXCLUDE"):
            self.env.pop(k, None)
        self.env["BUILDOZER_NINJA"] = NINJA
        self.env["BUILDOZER_NINJA_LOG"] = "hook.jsonl"
        self.env["BUILDOZER_NINJA_SERVER_LOG"] = os.path.join(self.dir, "serve.log")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def both(self, *args):
        t0 = time.time()
        rc_plain, out_plain = run([NINJA] + list(args), self.plain, self.env)
        rc_hooked, out_hooked = run([EXE, "ninja"] + list(args), self.hooked, self.env)
        # The server is gone, and so is every worker it started.
        pid = server_pid(self.env["BUILDOZER_NINJA_SERVER_LOG"])
        self.assertIsNotNone(pid, "the server's log names its pid")
        self.assertFalse(process_alive(pid), "the server outlived buildozer ninja")
        self.assertEqual(processes_since(t0, {"llvm.exe", "clang-cl.exe", "filecheck.exe"}), [], "left running")
        return rc_plain, out_plain, rc_hooked, out_hooked


def blocks(text):
    """ninja's output for parallel commands, whose order is not deterministic: the
    sorted lines the commands printed, with ninja's FAILED lines. Status lines are
    left out: with output to a pipe, which ones ninja prints depends on timing (a
    status line can be skipped, or printed twice)."""
    status = re.compile(r"^\[\d+/\d+\] ")
    return sorted(l for l in text.splitlines() if not status.match(l))


# ninja 1.13 prints "FAILED: [code=1] out", older ones "FAILED: out".
FAILED = r"FAILED: (\[code=\d+\] )?"


class Basic(Base):
    def check_run(self, *args, ordered):
        rc_p, out_p, rc_h, out_h = self.both(*args)
        self.assertEqual(rc_p, rc_h, f"exit codes\n--- plain\n{out_p}\n--- hooked\n{out_h}")
        body = without_summary(out_h)
        if ordered:
            self.assertEqual(out_p, body)
        else:
            self.assertEqual(blocks(out_p), blocks(body))
        self.assertIn("buildozer ninja: ninja exited", out_h)
        self.assertEqual(outputs(self.plain), outputs(self.hooked))
        self.assertEqual(deps_of(self.plain, self.env), deps_of(self.hooked, self.env))
        log = hook_log(self.hooked)
        kinds = {}
        for r in log:
            kinds.setdefault(r["kind"], []).append(r)
        return out_p, out_h, log, kinds

    def expect_kinds(self, log, kinds, ordered):
        warm = [r for r in kinds.get("warm", [])]
        # ok1 ok2 warn fail pp rsp deps check-good check-bad
        self.assertEqual(len(warm), 9, json.dumps(log, indent=1))
        passed = {r["argv0"].lower(): r["reason"] for r in kinds.get("pass", [])}
        self.assertEqual(passed.get("cmd.exe"), "a program without a path")
        reasons = [r["reason"] for r in kinds.get("pass", [])]
        self.assertIn("no standard handles (the console pool)", reasons)
        # findstr: the server refuses it, it runs cold from the hook; the next one is
        # left to ninja without asking.
        findstr = [r for r in log if "findstr" in (r.get("program") or r.get("argv0") or "").lower()]
        self.assertEqual(len(findstr), 2)
        # In parallel both may reach the server before its verdict is known.
        expected = [["cold", "pass"]] if ordered else [["cold", "pass"], ["cold", "cold"]]
        self.assertIn(sorted(r["kind"] for r in findstr), expected, json.dumps(findstr))
        for r in findstr:
            self.assertTrue(r["reason"].startswith("not poolable"), r["reason"])

    def test_one_job_at_a_time_keeping_going(self):
        out_p, out_h, log, kinds = self.check_run("-j1", "-k", "0", "basic", ordered=True)
        self.assertRegex(out_p, FAILED + "fail.obj")
        self.assertRegex(out_p, FAILED + "check-bad")
        self.assertIn("this warns", out_p)
        self.assertIn("((21) + (21))", out_p, "the preprocessor's stdout")
        self.assertIn("from cmd", out_p)
        self.assertIn("clang version", out_p, "the console pool")
        self.expect_kinds(log, kinds, True)

    def test_parallel_keeping_going(self):
        out_p, out_h, log, kinds = self.check_run("-j8", "-k", "0", "basic", ordered=False)
        self.expect_kinds(log, kinds, False)

    def test_stops_at_the_first_failure(self):
        # Without -k ninja stops; which commands ran before it did depends on timing,
        # so only the exit code and the failure are compared.
        rc_p, out_p, rc_h, out_h = self.both("-j1", "fail.obj", "ok1.obj")
        self.assertEqual((rc_p, rc_h), (1, 1))
        self.assertRegex(without_summary(out_h), FAILED + "fail.obj")

    def test_a_missing_program(self):
        out_p, out_h, log, kinds = self.check_run("missing", ordered=True)
        self.assertIn("CreateProcess failed: The system cannot find the file specified.", out_p)
        self.assertEqual([(r["kind"], r["reason"]) for r in log], [("pass", "the program does not exist")])

    def test_nothing_to_do_and_a_second_build(self):
        self.check_run("-j4", "ok1.obj", "ok2.obj", ordered=False)
        rc_p, out_p, rc_h, out_h = self.both("-j4", "ok1.obj", "ok2.obj")
        self.assertEqual((rc_p, rc_h), (0, 0))
        self.assertEqual(out_p, without_summary(out_h))
        self.assertIn("no work to do", out_p)


class Many(Base):
    many = 300

    def test_many_short_jobs_at_high_parallelism(self):
        rc_p, out_p, rc_h, out_h = self.both("-j64", "many")
        self.assertEqual((rc_p, rc_h), (0, 0), out_h[-2000:])
        self.assertEqual(blocks(out_p), blocks(without_summary(out_h)))
        log = hook_log(self.hooked)
        self.assertEqual(len(log), 300)
        warm = sum(1 for r in log if r["kind"] == "warm")
        cold = [r for r in log if r["kind"] == "cold"]
        self.assertEqual(warm + len(cold), 300, json.dumps([r for r in log if r["kind"] not in ("warm", "cold")]))
        self.assertGreater(warm, 150, "most of them warm")

    def test_many_short_jobs_one_at_a_time(self):
        rc_p, out_p, rc_h, out_h = self.both("-j1", "many")
        self.assertEqual((rc_p, rc_h), (0, 0))
        self.assertEqual(out_p, without_summary(out_h))
        log = hook_log(self.hooked)
        self.assertEqual(sum(1 for r in log if r["kind"] == "warm"), 300)


# ---------------------------------------------------------------------------
# cmd.exe /C lines, run as steps by the hook, and a launcher
# ---------------------------------------------------------------------------

SLEEPERS = 6
SLEEP_S = 2


def build_cmd_ninja(root):
    """Rules of the forms CMake writes, for a tree at `root`."""
    cc = os.path.join(BIN, "clang-cl.exe")
    fc = os.path.join(BIN, "FileCheck.exe")
    fwd = root.replace("\\", "/")
    cm = f'"{CMAKE}"'
    lines = [
        f"cc = {cc}",
        f"fc = {fc}",
        f"cmd = {CMD}",
        "rule step",
        "  command = $cmd /C \"$steps\"",
        "  description = STEP $out",
        "rule depstep",
        "  command = $cmd /C \"$steps\"",
        "  depfile = $out.d",
        "  deps = gcc",
        "  description = DEPSTEP $out",
        "rule launch",
        f"  command = \"{EXE}\" run -- $cc /nologo /Brepro /c $in /Fo$out",
        "  description = LAUNCH $out",
        # Two steps, both pass.
        "build ok: step",
        f"  steps = cd /D {root} && $fc pattern.txt --input-file good.txt && $cc /nologo /Brepro /c ok1.c /Fook1.obj",
        # The first step fails: the second does not run.
        "build fail-first: step",
        "  steps = cd . && $fc pattern.txt --input-file bad.txt && $cc /nologo /Brepro /c ok2.c /Fonever.obj",
        # The second step fails, after the first wrote its object.
        "build fail-second: step",
        "  steps = cd . && $cc /nologo /Brepro /c ok2.c /Fook2.obj && $cc /nologo /Brepro /c fail.c /Fofail.obj",
        # Output of several steps, in order, on stdout and on stderr.
        "build order: step",
        "  steps = cd . && $cc /nologo /E pp.c && $cc /nologo /Brepro /c warn.c /Fowarn.obj && $cc /nologo /E ok1.c",
        # A directory that does not exist: cmd.exe's own message.
        "build nodir: step",
        "  steps = cd /D C:\\nowhere\\at\\all && $cc /nologo /E pp.c",
        # A redirection: for cmd.exe.
        "build redirect: step",
        "  steps = cd . && $cc /nologo /E pp.c > pp.i && cd .",
        # buildozer run as a launcher: run without it.
        "build launched.obj: launch ok1.c",
    ]
    targets = ["ok", "fail-first", "fail-second", "order", "nodir", "redirect", "launched.obj"]
    if CMAKE:
        lines += [
            "build copied.h: step | copy-src.txt",
            f"  steps = cd /D {root} && {cm} -E copy_if_different {fwd}/copy-src.txt {fwd}/out/copied.h",
            "build copied-always.h: step | copy-src.txt",
            f"  steps = cd /D {root} && {cm} -E copy {fwd}/copy-src.txt {fwd}/./out/copied-always.h",
            # A depfile made by the compiler and rewritten by cmake's depfile command,
            # as a tablegen rule does: `ninja -t deps` must come out the same.
            "build deps2.obj: depstep deps.c",
            f"  steps = cd /D {root} && $cc /nologo /Brepro /c deps.c /Fodeps2.obj /clang:-MD /clang:-MFdeps2.raw.d "
            f"&& {cm} -E cmake_transform_depfile Ninja gccdepfile C:/no-such-source C:/no-such-source {fwd} {fwd} "
            f"{fwd}/deps2.raw.d {fwd}/deps2.obj.d",
        ]
        targets += ["copied.h", "copied-always.h", "deps2.obj"]
    # Python is not poolable: its steps run cold. The first teaches the hook so; the
    # sleepers after it are then started cold at once, and must still run side by side.
    py = f'"{sys.executable}"'
    lines += ["build cold-first: step", f"  steps = cd . && {py} -c pass"]
    for i in range(SLEEPERS):
        lines += [f"build sleeper{i}: step || cold-first",
                  f"  steps = cd . && {py} -c \"import time; time.sleep({SLEEP_S})\""]
    lines.append("build all: phony " + " ".join(targets))
    return "\n".join(lines) + "\n", targets


class CmdLines(Base):
    maxDiff = None

    def setUp(self):
        super().setUp()
        for root in (self.plain, self.hooked):
            with open(os.path.join(root, "copy-src.txt"), "w", newline="\n") as f:
                f.write("one\n")
            text, self.targets = build_cmd_ninja(root)
            with open(os.path.join(root, "build.ninja"), "w") as f:
                f.write(text)

    def run_both(self, *args, ordered=False):
        rc_p, out_p, rc_h, out_h = self.both(*args)
        self.assertEqual(rc_p, rc_h, f"exit codes\n--- plain\n{out_p}\n--- hooked\n{out_h}")
        body = without_summary(out_h).replace(self.hooked, "<root>")
        out_p = out_p.replace(self.plain, "<root>")
        if ordered:
            self.assertEqual(out_p, body)
        else:
            self.assertEqual(blocks(out_p), blocks(body))
        self.assertEqual(outputs(self.plain), outputs(self.hooked))
        self.assertEqual(deps_of(self.plain, self.env).replace(self.plain, "<root>"),
                         deps_of(self.hooked, self.env).replace(self.hooked, "<root>"))
        return out_p, body, hook_log(self.hooked)

    def test_cmd_lines_one_at_a_time(self):
        out_p, out_h, log = self.run_both("-j1", "-k", "0", "all", ordered=True)
        self.assertIn("The system cannot find the path specified.", out_p)
        self.assertIn("((21) + (21))", out_p)
        by_out = {}
        for r in log:
            by_out.setdefault(r.get("via"), []).append(r)
        cmd = by_out.get("cmd.exe", [])
        self.assertEqual(len(cmd), 7 if CMAKE else 4, json.dumps(log, indent=1))
        steps = [r["steps"] for r in cmd]
        self.assertIn(["warm", "warm"], steps, "ok")
        self.assertIn(["warm"], steps, "fail-first stops at its first step")
        self.assertIn(["warm", "warm", "warm"], steps, "order")
        if CMAKE:
            self.assertIn(["cmake"], steps, "the copies are done by the hook")
            self.assertIn(["warm", "cmake"], steps, "the depfile")
        left = [r["reason"] for r in log if r["kind"] == "pass"]
        self.assertTrue(any("no such directory" in r for r in left), left)
        self.assertTrue(any("'>'" in r for r in left), left)
        launched = by_out.get("buildozer run", [])
        self.assertEqual([(r["kind"], os.path.basename(r["program"])) for r in launched], [("warm", "clang-cl.exe")])

    def test_cmd_lines_in_parallel(self):
        self.run_both("-j8", "-k", "0", "all")

    def test_cold_steps_run_side_by_side(self):
        targets = [f"sleeper{i}" for i in range(SLEEPERS)]
        t = time.perf_counter()
        rc, out = run([EXE, "ninja", f"-j{SLEEPERS}"] + targets, self.hooked, self.env)
        took = time.perf_counter() - t
        self.assertEqual(rc, 0, out)
        log = hook_log(self.hooked)
        steps = sorted(tuple(r["steps"]) for r in log if r.get("via") == "cmd.exe")
        self.assertEqual(steps, [("cold",)] * (SLEEPERS + 1), json.dumps(log, indent=1))
        # One after another they would take SLEEPERS * SLEEP_S seconds.
        self.assertLess(took, SLEEPERS * SLEEP_S / 2, out)

    @unittest.skipUnless(CMAKE, "no cmake: set BUILDOZER_TEST_CMAKE or put cmake.exe on PATH")
    def test_copies_of_a_changed_and_an_unchanged_source(self):
        self.run_both("-j4", "copied.h", "copied-always.h", "deps2.obj")
        mtimes = {}
        for root in (self.plain, self.hooked):
            m = {n: os.stat(os.path.join(root, "out", n)).st_mtime_ns for n in ("copied.h", "copied-always.h")}
            # The same bytes, a newer time: ninja runs both copies again.
            time.sleep(1.1)
            src = os.path.join(root, "copy-src.txt")
            os.utime(src)
            mtimes[root] = m
        self.run_both("-j4", "copied.h", "copied-always.h")
        for root in (self.plain, self.hooked):
            now = {n: os.stat(os.path.join(root, "out", n)).st_mtime_ns for n in ("copied.h", "copied-always.h")}
            self.assertEqual(now["copied.h"], mtimes[root]["copied.h"], f"{root}: copy_if_different left it alone")
            self.assertGreater(now["copied-always.h"], mtimes[root]["copied-always.h"], f"{root}: copy wrote it")
        # Changed bytes: both copy.
        for root in (self.plain, self.hooked):
            with open(os.path.join(root, "copy-src.txt"), "w", newline="\n") as f:
                f.write("two\n")
        self.run_both("-j4", "copied.h", "copied-always.h")
        for root in (self.plain, self.hooked):
            for n in ("copied.h", "copied-always.h"):
                with open(os.path.join(root, "out", n)) as f:
                    self.assertEqual(f.read(), "two\n")

    @unittest.skipUnless(CMAKE, "no cmake: set BUILDOZER_TEST_CMAKE or put cmake.exe on PATH")
    def test_cmake_steps_with_the_emulation_off(self):
        self.env["BUILDOZER_NINJA_REAL_CMAKE"] = "1"
        out_p, out_h, log = self.run_both("-j4", "copied.h", "copied-always.h", "deps2.obj")
        steps = sorted(tuple(r["steps"]) for r in log if r.get("via") == "cmd.exe")
        self.assertEqual(steps, [("cold",), ("cold",), ("warm", "cold")], json.dumps(log, indent=1))


# ---------------------------------------------------------------------------
# The environment a step sees, and the pool it runs in
# ---------------------------------------------------------------------------

ENVDUMP_RS = r"""
// Called as a linker (`-out:NAME.exe ...`): writes its whole environment block,
// `=X:` entries included, one per line, to NAME.env.
#[link(name = "kernel32")]
extern "system" {
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(p: *mut u16) -> i32;
}
fn main() {
    let out = std::env::args().find_map(|a| a.strip_prefix("-out:").map(str::to_string)).expect("-out:");
    let mut text = String::new();
    // Reason: the block is read up to its double NUL and freed once.
    unsafe {
        let p = GetEnvironmentStringsW();
        let mut at = 0usize;
        loop {
            let mut n = 0usize;
            while *p.add(at + n) != 0 { n += 1; }
            if n == 0 { break; }
            text.push_str(&String::from_utf16_lossy(std::slice::from_raw_parts(p.add(at), n)));
            text.push('\n');
            at += n + 1;
        }
        FreeEnvironmentStringsW(p);
    }
    std::fs::write(out.trim_end_matches(".exe").to_string() + ".env", text).unwrap();
}
"""

# What `buildozer ninja` itself adds to ninja's environment, for lit's shim.
ADDED_BY_BUILDOZER = ("PYTHONPATH=", "BUILDOZER_LIT_PIPE=", "BUILDOZER_LIT_STATS=")


@unittest.skipUnless(shutil.which("rustc"), "no rustc to build the environment dumper")
class StepEnvironment(Base):
    """A warm clang-cl links through a "linker" that writes the environment it was
    started with, which is the job's: clang-cl starts it with its own. The same lines
    through the real cmd.exe (plain ninja) are the reference."""
    maxDiff = None

    def setUp(self):
        super().setUp()
        src = os.path.join(self.dir, "envdump.rs")
        with open(src, "w", newline="\n") as f:
            f.write(ENVDUMP_RS)
        subprocess.run(["rustc", "-O", src, "-o", os.path.join(self.dir, "envdump.exe")], check=True,
                       capture_output=True, cwd=self.dir)
        # Characters beyond ASCII in names and values, and an empty value.
        self.env["BZ_TÉST_é"] = "valeur ü 日本"
        self.env["BZ_EMPTY_VALUE"] = ""
        for root in (self.plain, self.hooked):
            os.makedirs(os.path.join(root, "a"))
            os.makedirs(os.path.join(root, "b"))
            with open(os.path.join(root, "t.c"), "w") as f:
                f.write("int main(void) { return 0; }\n")
            with open(os.path.join(root, "build.ninja"), "w", encoding="utf-8") as f:
                f.write(self.ninja_file(root))

    def ninja_file(self, root):
        cc = os.path.join(BIN, "clang-cl.exe")
        link = f"/clang:-B{self.dir} -fuse-ld=envdump"
        return "\n".join([
            f"cc = {cc}",
            f"cmd = {CMD}",
            "rule step",
            "  command = $cmd /C \"$steps\"",
            "rule cc",
            "  command = $cc /nologo /Brepro /c t.c /Fot.obj",
            "rule plainlink",
            f"  command = $cc /nologo t.obj /Fe$name {link}",
            "build t.obj: cc t.c",
            # Folder a, a first step: cmd.exe's PROMPT and =C:, no =ExitCode of its own.
            "build a/a1.env: step | t.obj",
            f"  steps = cd /D {root}\\a && $cc /nologo ..\\t.obj /Fea1.exe {link}",
            # Folder b, a second step: =ExitCode too.
            "build b/b2.env: step | t.obj || a/a1.env",
            f"  steps = cd /D {root}\\b && $cc /nologo /Brepro /c ..\\t.c /Fob.obj && $cc /nologo b.obj /Feb2.exe {link}",
            # A plain command after them, then folder a again: nothing left over.
            "build p3.env: plainlink | t.obj || b/b2.env",
            "  name = p3.exe",
            "build a/a4.env: step | t.obj || p3.env",
            f"  steps = cd /D {root}\\a && $cc /nologo ..\\t.obj /Fea4.exe {link}",
            "",
        ])

    def read_env(self, root, name):
        with open(os.path.join(root, name), encoding="utf-8") as f:
            lines = [l for l in f.read().splitlines() if not l.startswith(ADDED_BY_BUILDOZER)]
        return [l.replace(root, "<root>") for l in lines]

    def test_a_step_sees_cmd_exe_s_environment_and_leaves_nothing_behind(self):
        # A server of the test's own, to ask it about its pools afterwards. Both runs
        # get its variable, so that both environments have it.
        pipe = f"bz-ninja-test-env-{os.getpid()}"
        self.env["BUILDOZER_PIPE"] = pipe
        rc_p, out_p = run([NINJA, "-j1", "a/a4.env"], self.plain, self.env)
        sys.path.insert(0, os.path.join(HERE, "..", "lit"))
        import buildozer_client as bc
        server = subprocess.Popen([EXE, "serve", "--pipe", pipe, "--parent", str(os.getpid())],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  creationflags=subprocess.CREATE_NO_WINDOW)

        def ask(req):
            conn = bc.connect(bc.full_pipe_name(pipe))
            if conn is None:
                return None
            try:
                bc._send(conn, req)
                return bc._recv(conn)
            finally:
                conn.close()

        try:
            deadline = time.monotonic() + 20
            while ask({"kind": "status"}) is None:
                self.assertLess(time.monotonic(), deadline, "the server did not start")
                time.sleep(0.1)
            rc_h, out_h = run([EXE, "ninja", "-j1", "a/a4.env"], self.hooked, self.env)
            status = ask({"kind": "status"})
        finally:
            ask({"kind": "stop"})
            server.wait(60)
        self.assertEqual((rc_p, rc_h), (0, 0), f"--- plain\n{out_p}\n--- hooked\n{out_h}")
        for name in ("a/a1.env", "b/b2.env", "p3.env", "a/a4.env"):
            self.assertEqual(self.read_env(self.hooked, name), self.read_env(self.plain, name), name)
        a1 = self.read_env(self.plain, "a/a1.env")
        b2 = self.read_env(self.plain, "b/b2.env")
        self.assertIn("PROMPT=$P$G", a1)
        self.assertTrue(any(l.startswith("=C:=") and l.endswith("\\a") for l in a1), a1)
        self.assertIn("=ExitCode=00000000", b2)
        self.assertIn("BZ_TÉST_é=valeur ü 日本", a1)
        log = hook_log(self.hooked)
        self.assertEqual(sorted(r["kind"] for r in log), ["warm"] * 5, json.dumps(log, indent=1))
        # The six clang-cl runs (ninja's own two, the steps of both folders) went to
        # one pool.
        pools = [p for p in status.get("status", status)["pools"] if p["jobs"]]
        self.assertEqual([p["jobs"] for p in pools], [6], json.dumps(pools, indent=1))


# ---------------------------------------------------------------------------
# Ctrl+C, in a console of its own
# ---------------------------------------------------------------------------

SLOW = """\
constexpr unsigned long long spin(unsigned long long n) {
  unsigned long long s = 0;
  for (unsigned long long i = 0; i < n; ++i) s = s * 31 + (i ^ (s >> 7));
  return s;
}
static_assert(spin(N) != 1, "");
int slow() { return 0; }
"""


@unittest.skipUnless(os.environ.get("BUILDOZER_TEST_CTRL_C"), "BUILDOZER_TEST_CTRL_C is not set")
class CtrlC(unittest.TestCase):
    def test_ctrl_c_stops_every_command_and_leaves_nothing(self):
        d = tempfile.mkdtemp(prefix="bz-ninja-ctrlc-", dir=WORK)
        self.addCleanup(shutil.rmtree, d, True)
        cc = os.path.join(BIN, "clang-cl.exe")
        with open(os.path.join(d, "slow.cpp"), "w") as f:
            f.write(SLOW)
        rules = [
            f"cc = {cc}",
            "rule slow",
            "  command = $cc /nologo /c /clang:-fconstexpr-steps=2000000000 /DN=$n slow.cpp /Fo$out",
            "rule sleep",
            f"  command = \"{sys.executable}\" -c \"import time; time.sleep(60)\"",
        ]
        targets = []
        for i in range(6):
            rules.append(f"build slow{i}.obj: slow slow.cpp\n  n = {200000000 + i}")
            targets.append(f"slow{i}.obj")
        for i in range(2):
            rules.append(f"build sleep{i}: sleep")
            targets.append(f"sleep{i}")
        # A cmd.exe line of two slow steps, run as steps by the hook: cancelled in its
        # first, the second never starts.
        rules += [
            "rule chain",
            f"  command = {CMD} /C \"cd . && $cc /nologo /c /clang:-fconstexpr-steps=2000000000 /DN=$n slow.cpp /Fo$out "
            f"&& $cc /nologo /c /clang:-fconstexpr-steps=2000000000 /DN=$n slow.cpp /Fo$out.2.obj\"",
            "build chain.obj: chain slow.cpp\n  n = 200000100",
        ]
        targets.append("chain.obj")
        rules.append("build all: phony " + " ".join(targets))
        with open(os.path.join(d, "build.ninja"), "w") as f:
            f.write("\n".join(rules) + "\n")
        env = dict(os.environ)
        env.pop("BUILDOZER_PIPE", None)
        env["BUILDOZER_NINJA"] = NINJA
        env["BUILDOZER_NINJA_LOG"] = os.path.join(d, "hook.jsonl")
        env["BUILDOZER_NINJA_SERVER_LOG"] = os.path.join(d, "serve.log")
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        t0 = time.time()
        out = open(os.path.join(d, "out.txt"), "wb")
        # A process started with CREATE_NEW_PROCESS_GROUP ignores Ctrl+C, and so do its
        # children: this test may run under one. Ctrl+C is handled again for the
        # process started here, as in a terminal, then ignored again in this one.
        k32 = ctypes.WinDLL("kernel32")
        k32.SetConsoleCtrlHandler(None, 0)
        try:
            p = subprocess.Popen([EXE, "ninja", "-j9", "all"], cwd=d, env=env, stdout=out, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=si)
        finally:
            k32.SetConsoleCtrlHandler(None, 1)
        # Until every command has started: seven compiles warm and two sleeps cold.
        time.sleep(8)
        names = {"ninja.exe", "python.exe", "llvm.exe", "clang-cl.exe", "buildozer.exe"}
        before = processes_since(t0, names)
        sender = (
            "import ctypes,sys; k=ctypes.WinDLL('kernel32'); k.FreeConsole(); "
            "assert k.AttachConsole(int(sys.argv[1])), 'attach'; k.SetConsoleCtrlHandler(None, 1); "
            "assert k.GenerateConsoleCtrlEvent(0, 0), 'send'"
        )
        sent = subprocess.run([sys.executable, "-c", sender, str(p.pid)], capture_output=True, text=True)
        self.assertEqual(sent.returncode, 0, sent.stderr)
        t_sent = time.monotonic()
        rc = p.wait(timeout=60)
        took = time.monotonic() - t_sent
        out.close()
        with open(os.path.join(d, "out.txt"), "rb") as f:
            text = f.read().decode("utf-8", "replace")
        time.sleep(1)
        after = processes_since(t0, names)
        log = hook_log(d)
        print(f"\n  ctrl+c: buildozer exited {rc} {took:.1f} s after the event; {len(before)} processes before, "
              f"left: {after}\n  kinds: {[r['kind'] for r in log]}\n  output tail: {text[-400:]!r}")
        self.assertIn("interrupted by user", text)
        self.assertEqual(after, [], "processes left running")
        self.assertLess(took, 30)
        self.assertGreater(sum(1 for b in before if b[1].lower() in ("llvm.exe", "clang-cl.exe")), 0, before)
        kinds = [r["kind"] for r in log]
        self.assertIn("cancelled", kinds)
        chain = [r for r in log if r.get("via") == "cmd.exe"]
        self.assertEqual([(r["kind"], r["steps"]) for r in chain], [("cancelled", ["cancelled"])])
        self.assertFalse(os.path.exists(os.path.join(d, "chain.obj.2.obj")))


# ---------------------------------------------------------------------------
# lit, through a console-pool rule
# ---------------------------------------------------------------------------

@unittest.skipUnless(os.environ.get("BUILDOZER_TEST_LIT"), "BUILDOZER_TEST_LIT is not set")
class Lit(unittest.TestCase):
    def test_lit_runs_warm_with_the_same_results(self):
        tree = os.path.abspath(os.environ["BUILDOZER_TEST_LIT"])
        fwd = tree.replace("\\", "/")
        d = tempfile.mkdtemp(prefix="bz-ninja-lit-", dir=WORK)
        self.addCleanup(shutil.rmtree, d, True)
        cmd = (f"{SYS32}\\cmd.exe /C \"cd /D {tree} && {sys.executable} {fwd}/./bin/llvm-lit.py -sv "
               f"{fwd}/test/tools/llvm-nm {fwd}/test/tools/llvm-cxxfilt\"")
        with open(os.path.join(d, "build.ninja"), "w") as f:
            f.write(f"rule lit\n  command = {cmd}\n  pool = console\n  description = lit\nbuild check: lit\n")
        env = dict(os.environ)
        env.pop("BUILDOZER_PIPE", None)
        env["BUILDOZER_NINJA"] = NINJA
        t0 = time.monotonic()
        rc_p, out_p = run([NINJA, "check"], d, env, timeout=1800)
        t1 = time.monotonic()
        rc_h, out_h = run([EXE, "ninja", "check"], d, env, timeout=1800)
        t2 = time.monotonic()

        def results(text):
            return sorted(re.findall(r"^(PASS|FAIL|XFAIL|XPASS|UNSUPPORTED|UNRESOLVED): (.*?) \(\d+ of \d+\)$", text, re.M))

        def totals(text):
            return sorted(re.findall(r"^\s+(Passed|Failed|Unsupported|Expectedly Failed|Unresolved)\s*: (\d+)", text, re.M))

        m = re.search(r"lit \(\d+ processes\): (\d+) warm, (\d+) cold", out_h)
        print(f"\n  lit: plain {rc_p} {totals(out_p)} {t1 - t0:.1f} s; buildozer ninja {rc_h} {totals(out_h)} "
              f"{t2 - t1:.1f} s; shim: {m.group(0) if m else 'no lit line'}")
        self.assertEqual(rc_p, rc_h)
        self.assertEqual(totals(out_p), totals(out_h))
        self.assertEqual(results(out_p), results(out_h))
        # -s lists only the tests that did not pass; the totals count the rest.
        self.assertGreater(int(dict(totals(out_p)).get("Passed", 0)), 50)
        self.assertIsNotNone(m, out_h[-3000:])
        self.assertGreater(int(m.group(1)), 100, "lit's commands ran warm")


if __name__ == "__main__":
    unittest.main(verbosity=2)
