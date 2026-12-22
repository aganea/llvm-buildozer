"""Run lit with its tools served warm by `buildozer serve`, then report.

    python lit\\buildozer_lit.py [options] -- <lit command line...>

    e.g. python lit\\buildozer_lit.py --out stats.json -- python C:\\llvm\\build\\bin\\llvm-lit.py -sv -j32 C:\\llvm\\build\\test

Starts a server tied to this process (`--parent`), puts lit\\buildozer_lit on
PYTHONPATH so that every Python process lit starts loads the shim
(lit\\buildozer_lit_shim.py), runs the lit command, stops the server and waits for
it and its workers to be gone, and prints what the pools did. Exits with lit's code.

Options:
  --buildozer PATH   buildozer.exe (default: BUILDOZER_EXE, target\release, the
                     CARGO_TARGET_DIR's release, or PATH)
  --pipe NAME        pipe name (default: bz-lit-<pid>)
  --serve ARG        pass ARG to `buildozer serve` (repeatable), e.g. --serve --per-image
                     --serve 16
  --out FILE         also write the server's final status and the shim's counts as JSON
  --log FILE         the server's own log (default: none)
  --exclude NAMES    tools to keep cold, comma separated (BUILDOZER_LIT_EXCLUDE)
"""
import collections
import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import buildozer_client as bc  # noqa: E402


def find_buildozer():
    exe = os.environ.get("BUILDOZER_EXE")
    if exe:
        return exe
    for d in (os.path.join(HERE, "..", "target"), os.environ.get("CARGO_TARGET_DIR")):
        cand = os.path.join(d, "release", "buildozer.exe") if d else None
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    found = shutil.which("buildozer")
    if found:
        return found
    sys.exit("buildozer.exe not found: pass --buildozer or set BUILDOZER_EXE")


def ask(pipe, request):
    conn = bc.connect(pipe)
    if conn is None:
        return None
    try:
        bc._send(conn, request)
        return bc._recv(conn)
    finally:
        conn.close()


class _Accounting(ctypes.Structure):
    # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                ("TotalPageFaultCount", ctypes.c_uint32), ("TotalProcesses", ctypes.c_uint32),
                ("ActiveProcesses", ctypes.c_uint32), ("TotalTerminatedProcesses", ctypes.c_uint32)]


def _k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = ctypes.c_void_p
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.GetCurrentProcess.restype = ctypes.c_void_p
    k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    k.GetSystemTimes.argtypes = [ctypes.POINTER(ctypes.c_int64)] * 3
    return k


def lit_job():
    """A job object holding this process, so that lit and every process it starts
    (its workers, the cold children) are counted together. Created after the server
    started, so that the server and its workers are not in it. None if it failed."""
    k = _k32()
    job = k.CreateJobObjectW(None, None)
    if not job or not k.AssignProcessToJobObject(job, k.GetCurrentProcess()):
        return None
    return job


def job_cpu(job):
    """[user s, kernel s, processes] of everything that ran in `job`."""
    if job is None:
        return None
    a = _Accounting()
    if not _k32().QueryInformationJobObject(job, 1, ctypes.byref(a), ctypes.sizeof(a), None):
        return None
    return [a.TotalUserTime / 1e7, a.TotalKernelTime / 1e7, a.TotalProcesses]


def system_busy():
    """Processor time spent busy so far, all processors, seconds."""
    idle, kernel, user = ctypes.c_int64(), ctypes.c_int64(), ctypes.c_int64()
    _k32().GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
    return (kernel.value + user.value - idle.value) / 1e7


def by_tool(raw_pools):
    """The server keeps a pool per (image, environment); add them up per image.
    Times are those of the image's busiest pool: percentiles do not add up."""
    tools = {}
    for p in raw_pools:
        key = p["image"].lower()
        t = tools.get(key)
        if t is None:
            t = tools[key] = dict(p, fallbacks=dict(p.get("fallbacks", {})), pools=1, _top=p["jobs"])
            continue
        t["pools"] += 1
        for k in ("jobs", "launches", "retirements", "busy_fallbacks", "replacements", "waited_for_launch",
                  "returned", "exited", "survived_exits", "crashed", "lost", "cancelled", "live", "idle"):
            t[k] = t.get(k, 0) + p.get(k, 0)
        for k, v in p.get("fallbacks", {}).items():
            t["fallbacks"][k] = t["fallbacks"].get(k, 0) + v
        if p["jobs"] > t["_top"]:
            t["_top"], t["ms"] = p["jobs"], p.get("ms", [0, 0, 0])
    return list(tools.values())


RESET_PHASES = ["checks", "quiesce", "pool_release", "reclaim", "restore_sections", "restore_tls",
                "restore_pool", "close"]
RESET_HIST_MS = [0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128, 256]


def hist_quantile(hist, q):
    """The upper bound, ms, of the histogram bucket holding quantile q (inf for the last)."""
    n = sum(hist)
    if not n:
        return 0.0
    seen = 0
    for i, c in enumerate(hist):
        seen += c
        if seen >= q * n:
            return RESET_HIST_MS[i] if i < len(RESET_HIST_MS) else float("inf")
    return float("inf")


def reset_lines(status):
    """Where the resets' time went, by phase, and how it is distributed per tool.
    Wall time against the serve thread's own processor time: the difference is
    waiting."""
    t = status.get("reset_phases") or {}
    n = t.get("count", 0)
    if not n:
        return []
    tw, tc = t["total_wall_ms"], t["total_cpu_ms"]
    lines = [f"resets: {n} with phases, {tw / 1e3:.1f} s of wall time ({tw / n:.2f} ms each), "
             f"{tc / 1e3:.1f} s of the thread's processor time ({tc / n:.2f} ms each); "
             f"{t['page_faults'] / n:.0f} page faults each ({t['restore_page_faults'] / n:.0f} in the copy); "
             f"{t['released_regions'] / n:.1f} regions ({t['released_bytes'] / n / 2**20:.1f} MB) released, "
             f"{sum(t['restored_bytes']) / n / 2**20:.2f} MB restored ({sum(t.get('written_bytes') or [0]) / n / 2**10:.0f} KB "
             f"of it written, in {t.get('changed_pages', 0) / n:.0f} pages), {t['closed_handles'] / n:.2f} handles closed each"]
    lines.append(f"  {'phase':<17} {'wall s':>8} {'share':>6} {'cpu s':>8} {'wall ms/reset':>14} {'cpu ms/reset':>13}")
    for i, name in enumerate(RESET_PHASES):
        w, c = t["wall_ms"][i], t["cpu_ms"][i]
        lines.append(f"  {name:<17} {w / 1e3:>8.1f} {100 * w / tw if tw else 0:>5.1f}% {c / 1e3:>8.1f} "
                     f"{w / n:>14.3f} {c / n:>13.3f}")
    edges = " ".join(f"<{b:g}" for b in RESET_HIST_MS) + " more"
    lines.append(f"  whole reset, ms   wall: {' '.join(str(x) for x in t['wall_hist'])}   ({edges}); max {t['max_wall_ms']:.1f}")
    lines.append(f"                    cpu:  {' '.join(str(x) for x in t['cpu_hist'])}")
    # Per tool, pools of one image added up.
    tools = {}
    for p in status.get("pools", []):
        r = p.get("resets") or {}
        if not r.get("count"):
            continue
        key = os.path.basename(p["image"]).lower()
        a = tools.setdefault(key, {"count": 0, "wall": 0.0, "cpu": 0.0, "wh": [0] * len(r["wall_hist"]),
                                   "ph": [0.0] * len(RESET_PHASES), "max": 0.0})
        a["count"] += r["count"]
        a["wall"] += r["total_wall_ms"]
        a["cpu"] += r["total_cpu_ms"]
        a["max"] = max(a["max"], r["max_wall_ms"])
        for i, x in enumerate(r["wall_hist"]):
            a["wh"][i] += x
        for i, x in enumerate(r["wall_ms"]):
            a["ph"][i] += x
    top = sorted(tools.items(), key=lambda kv: -kv[1]["wall"])[:12]
    lines.append(f"  {'tool':<22} {'resets':>7} {'wall s':>7} {'cpu s':>7} {'ms each':>8} {'p50<':>6} {'p90<':>6} "
                 f"{'p99<':>6} {'max':>7}  biggest phases")
    for name, a in top:
        big = sorted(range(len(RESET_PHASES)), key=lambda i: -a["ph"][i])[:2]
        bigs = ", ".join(f"{RESET_PHASES[i]} {100 * a['ph'][i] / a['wall'] if a['wall'] else 0:.0f}%" for i in big)
        lines.append(f"  {name:<22} {a['count']:>7} {a['wall'] / 1e3:>7.1f} {a['cpu'] / 1e3:>7.1f} "
                     f"{a['wall'] / a['count']:>8.2f} {hist_quantile(a['wh'], .5):>6g} {hist_quantile(a['wh'], .9):>6g} "
                     f"{hist_quantile(a['wh'], .99):>6g} {a['max']:>7.1f}  {bigs}")
    return lines


def children_lines(status):
    """The processes warm jobs started, warm or cold: a total, then the most
    frequent kinds, as `buildozer ninja` prints them."""
    children = status.get("children") or []
    total = sum(c["count"] for c in children)
    if not total:
        return []
    warm = sum(c["count"] for c in children if c.get("warm"))
    ms = sum(c.get("ms", 0.0) for c in children)
    lines = [f"children of warm jobs: {warm} run warm, {total - warm} started cold; "
             f"{ms / 1e3:.1f} s from start to exit"]
    for c in children[:15]:
        if c.get("warm"):
            how = "warm"
        elif c.get("cold_because"):
            how = "cold: " + c["cold_because"]
        else:
            how = "cold, a worker could take it"
        each = f", {c['ms'] / c['timed']:.0f} ms each" if c.get("timed") else ""
        lines.append(f"  {c['count']:>6}  {c['parent']} -> {c['program']}  ({how}{each})")
    if len(children) > 15:
        lines.append(f"  ... and {len(children) - 15} more kinds")
    return lines


def shown(reason, limit=160):
    """A reason as the shim or the server counts it, for printing: one they cut at
    `limit` characters ends at its last whole word, followed by '...'. A reason of
    exactly that length is taken for a cut one."""
    if len(reason) < limit:
        return reason
    return reason.rsplit(" ", 1)[0].rstrip(" ,;:") + "..."


def summarize(status, shim):
    pools = sorted(by_tool(status.get("pools", [])), key=lambda p: -(p["jobs"] + sum(p.get("fallbacks", {}).values())))
    lines = []
    total_warm = sum(p["jobs"] for p in pools)
    total_fb = status.get("fallbacks", 0)
    lines.append(f"buildozer lit: {total_warm} jobs warm, {total_fb} fallbacks at the server, "
                 f"{status.get('cancelled', 0)} cancelled; peak {status.get('peak_live_workers', 0)} workers, "
                 f"peak worker commit {status.get('workers_commit', [0, 0])[1] / 2**30:.2f} GB, "
                 f"{status.get('evictions', 0)} evictions, {len(status.get('pools', []))} pools")
    lines.append(f"{'tool':<22} {'pools':>5} {'jobs':>7} {'warm%':>6} {'ret':>7} {'exit':>6} {'crash':>5} {'lost':>4} "
                 f"{'launch':>6} {'retire':>6} {'spare':>5} {'busy':>5} {'med ms':>7} {'p90 ms':>7}  fallbacks")
    for p in pools:
        name = os.path.basename(p["image"])
        fb = sum(p.get("fallbacks", {}).values())
        n = p["jobs"] + fb
        warm = 100.0 * p["jobs"] / n if n else 0.0
        reasons = "; ".join(f"{v}x {shown(k)}" for k, v in sorted(p.get("fallbacks", {}).items(), key=lambda kv: -kv[1])[:3])
        ms = p.get("ms", [0, 0, 0])
        lines.append(f"{name:<22} {p['pools']:>5} {p['jobs']:>7} {warm:>5.1f}% {p.get('returned', 0):>7} {p.get('exited', 0):>6} "
                     f"{p.get('crashed', 0):>5} {p.get('lost', 0):>4} {p['launches']:>6} {p['retirements']:>6} "
                     f"{p.get('replacements', 0):>5} {p.get('busy_fallbacks', 0):>5} {ms[0]:>7.1f} {ms[1]:>7.1f}  {reasons}")
    exited = sum(p.get("exited", 0) for p in pools)
    survived = sum(p.get("survived_exits", 0) for p in pools)
    lines.append(f"exits: {exited} jobs ended the process, {survived} of them kept their worker "
                 f"(retired by the rest: {exited - survived})")
    if status.get("fallback_reasons"):
        lines.append("fallbacks before a pool: " + "; ".join(f"{v}x {shown(k)}" for k, v in status["fallback_reasons"].items()))
    lines.extend(reset_lines(status))
    lines.extend(children_lines(status))
    if shim:
        lines.append("shim: " + ", ".join(f"{k} {v}" for k, v in sorted(shim["stats"].items())))
        top = sorted(shim["reasons"].items(), key=lambda kv: -kv[1])[:12]
        for k, v in top:
            lines.append(f"  {v:>7}  {shown(k)}")
    return "\n".join(lines)


def main(argv):
    if "--" not in argv:
        sys.exit(__doc__)
    split = argv.index("--")
    opts, lit_cmd = argv[:split], argv[split + 1:]
    if not lit_cmd:
        sys.exit(__doc__)
    buildozer, pipe, serve_args, out, log, exclude = None, f"bz-lit-{os.getpid()}", [], None, None, None
    it = iter(opts)
    for a in it:
        if a == "--buildozer":
            buildozer = next(it)
        elif a == "--pipe":
            pipe = next(it)
        elif a == "--serve":
            serve_args.append(next(it))
        elif a == "--out":
            out = next(it)
        elif a == "--log":
            log = next(it)
        elif a == "--exclude":
            exclude = next(it)
        else:
            sys.exit(f"unknown option {a}\n{__doc__}")
    buildozer = buildozer or find_buildozer()
    full = bc.full_pipe_name(pipe)

    log_f = open(log, "wb") if log else subprocess.DEVNULL
    # A trace wants the server's side of each job too.
    timing = ["--timing"] if os.environ.get("BUILDOZER_LIT_TRACE") else []
    serve_cmd = [buildozer, "serve", "--pipe", pipe, "--parent", str(os.getpid())] + (["--verbose"] if log else []) + timing + serve_args
    server = subprocess.Popen(serve_cmd, stdin=subprocess.DEVNULL, stdout=log_f, stderr=log_f)
    deadline = time.monotonic() + 15
    while ask(full, {"kind": "status"}) is None:
        if server.poll() is not None or time.monotonic() > deadline:
            sys.exit(f"buildozer serve did not start (exit {server.poll()})")
        time.sleep(0.05)

    stats_dir = tempfile.mkdtemp(prefix="bz-lit-")
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [os.path.join(HERE, "buildozer_lit"), env.get("PYTHONPATH")]))
    env["BUILDOZER_LIT_PIPE"] = full
    env["BUILDOZER_LIT_STATS"] = stats_dir
    if exclude:
        env["BUILDOZER_LIT_EXCLUDE"] = exclude

    # Where the processors went: lit's own processes and the cold
    # children (this job), the workers and the server (from the server), and the
    # whole machine.
    job = lit_job()
    busy0 = system_busy()
    t0 = time.perf_counter()
    try:
        rc = subprocess.call(lit_cmd, env=env)
    except KeyboardInterrupt:
        rc = 130
    wall = time.perf_counter() - t0
    busy = system_busy() - busy0
    lit_cpu = job_cpu(job)

    status = ask(full, {"kind": "status"}) or {}
    ask(full, {"kind": "stop"})
    try:
        server.wait(60)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
    if log:
        log_f.close()

    shim = {"stats": collections.Counter(), "reasons": collections.Counter(), "processes": 0}
    for name in os.listdir(stats_dir):
        try:
            with open(os.path.join(stats_dir, name)) as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        shim["processes"] += 1
        shim["stats"].update(d.get("stats", {}))
        shim["reasons"].update(d.get("reasons", {}))
    shutil.rmtree(stats_dir, ignore_errors=True)

    print(f"buildozer lit: lit exited {rc} after {wall:.1f} s; server exited {server.returncode}", file=sys.stderr)
    cpu = {"machine_busy_s": busy, "lit_tree_cpu_s": lit_cpu,
           "workers_cpu_s": status.get("workers_cpu_s"), "server_cpu_s": status.get("server_cpu_s"),
           "resets": status.get("resets"), "reset_phases": status.get("reset_phases")}
    lt, wk, sv = lit_cpu or [0, 0, 0], status.get("workers_cpu_s") or [0, 0], status.get("server_cpu_s") or [0, 0]
    print(f"buildozer lit: processor time, s (user + kernel): machine busy {busy:.0f} over {wall:.0f} s; "
          f"lit and its cold children {lt[0] + lt[1]:.0f} ({lt[1]:.0f} kernel, {lt[2]} processes); "
          f"workers {wk[0] + wk[1]:.0f} ({wk[1]:.0f} kernel; their resets took {(status.get('resets') or [0, 0])[1] / 1e3:.0f} s of wall time); "
          f"server {sv[0] + sv[1]:.0f}; "
          f"the rest {busy - (lt[0] + lt[1]) - (wk[0] + wk[1]) - (sv[0] + sv[1]):.0f}", file=sys.stderr)
    if status:
        print(summarize(status, shim), file=sys.stderr)
    if out:
        with open(out, "w") as f:
            json.dump({"lit_rc": rc, "wall_s": wall, "lit_cmd": lit_cmd, "status": status, "cpu": cpu,
                       "shim": {"processes": shim["processes"], "stats": dict(shim["stats"]),
                                "reasons": dict(shim["reasons"])}}, f, indent=1)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
