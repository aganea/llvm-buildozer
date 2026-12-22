#!/usr/bin/env python
"""Attribute an `xperf -a profile -detail` CSV by module and by process.

Reads the `<label>-profile.csv` that tools/trace_build.ps1 writes, to compare where the
processor time of a warm build goes with that of the same build run cold: the kernel's
share, and what the kernel does with it.

Two notes on why it computes its own percentages. The CSV's own "Usage %" column is a share
of the whole trace including idle, so every row reads ~0.00 and nothing is comparable; and
sample "Weight" is the honest unit anyway, because two traces of different length can still
be compared once each is normalized to its own busy total.

With `-symbols` the CSV's fourth column is a *function* rather than a module, which is what
attributes kernel time to actual work — `MiDeleteVirtualAddresses` and friends rather than
"ntoskrnl.exe". Nothing has to be passed to enable that: the module heuristics below work on
either shape, because the function column keeps its `module!function` prefix. Pass
`--kernel-functions` to get the per-function comparison across traces, which is what ranks
individual call sites rather than hand-built clusters.

Why `compare` prints a `System` block: **restricting to the build process hides the zero-page
thread.** That thread runs in the `System` process, so a reset that frees memory after every
job has part of its cost billed somewhere a comparison of the build processes cannot see it.
Restricting is still right for background noise; it just has to be paired with this.

Usage:
    python tools/analyze_profile.py <profile.csv> [<other-profile.csv> ...]
    python tools/analyze_profile.py --kernel-functions <a.csv> <b.csv> [...]
"""
import collections
import csv
import re
import sys

# The zero-page thread, whose work lands in the `System` process rather than in the build
# process. Matched by name because there is no other way to separate it from `System`'s
# ordinary kernel work, and it is the only part of `System` the reset moves.
ZERO_PAGE = ("ZeroPage", "KeZeroPages")

SYSTEM_ROWS = (
    "System, all kernel work [k]",
    "  - of which the zero-page thread [k]",
    "  - of which everything else [k]",
)

# Modules that are the kernel or run in it. `Unknown` is grouped here deliberately and
# reported separately below: unresolved samples in a trace taken without symbols are
# overwhelmingly kernel stacks, so silently counting them as user would flatter exactly the
# comparison this exists to make.
KERNEL_EXACT = {"ntoskrnl.exe", "ntkrnlmp.exe", "hal.dll"}


def is_kernel(module):
    # Works for both shapes of the fourth column: a bare module name without `-symbols`, and
    # `module!function` with it.
    m = module.lower().split("!", 1)[0]
    return m.endswith(".sys") or m in KERNEL_EXACT


def load(path):
    rows = []
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)  # header
        for r in reader:
            if len(r) < 4:
                continue
            try:
                weight = int(r[1].strip())
            except ValueError:
                continue
            proc = re.sub(r"\s*\(.*", "", r[0].strip()).strip().strip('"')
            module = r[3].strip().strip('"')
            rows.append((proc, weight, module))
    return rows


def report(path):
    rows = load(path)
    if not rows:
        print(f"{path}: no samples")
        return

    total = sum(w for _, w, _ in rows)
    idle = sum(w for p, w, _ in rows if p == "Idle")
    busy = [(p, w, m) for p, w, m in rows if p != "Idle"]
    bw = sum(w for _, w, _ in busy)

    kernel = sum(w for _, w, m in busy if is_kernel(m))
    unknown = sum(w for _, w, m in busy if m.lower() == "unknown")
    user = bw - kernel - unknown

    print(f"=== {path} ===")
    print(f"samples {total:,}   idle {pct(idle, total)}   busy {pct(bw, total)}")
    print(
        f"of busy: kernel {pct(kernel, bw)}   user {pct(user, bw)}   "
        f"unresolved {pct(unknown, bw)}"
    )

    print("\ntop modules (share of busy samples):")
    by_module = collections.Counter()
    for _, w, m in busy:
        by_module[m] += w
    for m, w in by_module.most_common(15):
        tag = "  [kernel]" if is_kernel(m) else ""
        print(f"  {pct(w, bw):>7}  {w:>10,}  {m}{tag}")

    print("\ntop processes (share of busy samples):")
    by_proc = collections.Counter()
    for p, w, _ in busy:
        by_proc[p] += w
    for p, w in by_proc.most_common(8):
        print(f"  {pct(w, bw):>7}  {w:>10,}  {p}")

    # The one breakdown the whole exercise is for: within kernel samples, which module, and
    # for ntoskrnl specifically, which process was in the kernel.
    print("\nkernel samples by process:")
    by_kproc = collections.Counter()
    for p, w, m in busy:
        if is_kernel(m):
            by_kproc[p] += w
    for p, w in by_kproc.most_common(8):
        print(f"  {pct(w, kernel or 1):>7} of kernel  {w:>10,}  {p}")
    print()


def pct(n, d):
    return f"{100.0 * n / d:.2f}%" if d else "n/a"


def build_process(rows):
    """The process doing the build: the busiest one that is not Idle.

    Cold that is `clang-cl.exe`, warm it is `llvm.exe`, and finding it by weight rather than
    by name means the comparison does not need to be told which mode it is looking at.
    """
    by_proc = collections.Counter()
    for p, w, _ in rows:
        if p != "Idle":
            by_proc[p] += w
    return by_proc.most_common(1)[0][0] if by_proc else None


def compare(paths):
    """Compare traces restricted to the process doing the build.

    Restricting matters: two traces taken minutes apart do not have the same background —
    one of these had Process Explorer and a Windows telemetry run in it and the other did
    not, together worth ~0.8% of samples. Everything interesting is inside the build process
    anyway, and comparing within it removes the question entirely.
    """
    columns = []
    for path in paths:
        rows = load(path)
        proc = build_process(rows)
        mine = [(w, m) for p, w, m in rows if p == proc]
        total = sum(w for w, _ in mine)
        by_module = collections.Counter()
        for w, m in mine:
            by_module[m] += w
        kernel = sum(w for w, m in mine if is_kernel(m))
        # Normalized to the *build* process's total, not `System`'s, so these rows add to the
        # ones above instead of being a separate percentage of a separate denominator.
        sysrows = [(w, m) for p, w, m in rows if p == "System"]
        syskernel = sum(w for w, m in sysrows if is_kernel(m))
        syszero = sum(w for w, m in sysrows if any(z in m for z in ZERO_PAGE))
        columns.append((path, proc, total, kernel, by_module, syskernel, syszero))

    print("=== within the build process only ===")
    for path, proc, total, kernel, _, _, _ in columns:
        print(f"  {path}: {proc}, {total:,} samples, kernel {pct(kernel, total)}")

    modules = set()
    for c in columns:
        modules |= {m for m, w in c[4].most_common(12)}

    # The System labels below are long, and a column width taken from the module names alone
    # is narrower than them on an export without symbols — which pushes those rows' cells out
    # of the columns they are supposed to line up with.
    width = max(max(len(m) for m in modules), *(len(s) for s in SYSTEM_ROWS)) + 2
    print(f"\n  {'module'.ljust(width)}" + "".join(f"{c[1]:>14}" for c in columns) + "     delta")
    rank = collections.Counter()
    for c in columns:
        for m in modules:
            rank[m] += c[4][m] / c[2] if c[2] else 0
    for m in sorted(modules, key=lambda x: -rank[x]):
        shares = [c[4][m] / c[2] if c[2] else 0 for c in columns]
        cells = "".join(f"{100 * s:>13.2f}%" for s in shares)
        delta = ""
        if len(shares) == 2 and shares[0] > 0:
            delta = f"{100 * (shares[1] / shares[0] - 1):>+9.0f}%"
        tag = " [k]" if is_kernel(m) else ""
        print(f"  {(m + tag).ljust(width)}{cells}{delta}")

    # The half the build-process restriction cannot see. Same denominator as the table above,
    # so a reader can add the rows together and get the real total.
    print(f"\n  {'(as a share of the build process above)'.ljust(width)}")
    for label, pick in (
        (SYSTEM_ROWS[0], lambda c: c[5]),
        (SYSTEM_ROWS[1], lambda c: c[6]),
        (SYSTEM_ROWS[2], lambda c: c[5] - c[6]),
    ):
        cells = "".join(f"{100 * pick(c) / c[2] if c[2] else 0:>13.2f}%" for c in columns)
        print(f"  {label.ljust(width)}{cells}")
    # Without symbols the fourth column is a bare module name, so nothing can ever match
    # `KeZeroPages` and the split reads a flat 0.00% — which looks like a measurement rather
    # than a missing one.
    if not any("!" in m for c in columns for m in c[4]):
        print("  (the zero-page split needs an export with -symbols; it reads 0 without them)")
    print(f"\n  {'TOTAL kernel, build process + System'.ljust(width)}"
          + "".join(f"{100 * (c[3] + c[5]) / c[2] if c[2] else 0:>13.2f}%" for c in columns))


def kernel_functions(paths, top=45):
    """Rank individual kernel functions across traces, inside each build process.

    The clustered view in `compare` is built by hand, and hand-built clusters blur things: it
    reported "page faults" and "releasing pages" as two buckets and so missed that the
    second-largest single reset-attributable function was
    `ntoskrnl.exe!MiUpdateLargePageCandidateValue`, which nobody had thought to look for. This
    ranks call sites instead, and the union of each trace's top `top` is what gets printed so a
    function that is large in only one configuration still shows up.

    Needs CSVs exported from a trace with symbols resolved; without them column 4 is a bare
    module name and every row collapses to `ntoskrnl.exe`.
    """
    columns = []
    for path in paths:
        rows = load(path)
        proc = build_process(rows)
        total = 0
        fn = collections.Counter()
        for p, w, m in rows:
            if p != proc:
                continue
            total += w
            fn[m] += w
        columns.append((proc, total, fn))

    if not any("!" in m for _, _, fn in columns for m in fn):
        print("no `module!function` rows — re-export the ETL with -symbols")
        return

    interesting = set()
    for _, _, fn in columns:
        ranked = sorted(((m, w) for m, w in fn.items() if is_kernel(m)), key=lambda x: -x[1])
        interesting |= {m for m, _ in ranked[:top]}

    def share(fn, total, m):
        return 100.0 * fn[m] / total if total else 0.0

    # Ordered by the largest share any single trace gives a function, so a row that only matters
    # in one configuration is not buried by the average.
    rank = {m: max(share(fn, t, m) for _, t, fn in columns) for m in interesting}
    width = max(len(m) for m in interesting) + 2

    print("=== kernel functions, share of each build process's own samples ===")
    for proc, total, _ in columns:
        print(f"  {proc}: {total:,} samples")
    header = "  " + "function".ljust(width) + "".join(f"{p:>15}" for p, _, _ in columns)
    tail = f"{'[-2] - [-1]':>13}" if len(columns) > 1 else ""
    print(f"\n{header}{tail}")
    for m in sorted(interesting, key=lambda x: -rank[x]):
        shares = [share(fn, t, m) for _, t, fn in columns]
        cells = "".join(f"{s:>14.4f}%" for s in shares)
        # The delta is the next-to-last trace's share less the last one's, so the two
        # traces to compare go last on the command line.
        delta = f"{shares[-2] - shares[-1]:>+13.4f}" if len(shares) > 1 else ""
        print("  " + m.ljust(width) + cells + delta)

    print()
    for proc, total, fn in columns:
        k = sum(w for m, w in fn.items() if is_kernel(m))
        print(f"  {proc}: all kernel {pct(k, total)} ({k:,} of {total:,})")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    unknown = flags - {"--kernel-functions"}
    if not args or unknown:
        if unknown:
            print(f"unknown option: {', '.join(sorted(unknown))}\n")
        print(__doc__)
        return 1

    if "--kernel-functions" in flags:
        kernel_functions(args)
        return 0

    for path in args:
        report(path)
    if len(args) > 1:
        compare(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
