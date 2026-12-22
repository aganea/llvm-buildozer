"""lit tests that build, copy, rebuild and delete programs, with and without buildozer.

    set BUILDOZER_TEST_LIT_WORK=<a folder where compiling and running programs is allowed>
    set BUILDOZER_TEST_LIT=C:\\llvm\\build                (bin\\llvm-lit.py)
    set BUILDOZER_TEST_BIN=C:\\llvm\\build\\bin            (FileCheck.exe, poolable)
    set BUILDOZER_TEST_HEAP_BIN=<bin of LLVM built /MT without rpmalloc>   (optional)
    python tests\\test_buildozer_lit_rebuild.py      (inside vcvars64: the tests compile)

Skipped without the first three. Writes a small lit suite into BUILDOZER_TEST_LIT_WORK,
never the temporary folder, which an antivirus may watch, and runs it three times:
plain lit, lit through lit\\buildozer_lit.py, and the same with the shim's rule for
programs written after lit started switched off. A warm worker keeps its image mapped,
so a test that runs a program it built or copied, and then rebuilds or deletes it, fails
if that program ran warm; the rule runs it cold. The first two runs must pass every
test, the third must fail them, which shows the tests would catch the rule missing. The
server is told (BUILDOZER_PRIVATE_HEAP_IMAGES) to give the compiled program a private
heap, so that only the shim's rule keeps it cold.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.environ.get("BUILDOZER_TEST_LIT_WORK", "")
TREE = os.environ.get("BUILDOZER_TEST_LIT", "")
BIN = os.environ.get("BUILDOZER_TEST_BIN", "")
HEAP_BIN = os.environ.get("BUILDOZER_TEST_HEAP_BIN", "")
CC = os.environ.get("BUILDOZER_TEST_CC") or shutil.which("clang-cl") or shutil.which("cl")
SUITE = os.path.join(WORK, "suite") if WORK else ""

LIT_CFG = """\
import os
import sys
import lit.formats

config.name = "buildozer-rebuild"
config.test_format = lit.formats.ShTest()
config.suffixes = [".c", ".test"]
config.test_source_root = os.path.dirname(__file__)
config.environment.update(os.environ)  # the compiler's INCLUDE and LIB
config.substitutions.append(("%python", '"' + sys.executable + '"'))
config.substitutions.append(("%cc", '"' + {cc!r} + '"'))
config.substitutions.append(("%filecheck", '"' + {filecheck!r} + '"'))
"""

COPY_PY = """\
import shutil, sys
shutil.copy2(sys.argv[1], sys.argv[2])  # as `cp -p`: the modification time is kept
"""

REBUILD_C = """\
// A program the test builds, runs twice, builds again over itself, runs, and deletes.
// RUN: rm -rf %t && mkdir %t
// RUN: %cc /nologo /MT /DVERSION=1 %s /Fe%t/p.exe /Fo%t/
// RUN: %t/p.exe | %filecheck %s --check-prefix=ONE
// RUN: %t/p.exe | %filecheck %s --check-prefix=ONE
// RUN: %cc /nologo /MT /DVERSION=2 %s /Fe%t/p.exe /Fo%t/
// RUN: %t/p.exe | %filecheck %s --check-prefix=TWO
// RUN: rm %t/p.exe
// ONE: version 1
// TWO: version 2
#include <stdio.h>
#include <stdlib.h>
int main(void) {
  char *p = malloc(100); /* HeapAlloc: served with a private heap */
  printf("version %d\\n", VERSION);
  free(p);
  return 0;
}
"""

COPY_TEST = """\
# An LLVM tool copied into the test's folder, run twice, and the folder deleted.
RUN: rm -rf %t && mkdir %t
RUN: %python %S/copy.py "{tool}" %t
RUN: %t/FileCheck.exe --version | %filecheck %s
RUN: %t/FileCheck.exe --version | %filecheck %s
RUN: rm -rf %t
CHECK: LLVM
"""


def setUpModule():
    for var, val in (("BUILDOZER_TEST_LIT_WORK", WORK), ("BUILDOZER_TEST_LIT", TREE), ("BUILDOZER_TEST_BIN", BIN)):
        if not val:
            raise unittest.SkipTest(f"{var} is not set")
    if not CC:
        raise unittest.SkipTest("no compiler: set BUILDOZER_TEST_CC, or run inside vcvars64")
    shutil.rmtree(SUITE, ignore_errors=True)
    os.makedirs(SUITE)
    files = {
        "lit.cfg.py": LIT_CFG.format(cc=CC, filecheck=os.path.join(BIN, "FileCheck.exe")),
        "copy.py": COPY_PY,
        "rebuild.c": REBUILD_C,
        "copy-tool.test": COPY_TEST.format(tool=os.path.join(BIN, "FileCheck.exe")),
    }
    if HEAP_BIN:
        files["copy-heap-tool.test"] = COPY_TEST.format(tool=os.path.join(HEAP_BIN, "FileCheck.exe"))
    for name, text in files.items():
        with open(os.path.join(SUITE, name), "w", newline="\n") as f:
            f.write(text)


def lit(label, through_buildozer, env_extra=None):
    """Run the suite; return {test: result code} and, through buildozer, the shim's counts."""
    shutil.rmtree(os.path.join(SUITE, "Output"), ignore_errors=True)
    out = os.path.join(WORK, f"{label}.json")
    cmd = [sys.executable, os.path.join(TREE, "bin", "llvm-lit.py"), "-v", "-o", out, SUITE]
    stats = os.path.join(WORK, f"{label}-stats.json")
    if through_buildozer:
        cmd = [sys.executable, os.path.join(HERE, "..", "lit", "buildozer_lit.py"), "--out", stats, "--"] + cmd
    env = dict(os.environ)
    # The compiled program's folder: its private heap is allowed, so only the shim's
    # rule stands between it and a warm worker.
    env["BUILDOZER_PRIVATE_HEAP_IMAGES"] = os.path.join(SUITE, "Output", "rebuild.c.tmp")
    env.update(env_extra or {})
    r = subprocess.run(cmd, cwd=WORK, env=env, capture_output=True, text=True)
    if not os.path.exists(out):
        raise AssertionError(f"lit wrote no results:\n{r.stdout}{r.stderr}")
    with open(out) as f:
        codes = {t["name"].split(" :: ")[-1]: t["code"] for t in json.load(f)["tests"]}
    shim = None
    if through_buildozer:
        with open(stats) as f:
            shim = json.load(f)["shim"]["stats"]
    return codes, shim, r.stdout + r.stderr


class Rebuild(unittest.TestCase):
    def test_same_results_with_and_without_buildozer(self):
        plain, _, log = lit("plain", False)
        expected = ["copy-tool.test", "rebuild.c"] + (["copy-heap-tool.test"] if HEAP_BIN else [])
        self.assertEqual(plain, {t: "PASS" for t in expected}, log)

        warm, shim, log = lit("warm", True)
        self.assertEqual(warm, plain, log)
        # FileCheck itself ran warm; every program a test made ran cold, by the rule.
        self.assertGreater(shim.get("warm", 0), 0, shim)
        # p.exe three times, each copy twice.
        self.assertEqual(shim.get("cold_new", 0), 3 + 2 + (2 if HEAP_BIN else 0), shim)

        # The rule off (lit "started" in the far future): the copies and the rebuilt
        # program run warm, and their tests fail.
        off, shim, log = lit("rule-off", True, {"BUILDOZER_LIT_SINCE": str(2**62)})
        self.assertEqual(off, {t: "FAIL" for t in expected}, log)
        self.assertEqual(shim.get("cold_new", 0), 0, shim)


if __name__ == "__main__":
    unittest.main(verbosity=2)
