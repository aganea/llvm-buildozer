# Loaded by every Python process started with lit/buildozer_lit on PYTHONPATH,
# which lit/buildozer_lit.py does for lit. Does nothing unless BUILDOZER_LIT_PIPE
# is set; see lit/buildozer_lit_shim.py.
import os

if os.environ.get("BUILDOZER_LIT_PIPE"):
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    try:
        import buildozer_lit_shim

        buildozer_lit_shim.install()
    except Exception as e:  # a broken shim must not break lit: run everything cold
        sys.stderr.write(f"buildozer lit shim not installed: {type(e).__name__}: {e}\n")
