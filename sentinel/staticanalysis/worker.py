"""Isolated static-parsing worker. Started only by ``sentinel.staticanalysis.runner`` as
``python -I -S -B <this file>`` (fixed argument array, no shell, below-normal priority, no window, job object).

Protocol: stdin = one JSON header line ``{"v": 1, "size": N, "limits": {...}}`` followed by exactly N bytes (the
artifact content the parent already verified against its registered SHA-256); stdout = one ASCII JSON document.
The worker never receives a path, never opens the analyzed file, never loads or executes it, and makes no network
or subprocess calls. Standard library only; ``peparse`` is imported from this file's directory.
"""
import json
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import peparse  # noqa: E402

MAX_HEADER = 64 * 1024
MAX_INPUT = 512 * 1024 * 1024


def _emit(doc):
    sys.stdout.buffer.write(json.dumps(doc, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii"))
    sys.stdout.buffer.flush()


def _fail(code, message):
    _emit({"v": 1, "ok": False, "error": {"code": code, "message": message}})
    return 2


def main():
    inp = sys.stdin.buffer
    line = inp.readline(MAX_HEADER)
    try:
        hdr = json.loads(line)
    except ValueError:
        return _fail("bad_request", "request header is not valid JSON")
    if not isinstance(hdr, dict) or hdr.get("v") != 1:
        return _fail("bad_request", "unsupported request version")
    size, limits = hdr.get("size"), hdr.get("limits") or {}
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_INPUT or not isinstance(limits, dict):
        return _fail("bad_request", "invalid request size or limits")
    chunks, remaining = [], size
    while remaining:
        chunk = inp.read(min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    if remaining:
        return _fail("short_input", "fewer bytes arrived than announced")
    data = b"".join(chunks)
    del chunks
    try:
        result = peparse.analyze(data, limits)
    except MemoryError:
        return _fail("worker_memory", "the worker ran out of memory")
    except Exception as e:  # noqa: BLE001 - report a typed failure instead of a traceback
        return _fail("worker_error", f"analysis failed: {type(e).__name__}")
    _emit(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
