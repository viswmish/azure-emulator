# SPDX-License-Identifier: CC0-1.0
"""PASS / FAIL reporting shared by the suites."""
import sys, traceback

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name, "" if cond else extra, flush=True)
    if not cond:
        fails += 1


def run(name, fn):
    global fails
    try:
        fn()
    except Exception as e:  # report and go on with the next group
        fails += 1
        print("FAIL", name, type(e).__name__, str(e)[:500], flush=True)
        traceback.print_exc(limit=4)


def finish():
    print("FAILS", fails)
    sys.exit(1 if fails else 0)
