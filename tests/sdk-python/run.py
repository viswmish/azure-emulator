#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Run the SDK suites against a freshly started emulator.

    python tests/sdk-python/run.py --binary target/release/azure-emulator [--dotnet tests/sdk-dotnet] [suite ...]

Starts the emulator in a temporary home on --port (default 9298), with the
compatibility ports, authentication on and a 1-second Event Grid retry delay;
resets it before each suite; runs each suite as its own process; prints a
summary and exits non-zero if any suite failed. Works on Linux, macOS and Windows.
"""
import argparse, os, re, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUITES = ["kv_test", "blob_test", "queue_test", "table_test", "appconfig_test", "cosmos_test",
          "arm_test", "cosmos_arm_test", "sb_arm_test", "sb_test", "eg_test", "eg_extra"]


def admin(port, path, method="GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--port", type=int, default=9298)
    ap.add_argument("--timeout", type=int, default=900, help="seconds per suite")
    ap.add_argument("--dotnet", metavar="PROJECT", help="also run the .NET suite in this project directory")
    ap.add_argument("suites", nargs="*", default=SUITES)
    a = ap.parse_args()

    home = tempfile.mkdtemp(prefix="emulator-home-")
    env = dict(os.environ, EMULATOR_HOME=home, EMULATOR_PORT=str(a.port), EMULATOR_EVENTGRID_RETRY_SECONDS="1",
               RUST_LOG=os.environ.get("RUST_LOG", "warn,emulator_server::auth=info"),
               PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    log = open(Path(home) / "emulator.log", "w")
    emu = subprocess.Popen([a.binary, "-p", str(a.port)], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(300):
            try:
                if admin(a.port, "/__admin/health") == 200:
                    break
            except OSError:
                time.sleep(0.1)
        else:
            sys.exit("the emulator did not become healthy")
        print(f"emulator up on port {a.port}, home {home}", flush=True)
        results = []
        runs = [(s, [sys.executable, "-W", "ignore", str(HERE / f"{s}.py")], HERE) for s in a.suites]
        if a.dotnet:
            project = Path(a.dotnet).resolve()
            runs.append(("dotnet", ["dotnet", "run", "-c", "Release", "--project", str(project)], project))
        for s, cmd, cwd in runs:
            admin(a.port, "/__admin/reset", "POST")
            print(f"\n===== {s}", flush=True)
            started = time.time()
            try:
                p = subprocess.run(cmd, cwd=cwd, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                   errors="replace", timeout=a.timeout)
                out, code = p.stdout, p.returncode
            except subprocess.TimeoutExpired as e:
                out, code = (e.stdout or "") if isinstance(e.stdout, str) else "", -1
                out += f"\nTIMEOUT after {a.timeout}s"
            print(out, flush=True)
            passed = len(re.findall(r"^PASS", out, re.M))
            failed = len([l for l in out.splitlines() if l.startswith("FAIL") and not re.match(r"FAILS 0|FAILURES: 0", l)])
            ok = code == 0 and failed == 0
            results.append((s, ok, passed, failed, time.time() - started))
        print("\n===== summary")
        for s, ok, passed, failed, secs in results:
            print(f"{'ok  ' if ok else 'FAIL'} {s:<18} passed {passed:>3}  failed {failed:>2}  {secs:6.1f}s")
        bad = [r for r in results if not r[1]]
        print(f"\n{len(results) - len(bad)}/{len(results)} suites passed, {sum(r[2] for r in results)} checks")
        if bad:
            log.flush()
            print("\n--- emulator log (tail) ---")
            print("".join(open(Path(home) / "emulator.log", encoding="utf-8", errors="replace").readlines()[-60:]))
        return 1 if bad else 0
    finally:
        emu.terminate()
        try:
            emu.wait(10)
        except subprocess.TimeoutExpired:
            emu.kill()


if __name__ == "__main__":
    sys.exit(main())
