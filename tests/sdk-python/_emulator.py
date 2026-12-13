# SPDX-License-Identifier: CC0-1.0
"""Shared setup for the SDK suites: where the emulator is, and its credentials.

The runner (run.py) starts the emulator and sets EMULATOR_PORT and EMULATOR_HOME;
run a suite by hand by exporting the same two variables.
"""
import os
from pathlib import Path

PORT = int(os.environ.get("EMULATOR_PORT", "9298"))
HOME = Path(os.environ.get("EMULATOR_HOME") or Path.home() / ".azure" / "emulator")
MAIN = f"127.0.0.1:{PORT}"
PROXY_VARS = ("https_proxy", "http_proxy", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "CURL_CA_BUNDLE")


def load_credentials():
    """Load <home>/<port>/emulator_credentials into the environment; return it as a dict."""
    env = {}
    for line in open(HOME / str(PORT) / "emulator_credentials", encoding="utf-8"):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v
            os.environ[k] = v
    for k in PROXY_VARS:
        os.environ.pop(k, None)
    return env


def proxy_on():
    """Proxy mode: Azure host names go to the emulator; local addresses stay direct."""
    os.environ["HTTPS_PROXY"] = f"http://{MAIN}"
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"


def proxy_off():
    os.environ.pop("HTTPS_PROXY", None)
    os.environ.pop("NO_PROXY", None)
