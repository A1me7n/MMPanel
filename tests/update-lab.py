"""Smoke-test two local builds in a disposable Linux directory.

Usage: python3 tests/update-lab.py OLD_BIN OLD_VERSION NEW_BIN NEW_VERSION
Both builds must support online updates. Run as a non-root user on an
executable temporary filesystem. No system service or public network used.
"""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


def exercise(root, old, baseline, new, target):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MMPANEL_")}
    env.update(INVOCATION_ID="lab", MMPANEL_ONLINE_UPDATE="1")
    releases = root / ".updates"
    releases.mkdir(mode=0o700)
    manifest = releases / "state.json"
    digest = hashlib.sha256(new.read_bytes()).hexdigest()
    candidate = releases / ("mmpanel-" + digest)
    shutil.copyfile(new, candidate)
    candidate.chmod(0o700)

    def stage(version):
        manifest.write_text(json.dumps(dict(result="pending", pending=dict(version=version, sha256=digest))))

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}/api/"
    browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def run(expected, outcome, init=False):
        args = [str(old), "-data", str(root), "-bind", "127.0.0.1", "-port", str(port)]
        proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE)
        try:
            if not expected:
                assert proc.wait(timeout=12) != 0, "wrong-version trial should fail"
                return
            for _ in range(200):
                assert proc.poll() is None, "controller exited"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            if init:
                password = [proc.stdout.readline() for _ in range(4)][-1].decode().split()[-1]
                auth = dict(username="admin", password=password)
                with browser.open(base + "login", json.dumps(auth).encode(), timeout=6) as r:
                    assert json.load(r)["ok"]
            for _ in range(50):
                with browser.open(base + "update", timeout=3) as r:
                    data = json.load(r)
                if data["state"].get("result") != "trying":
                    break
                time.sleep(0.1)
            assert data["version"] == expected and data["state"].get("result") == outcome, data["version"]
            assert data["disabled"] == ""
            print("PASS", expected, outcome or "initial")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()

    run(baseline, None, True)
    stage("999.99.99")
    run(None, None)
    run(baseline, "failed")
    stage(target)
    run(target, "success")
    run(target, "success")
    candidate.write_bytes(b"corrupt")
    run(baseline, "failed")


if __name__ == "__main__":
    assert os.geteuid() != 0
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory), Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]).resolve(), sys.argv[4])
