"""Run a real MMPanel restart in a disposable local database.

Usage: python3 tests/restore-lab.py ./bin/mmpanel
No system service, Agent or public network is needed.
"""

import contextlib
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def test(binary, directory):
    # Bind only to loopback. Do not inherit Cloudflare or system proxy settings.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}/api/"
    browser = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def api(path, data=None, status=200):
        raw = isinstance(data, bytes)
        payload = data if raw or data is None else json.dumps(data).encode()
        mime = "application/octet-stream" if raw else "application/json"
        request = urllib.request.Request(base + path, data=payload, headers={"Content-Type": mime})
        try:
            response = browser.open(request, timeout=15)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            assert response.status == status, (path, response.status)
            body = response.read()
            return body if path == "backup/download" else json.loads(body)

    @contextlib.contextmanager
    def master():
        cmd = [str(binary), "-port", str(port), "-bind", "127.0.0.1", "-data", str(directory)]
        env = {k: v for k, v in os.environ.items() if not k.startswith("MMPANEL_")}
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            for _ in range(150):
                assert proc.poll() is None, "server failed to start"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError("startup timed out")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()

    with master() as proc:
        password = [proc.stdout.readline() for _ in range(4)][-1].decode().split()[-1]
        auth = dict(username="admin", password=password)
        api("login", auth)
        api("servers", dict(name="original", address="127.0.0.1"))
        snapshot = api("backup/download")
        assert snapshot.startswith(b"SQLite format 3")
        assert api("backup/restore", snapshot[:120], 400)["ok"] is False
        assert api("backup/restore")["plan"] is None
        api("servers", dict(name="later", address="127.0.0.1"))
        plan = api("backup/restore", snapshot)["plan"]
        assert plan["state"] == "staged" and plan["counts"]["servers"] == 1
    with master():
        api("login", auth)
        assert len(api("servers")["data"]) == 2
        assert api("backup/restore")["plan"]["state"] == "staged"
        payload = dict(id=plan["id"], password=password)
        assert api("backup/restore/confirm", payload)["plan"]["state"] == "pending"
        assert len(api("servers")["data"]) == 2
        api("servers", dict(name="late-commit", address="127.0.0.1"))
    with master():
        api("me", status=401)
        api("login", auth)
        result = api("backup/restore")
        assert result["plan"] is None and result["last"]["state"] == "applied"
        assert [x["name"] for x in api("servers")["data"]] == ["original"]
        prior = (directory / result["last"]["backup"]).resolve()
        assert directory.resolve() in prior.parents
        with contextlib.closing(sqlite3.connect(prior.as_uri()+"?mode=ro", uri=True)) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert db.execute("SELECT count(*) FROM servers").fetchone()[0] == 3
            assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
        api("servers", dict(name="after-restore", address="127.0.0.1"))
    with master():
        api("login", auth)
        assert len(api("servers")["data"]) == 2
        assert api("backup/restore")["plan"] is None
    print("PASS real restarts, staged plan, WAL, original snapshot, session invalidation and single application")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(sys.argv[1]).resolve(), Path(tmp))
