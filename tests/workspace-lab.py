"""Exercise MMPanel locally using a disposable database and Playwright Chrome.

python tests/workspace-lab.py ./bin/mmpanel [--screenshots ./bin/preview]
"""
import argparse
import base64
from datetime import date, timedelta
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile

from playwright.sync_api import sync_playwright


def file_dialogs(page, base):
    # The actual Agent boundary is covered by Go tests. Simulate its file
    # responses here so the browser never needs a VPS or a privileged service.
    path = base + "/api/servers/1/files"
    versions = []

    def respond(route):
        if route.request.method == "GET":
            route.fulfill(json={"ok": True, "revision": "lab", "secure": True,
                                "allowed": True, "available": True, "online": True})
            return
        body = route.request.post_data_json
        assert body["policy"] == "lab"
        file = body["file"]
        action = file["action"]
        info = {}
        if action == "list":
            info["items"] = [{"name": "notes.txt", "mode": "0600", "modified": 123,
                              "size": len(versions[-1])}] if versions else []
        elif action in ("read", "tail"):
            info = {"text": True, "data": versions[-1], "revision": "a" * 64, "previous": len(versions) > 1}
        else:
            assert body["confirm"] and body["password"] == "dummy" and file["path"] == "notes.txt"
            assert file["revision"] == ("a" * 64 if versions else "new")
            if action == "save":
                versions.append(file["data"])
            else:
                assert action == "restore"
                versions.reverse()
        route.fulfill(json={"ok": True, "data": info})

    page.route(path, respond)
    page.reload()
    for text in ["第一版", "第二版", None]:
        page.click("[data-read]" if versions else "[data-create=save]")
        if not versions:
            page.fill(".file-editor [name=filename]", "notes.txt")
        if text:
            page.fill(".file-editor textarea", text)
        page.fill(".file-editor [name=password]", "dummy")
        page.check(".file-editor [type=checkbox]")
        if not text:
            page.once("dialog", lambda dialog: dialog.accept())
        page.click(".file-editor [value=save]" if text else ".file-editor [value=restore]")
        page.wait_for_selector("#modal", state="hidden")
        assert base64.b64decode(versions[-1]).decode() == (text or "第一版")
    page.click("[data-tail]")
    page.wait_for_selector(".file-tail")
    assert page.inner_text(".file-tail") == "第一版"
    page.keyboard.press("Escape")
    page.unroute(path, respond)
    print("file creation, UTF-8 edits, rollback and tail passed with simulated Agent responses")


def exercise(p, base, data, pw, shots):
    browser = p.chromium.launch(headless=True, channel="chrome")
    page = browser.new_page(viewport={"width": 1280, "height": 890})
    page.set_default_timeout(12000)
    failures = []
    page.on("pageerror", lambda _: failures.append("client error"))
    page.on("response", lambda r: failures.append(r.status) if r.status >= 400 else None)
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base + "/") else r.abort())

    def post(path, body):
        result = page.request.post(base + "/api/" + path, data=body)
        assert result.ok, (path, result.status)

    def screenshot(name):
        if shots:
            shots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=shots / (name + ".png"))

    def goto(route, selector):
        page.goto(base + "/#/" + route)
        page.wait_for_selector(selector)

    def confirm():
        page.fill('#modal input[name=password]', pw)
        page.click('#modal button[type=submit].pri')

    try:
        post("login", {"username": "admin", "password": pw})
        goto("home", ".desk")
        post("servers", {"name": "东京入口", "address": "192.0.2.15"})
        post("servers", {"name": "备用机", "address": "192.0.2.20"})
        for i, name in enumerate(["东京 · 主线", "东京 · 备用", "新加坡 · 备用"]):
            post("inbounds", {"name": name, "server_id": 1 if i < 2 else 2, "protocol": "vless", "port": 24680 + i})
        post("subscriptions", {"name": "我的设备", "inbound_ids": [1, 2]})
        with sqlite3.connect(data / "mmpanel.db") as db:
            for i, mb in enumerate([7, 11, 16, 19, 7, 13, 26, 22, 19, 16, 18, 23, 21, 36]):
                db.execute("INSERT INTO traffic_daily(date,server_id,inbound,up,down) VALUES(?,1,'line',?,?)",
                           ((date.today() - timedelta(days=13 - i)).isoformat(), mb * 1024**2, (3 * mb + i) * 1024**2))
        db.close()

        page.keyboard.press("Control+k")
        page.locator("#nav-search").fill("线路质量")
        page.keyboard.press("Enter")
        page.wait_for_selector(".lq-line")
        page.locator("[data-role]").first.select_option("main")
        page.wait_for_selector("[data-role] option[value=main][selected]", state="attached")
        page.select_option("[data-by]", "region")
        screenshot("lines")
        goto("subs", "[data-op=access]")
        page.click("[data-op=access]")
        page.fill("[data-new-device] input", "随身手机")
        page.click("[data-new-device] button")
        confirm()
        page.wait_for_selector("#modal [data-remove]")
        assert "待授权 2" in page.inner_text("#modal")
        screenshot("device")
        page.click("[data-section=settings]")
        page.check("[data-access] [name=paused]")
        page.select_option("[data-access] [name=strategy]", "fallback")
        page.click("[data-access] button")
        confirm()
        page.get_by_text("已暂停下载", exact=True).wait_for()
        page.click("[data-op=access]")
        page.click("#modal [data-remove]")
        confirm()
        page.locator(".sd-device").get_by_text("已撤销", exact=False).wait_for()
        page.keyboard.press("Escape")
        print("device creation, pause, strategy, revocation and line roles passed")

        goto("settings", "[data-schedule-edit]")
        page.click("[data-schedule-edit]")
        password = secrets.token_urlsafe(24)
        for key in ("passphrase", "repeat"):
            page.fill("#modal [name=" + key + "]", password)
        confirm()
        page.click("[data-schedule-run]")
        confirm()
        page.click("[data-backup-history] summary", timeout=30000)
        page.click("[data-fetch-backup]")
        with page.expect_download() as download:
            confirm()
        backup = data / "roundtrip.mmpbak"
        download.value.save_as(backup)
        page.set_input_files("[data-restore] [name=backup]", backup)
        page.fill("[data-backup-password] input", password)
        page.click("[data-restore] button")
        page.wait_for_selector("[data-confirm-restore]")
        print("scheduled backup, manual run, encrypted download, browser decryption and restore validation passed")
        goto("tasks", "[data-key=tasks].active")
        page.locator("#resource").get_by_text("每日加密备份", exact=False).first.wait_for()
        assert page.locator("[data-tasks] .task-item").count() == 10
        screenshot("tasks")
        goto("monitor/1", ".desk-links")
        page.click(".desk-links [href='#/files/1']")
        page.wait_for_selector("[data-grant]")
        page.click("[data-grant]")
        page.wait_for_selector(".vps-permissions")
        assert not page.is_checked(".vps-permissions [name=files]")
        assert not page.is_checked(".vps-permissions [name=components]")
        page.keyboard.press("Escape")
        file_dialogs(page, base)
        goto("home", ".desk")
        assert page.locator(".desk-graph [role=img]").count() == 14
        assert page.locator(".desk-graph i").last.bounding_box()["height"] > 8
        page.wait_for_selector("#toast", state="hidden")
        page.mouse.move(0, 0)
        page.locator("nav").evaluate("n=>n.scrollTop=0")
        screenshot("workspace")
        routes = page.locator("nav a[data-key]").evaluate_all("els=>els.map(e=>e.dataset.key)")
        assert len(routes) >= 22
        for w in (1280, 390):
            page.set_viewport_size({"width": w, "height": 870})
            for route in routes:
                page.goto(base + "/#/" + route)
                page.wait_for_selector("#content h1")
                page.wait_for_timeout(250)
                assert not page.locator("#content").get_by_text("暂时无法加载").count(), route
                assert not page.evaluate("document.documentElement.scrollWidth>innerWidth+3"), (w, route)
                if w == 390 and route == "home":
                    screenshot("mobile")
        assert not failures, failures
        print(len(routes), "pages passed at desktop and mobile widths")
    finally:
        browser.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d, sync_playwright() as p:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.startswith("MMPANEL_")}
        proc = subprocess.Popen([str(args.binary.resolve()), "-bind", "127.0.0.1", "-port", str(port),
                                 "-data", d, "-cloudflare-origin", ""], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(25):
                line = proc.stdout.readline().decode("utf-8", "replace").strip()
                if line.startswith("密码:"):
                    break
            else:
                raise AssertionError("temporary administrator unavailable")
            exercise(p, "http://127.0.0.1:" + str(port), Path(d), line.split(":", 1)[1].strip(), args.screenshots)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
