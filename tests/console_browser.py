"""Optional Playwright smoke test with an isolated, loopback-only console."""
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp import bus, web
from hp.guard_log import GuardLog


def check(browser, url, width):
    page = browser.new_page(viewport={"width": width, "height": 800})
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda exc: errors.append(exc.stack))
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("dialog", lambda dialog: dialog.accept())
    el = page.locator
    try:
        page.goto(url)
        el("#console-token").fill("synthetic")
        el("form button").click()
        expect(el("#cards .card")).to_have_count(10)
        expect(el("#recent")).to_contain_text("<b>fixture</b>")
        expect(el("#recent b")).to_have_count(0)
        el('[data-tab="events"]').click()
        expect(el("#ev-status")).to_contain_text("第 1 页 · 100 条")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        el("#ev-next").click()
        expect(el("#ev-status")).to_contain_text("第 2 页 · 3 条")
        expect(el("#ev-next")).to_be_disabled()
        el("#ev-prev").click()
        expect(el("#ev-status")).to_contain_text("第 1 页")
        el("#ev-hours").select_option("1")
        expect(el("#ev-next")).to_be_disabled()
        el("#ev-form button[type=submit]").click()
        expect(el("#ev-status")).to_contain_text("第 1 页 · 1 条")
        el("#events button[data-sid]").click()
        expect(el("#modal")).to_be_visible()
        el("#close-modal").click()
        expect(el("#modal")).to_be_hidden()
        el("#ev-ip").fill("none")
        el("#ev-ip").press("Enter")
        expect(el("#events")).to_contain_text("没有事件")
        el("#ev-reset").click()
        expect(el("#ev-next")).to_be_enabled()
        el('[data-tab="creds"]').click()
        el("#creds button").click()
        expect(el("#pw-test")).to_have_text("placeholder")
        el('[data-tab="overview"]').click()
        expect(el("#pw-test")).to_have_text("********")
        el("#logout").click()
        expect(el("#console-token")).to_be_visible()
        assert not errors, errors
    except Exception:
        print("Browser diagnostics", page.title(), errors, flush=True)
        raise
    finally:
        page.close()


def main(directory):
    path = directory / "console.db"
    now = time.time()
    with closing(sqlite3.connect(path)) as db:
        db.executescript(bus.SCHEMA)
        db.execute("INSERT INTO sessions(session_id,started) VALUES('local',?)", (now,))
        db.execute("INSERT INTO credentials(credential_id,password_hmac) VALUES('test','fixture')")
        db.executemany("""INSERT INTO events(event_id,ts,session_id,event_type,data)
                          VALUES(?,?,'local','GUARD','{"label":"<b>fixture</b>"}')""",
                       [(str(i), now - (1 if i == 0 else 7200)) for i in range(103)])
        db.commit()
    core = SimpleNamespace(reader=bus.Reader(path), personas=[], bus=SimpleNamespace(guards=GuardLog()),
                           creds=SimpleNamespace(reveal=lambda *a, **kw: {"password": "placeholder"}))
    with web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(core, "synthetic")) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
                for width in (1366, 390):
                    check(browser, f"http://127.0.0.1:{server.server_port}/", width)
                    print(f"Console passed at {width}px")
                browser.close()
        finally:
            server.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))
