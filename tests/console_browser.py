"""Optional Playwright smoke test with an isolated, loopback-only console."""
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp import web
from hp.__main__ import _test_settings
from hp.core import Core
from hp.dynbackends import DynamicBackends


def check(browser, url, width):
    page = browser.new_page(viewport={"width": width, "height": 800})
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda exc: errors.append(exc.stack))
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    dialogs = []

    def accept(dialog):
        dialogs.append(dialog.message)
        dialog.accept()

    page.on("dialog", accept)
    writes = []
    page.on("request", lambda r: writes.append(r.url) if r.method == "POST" else None)
    page.route("**/api/real", lambda r: r.fulfill(json={"containers": [], "host": "127.0.0.1"}))
    page.route("**/api/monitor", lambda r: r.fulfill(json={"targets": [], "alerts": []}))
    el = page.locator
    try:
        page.goto(url)
        el("#console-token").fill("synthetic")
        el("form button").click()
        expect(el("#cards .card")).to_have_count(10)
        expect(el("#recent")).to_contain_text("<b>fixture</b>")
        expect(el("#recent b")).to_have_count(0)
        page.route("**/api/sessions?**", lambda r: r.fulfill(status=503, json={}), times=1)
        el('[data-tab="sessions"]').click()
        expect(el("#console-error")).to_be_visible()
        assert len(errors) <= 1 and all("503" in e and "Failed to load resource" in e for e in errors), errors
        errors.clear()
        el("#retry-tab").click()
        expect(el("#sessions tr[data-key=local]")).to_be_visible()
        expect(el("#console-error")).to_be_hidden()
        el("#sess-ip").fill("none")
        el("#load-sessions").click()
        expect(el("#sessions")).to_contain_text("无会话")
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
        el("#creds button[data-key=test]").click()
        expect(el("#pw-test")).to_have_text("placeholder")
        el('[data-tab="overview"]').click()
        expect(el("#pw-test")).to_have_text("********")
        remaining = {
            "minecraft": "#mc-cards .card", "decoys": "#decoys table", "analysis": "#campaigns table",
            "graph": "#process table", "samples": "#samples table", "personas": "#personas .panel",
            "simulators": "#simulators table", "ports": "#port-results table",
            "real": "#real-status", "monitor": "#monitor .cards", "ai": "#llmunknown table",
            "integrity": "#integrity table", "settings": "#dyn-profiles table", "evidence": "#status details",
        }
        assert set(el("nav button").evaluate_all("nodes=>nodes.map(b=>b.dataset.tab)")) == (
            remaining.keys() | {"overview", "sessions", "events", "creds"})
        for tab, selector in remaining.items():
            el(f'[data-tab="{tab}"]').click()
            expect(el(selector).first).to_be_visible()
            if tab == "analysis":
                # This isolated Core deliberately has no analyzer. Retrying the
                # page after the 503 must not replay the failed POST.
                expect(el("#crossinstance")).not_to_be_empty()
                el("#run-analyze").click()
                expect(el("#console-error")).to_be_visible()
                assert len(errors) <= 1 and all("503" in e and "Failed to load resource" in e for e in errors), errors
                errors.clear()
                with page.expect_response("**/api/cross-instance"):
                    el("#retry-tab").click()
                assert writes.count(url + "api/analyze") == 1
            if tab == "real":
                expect(el(selector)).to_contain_text("已更新")
            if tab == "settings":
                expect(el("#auth-status")).to_contain_text("当前成功率")
            expect(el("#console-error")).to_be_hidden()
        el("#rep-campaign").fill("cmp_local")
        with page.expect_response("**/api/report") as generated:
            el("#make-report").click()
        assert generated.value.ok
        name = generated.value.json()["name"]
        expect(el("#reports")).to_contain_text(name)
        with page.expect_download() as download:
            el(f'#reports a[href$="{name}"]').click()
        assert download.value.suggested_filename == name
        with zipfile.ZipFile(download.value.path()) as archive:
            assert archive.testzip() is None and "manifest.sig" in archive.namelist()
        el('[data-tab="integrity"]').click()
        with page.expect_event("dialog"):
            el(f'#integrity button[data-key="{name}"]').click()
        assert dialogs[-1] == "签名有效 (Ed25519)", dialogs[-1]
        el("#logout").click()
        expect(el("#console-token")).to_be_visible()
        assert not errors, errors
    except Exception:
        print("Browser diagnostics", page.title(), errors,
              el("section:visible").evaluate_all("nodes=>nodes.map(n=>n.id)"), flush=True)
        raise
    finally:
        page.close()


def main(core):
    core.dynbackends = DynamicBackends(core)
    core.creds.reveal = lambda *a, **kw: {"password": "placeholder"}
    now = time.time()
    with closing(sqlite3.connect(core.paths.db)) as db:
        db.execute("""INSERT INTO sessions(session_id,started,campaign_id,source_ip,dest_port,service_id)
                      VALUES('local',?,'cmp_local','127.0.0.1',80,'http')""", (now,))
        db.execute("INSERT INTO credentials(credential_id,password_hmac) VALUES('test','fixture')")
        db.executemany("""INSERT INTO events(event_id,ts,session_id,event_type,data)
                          VALUES(?,?,'local','GUARD','{"label":"<b>fixture</b>"}')""",
                       [(str(i), now - (1 if i == 0 else 7200)) for i in range(103)])
        db.commit()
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
        core = Core(_test_settings(tmp))
        try:
            main(core)
        finally:
            core.shutdown()
