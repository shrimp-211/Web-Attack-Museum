"""Offline resource guard regressions. Only fake streams, loopback and temporary files."""
from __future__ import annotations

import asyncio
from http.client import HTTPConnection
import json
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from test_mc_activity_local import stream
from hp import bus, guards, report, signing, web
from hp.shell import VirtualShell
from hp.dispatcher import UDPDispatcher
from hp.persona import VFS
from hp.session import SessionManager
from hp.sim import ftp, http, mail
from hp.util import canonical, sha256_hex
from scripts import pcap_guard


class Streams(unittest.IsolatedAsyncioTestCase):
    async def test_http_rejects_bad_lengths(self):
        for headers, code in (
            (b"Content-Length: 9\r\n", 413),
            (b"Content-Length: 4\r\n", 400),
            (b"Content-Length: -1\r\n", 400),
            (b"Content-Length: 0\r\nContent-Length: 0\r\n", 400),
            (b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n9\r\n", 413),
            (b"Transfer-Encoding: chunked\r\n\r\n2\r\nabXX", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n0\r\nXX", 400),
        ):
            with self.subTest(headers=headers):
                ctx = stream(80, b"POST / HTTP/1.1\r\nHost: localhost\r\n"+headers+b"\r\n")
                ctx.limits = {"max_http_body": 8}
                await asyncio.wait_for(http.http_handler(ctx), 1)
                self.assertTrue(ctx.writer.buf.startswith(f"HTTP/1.1 {code} ".encode()), ctx.writer.buf[:80])
                self.assertFalse(getattr(ctx, "body_slot", False))
        self.assertEqual(guards.http_limit({"max_http_body": 0}), 1024**2)
        self.assertEqual(guards.http_limit({"max_http_body": 2**30}), 4*1024**2)

    async def test_chunk_success_and_capacity_recovery(self):
        req = b"POST / HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        with patch.object(http, "_BODY_SLOTS", threading.BoundedSemaphore(1)):
            one, two = stream(80, req), stream(80, req)
            self.assertEqual((await http._read_request(one))["body"], b"abc")
            await http.http_handler(two)
            self.assertTrue(two.writer.buf.startswith(b"HTTP/1.1 503 "))
            http._release_body(one)
            three = stream(80, req)
            self.assertEqual((await http._read_request(three))["body"], b"abc")
            http._release_body(three)

    async def test_mail_incomplete_and_lines(self):
        for content in (b"DATA\r\n", b"DATA\r\nhello\r\n\r\npartial"):
            ctx = stream(25, content)
            with patch.object(mail, "_store_mail") as store:
                await asyncio.wait_for(mail.smtp_handler(ctx), 1)
                store.assert_not_called()
        ctx = stream(25, b"012345678901\n")
        self.assertEqual(await ctx.readline(limit=5), b"")
        self.assertTrue(ctx.closed)
        ctx = stream(25, b"")
        self.assertEqual(await ctx.read_exact(2**32), b"")
        self.assertTrue(ctx.closed)

    async def test_ftp_old_data_connection_closed(self):
        sess = ftp.FTPSession(stream(21, b""))
        w = Mock()
        sess.pasv_future = asyncio.get_running_loop().create_future()
        sess.pasv_future.set_result((None, w))
        await sess.close_data()
        w.close.assert_called_once()
        self.assertEqual(await sess.wait_data(), (None, None))

    async def test_session_pressure_stops_io(self):
        ctx = stream(80, b"unread")
        ctx.core.bus = SimpleNamespace(pressured=True)
        self.assertEqual(await ctx.peek(1), b"")
        self.assertEqual(await ctx.read(4), b"")
        await ctx.send(b"reply")
        self.assertFalse(ctx.writer.buf)


class Storage(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.events = self.root/"events"
        self.db = self.root/"db"

    def test_queue_bytes_and_count_recover(self):
        b = bus.EventBus(self.db, self.events, limits=dict(queue_items=16, queue_bytes=65536, min_free_bytes=0))
        self.assertTrue(b.submit({"payload": "x"*54000}))
        self.assertTrue(b.pressured)
        self.assertFalse(b.submit({"payload": "x"*16000}))
        b.q.get_nowait()
        self.assertFalse(b.pressured)
        self.assertEqual(b.q.bytes_used, 0)
        for i in range(16):
            self.assertTrue(b.submit({"n": i}))
        self.assertFalse(b.submit({}))
        self.assertEqual(b.dropped, 2)
        self.assertEqual([b.q.get_nowait()["n"] for _ in range(16)], list(range(16)))
        self.assertFalse(b.pressured)

    def test_disk_auto_recovery(self):
        b = bus.EventBus(self.db, self.events)
        with patch("hp.bus.shutil.disk_usage") as usage:
            usage.return_value.free = 1
            self.assertTrue(b.pressured)
            self.assertFalse(b.submit({"kind": "event"}))
            usage.return_value.free = 2**31
            b._check_after = 0
            self.assertFalse(b.pressured)
            self.assertTrue(b.submit({"kind": "event"}))
            self.assertEqual(b.dropped, 1)

    def test_pcap_pause_does_not_delete_history(self):
        prior = self.root/"prior.pcap"
        prior.write_bytes(b"unchanged")
        stop = threading.Event()
        with patch.object(pcap_guard, "enough_space", side_effect=[False, True, False]), \
                patch.object(pcap_guard.subprocess, "Popen") as create:
            self.assertEqual(pcap_guard.run(stop, self.root), 1)
            create.assert_not_called()
            create.return_value.poll.return_value = None
            self.assertEqual(pcap_guard.run(stop, self.root), 1)
            create.return_value.terminate.assert_called_once()
            create.return_value.wait.assert_called_once()
        self.assertEqual(prior.read_bytes(), b"unchanged")

    def test_restart_large_journal_and_query_budget(self):
        for i in range(2):
            b = bus.EventBus(self.db, self.events, limits={"min_free_bytes": 0})
            b.start()
            try:
                b.emit(dict(event_id=str(i), ts=time.time(), data=dict(detail="b"*89000), event_type="PROBE"))
            finally:
                b.stop()
        result = web.verify_chain(SimpleNamespace(events=self.events))
        self.assertTrue(result["valid"])
        self.assertEqual(result["checked"], 2)
        self.assertTrue(web.verify_chain(SimpleNamespace(events=self.events), max_lines=1)["truncated"])
        with self.assertRaises(bus.ReadBudgetExceeded):
            bus.Reader(self.db).q("SELECT zeroblob(9000000) FROM events")
        self.assertEqual(bus.Reader(self.db).one("SELECT COUNT(*) AS n FROM events")["n"], 2)

    def test_verify_local_key_and_member_bytes(self):
        paths = SimpleNamespace(keys=self.root, reports=self.root)
        name = "evidence-test.zip"
        manifest = {"sample.txt": sha256_hex(b"original")}
        key, pub = signing.ensure_keys(paths)
        for data, valid in ((b"original", True), (b"changed", False)):
            with zipfile.ZipFile(self.root/name, "w") as archive:
                archive.writestr("manifest.json", json.dumps(manifest))
                archive.writestr("manifest.sig", key.sign(canonical(manifest)))
                archive.writestr("public_key.pem", pub)
                archive.writestr("sample.txt", data)
            self.assertEqual(web.verify_report(paths, name)["valid"], valid)
        self.assertFalse(web.verify_report(paths, "../"+name)["valid"])

    def test_generated_report_and_atomic_failure(self):
        paths = SimpleNamespace(keys=self.root, reports=self.root, pcap=self.root)
        b = bus.EventBus(self.db, self.events, limits={"min_free_bytes": 0})
        b.start()
        b.stop()
        core = SimpleNamespace(paths=paths, reader=bus.Reader(self.db))
        f = report.build_report(core)
        self.assertTrue(web.verify_report(paths, f.name)["valid"])
        with patch.object(zipfile.ZipFile, "writestr", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                report.build_report(core)
        self.assertEqual(list(self.root.glob("*.zip")), [f])
        self.assertFalse(list(self.root.glob(".partial-*")))

    def test_shell_limits(self):
        sh = VirtualShell(SimpleNamespace(fs=VFS(), home_root="/home", hostname="local", shell_mode="bash"))
        self.assertIn("limit", sh.execute("cut -f 1-99999"))
        self.assertIn("limit", sh.execute("echo data"+" | cat"*40))
        self.assertEqual(sh.execute("echo sample | grep sample"), "sample\n")
        self.assertEqual(sh.execute("echo sample | sed s/sample/local/"), "local\n")
        self.assertEqual(sh.execute("echo sample | cut -f 1"), "sample\n")
        sh.fs.write("/test", b"abc")
        self.assertFalse(sh.fs.rename("/test", "/"+"x"*1025))
        self.assertEqual(sh.fs.read("/test"), b"abc")

    def test_virtual_file_quota(self):
        fs = VFS()
        for i in range(4):
            fs.write(f"/f{i}", b"v"*(1024**2))
        with self.assertRaises(ValueError):
            fs.write("/overflow", b"x")
        fs.write("/f0", b"")
        fs.write("/ok", b"x")
        with self.assertRaises(ValueError):
            fs.write("/too-large", b"v"*(1024**2+1))
        with self.assertRaises(ValueError):
            fs.add_dir("/nested"*33)


class Admission(unittest.TestCase):
    def test_limits_and_cleanup(self):
        core = SimpleNamespace(settings=SimpleNamespace(limits=dict(rate_keys=128, session_events=16)),
                               bus=Mock(pressured=False))
        persona = SimpleNamespace(id="local", hostname="local")
        core.persona_for = lambda _: persona
        m = SessionManager(core)
        for i in range(300):
            s = m.new_session(f"local-{i}", 1, 2, "tcp", "test", persona)
            if s:
                m.end(s)
        self.assertEqual(len(m.rate), 128)
        self.assertEqual(len(m.port_rate), 128)
        self.assertLessEqual(len(m.reject_stats), 128)
        self.assertFalse(m.active_by_ip)
        with patch("hp.session.now", return_value=time.time()+70):
            m.sweep()
        self.assertFalse(m.rate)
        self.assertFalse(m.port_rate)
        s = m.new_session("local", 1, 3, "tcp", "test", persona)
        for _ in range(20):
            s.emit("PROBE")
        self.assertTrue(s.exhausted)
        m.sweep()
        self.assertTrue(s.closed)
        self.assertEqual(s.activity.end_reason, "resource_limit")
        self.assertFalse(m.active)
        core.bus.pressured = True
        self.assertIsNone(m.new_session("local", 1, 2, "tcp", "test", persona))

    def test_udp_refill(self):
        core = Mock()
        core.settings.limits = {"udp_per_second": 2}
        core.bus.pressured = False
        core.new_session.return_value = None
        d = UDPDispatcher(SimpleNamespace(core=core))
        with patch("hp.dispatcher.time.monotonic", return_value=d.updated) as clock:
            for _ in range(3):
                d._dispatch(b"", "local", 1, "localhost", 2)
            self.assertEqual(d.throttled, 1)
            clock.return_value += 1
            d._dispatch(b"", "local", 1, "localhost", 2)
            self.assertEqual(core.new_session.call_count, 3)


class Console(unittest.TestCase):
    def setUp(self):
        self.core = SimpleNamespace(reader=Mock())
        self.core.reader.q.return_value = []
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.core, "local-test"))
        self.port = server.server_port
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def request(self, method, path, status, headers=None, body=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, status, path)
            return response.headers
        finally:
            conn.close()

    def test_query_login_disabled_by_default(self):
        self.request("GET", "/?token=local-test", 403)
        self.request("POST", "/login", 403, {"Origin": "null"}, "token=local-test")
        self.request("POST", "/login", 403, {"Sec-Fetch-Site": "cross-site"}, "token=local-test")

    def test_cookie_and_cross_site(self):
        headers = self.request("POST", "/login", 302, body="token=local-test")
        cookie = headers["Set-Cookie"]
        self.assertNotIn("local-test", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        auth = {"Cookie": cookie.split(";")[0], "Content-Type": "application/json"}
        self.request("GET", "/api/events", 200, auth)
        self.request("POST", "/api/logout", 403, dict(auth, Origin="https://other.invalid"), "{}")
        self.request("POST", "/api/logout", 415, {"Cookie": auth["Cookie"]}, "{}")
        self.request("POST", "/api/logout", 400, auth, "{")
        self.request("POST", "/api/logout", 400, auth, "[]")
        self.request("POST", "/api/logout", 200, auth, "{}")
        self.request("GET", "/api/events", 401, auth)
        self.request("GET", "/api/events?token=local-test", 401)

    def test_invalid_parameters_and_throttle(self):
        auth = {"X-Token": "local-test"}
        self.request("GET", "/api/events?limit=-1", 400, auth)
        self.request("GET", "/api/events?"+"x=1&"*65, 400, auth)
        self.request("POST", "/api/report", 413, dict(auth, **{"Content-Length": "1000001"}))
        self.request("POST", "/api/report", 400, dict(auth, **{"Content-Type": "application/json"}),
                     '{"campaign":[]}')
        self.request("POST", "/api/analyze", 503, auth)
        self.core.reader.q.assert_not_called()
        for _ in range(30):
            self.request("POST", "/login", 401, body="token=wrong")
        self.request("POST", "/login", 429, body="token=wrong")
        with patch.object(web.time, "monotonic", return_value=time.monotonic()+65):
            self.request("GET", "/api/events", 200, auth)


if __name__ == "__main__":
    unittest.main()
