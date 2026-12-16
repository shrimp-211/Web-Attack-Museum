"""Only loopback, temporary SQLite files and synthetic resource pressure."""
from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/"tests")]
from test_mc_activity_local import stream
from hp import bus, public_stats, web
from hp.dispatcher import UDPDispatcher
from hp.guard_log import GuardLog, REASONS
from hp.session import SessionManager
from hp.sim import http, mc


def by_reason(rows, reason):
    return [row for row in rows if row["reason"] == reason]


class Summaries(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        self.b = bus.EventBus(path/"index", path/"events", limits={
            "queue_items": 16, "min_free_bytes": 0, "guard_interval": 300})
        self.reader = bus.Reader(self.b.db_path)
        self.core = SimpleNamespace(bus=self.b, settings=SimpleNamespace(limits={"per_ip_sessions": 1}),
                                    reader=self.reader)

    def journal(self):
        return [json.loads(line) for path in self.b.events_dir.glob("events-*.jsonl")
                for line in path.read_bytes().splitlines()]

    def test_fixed_keys_concurrent_and_no_payload(self):
        log = GuardLog(interval=0)
        def produce(i):
            for port in range(1000):
                log.record("udp_rate", "udp", port+1)
                log.record("ignore-"+str(i))
                log.record("http_invalid", "secret-"+str(i), 8080)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(produce, range(8)))
        state = log.snapshot()
        self.assertEqual(state["interval"], 1)
        self.assertEqual(state["total"], 16000)
        self.assertEqual(len(state["rows"]), 2)
        self.assertLessEqual(len(state["rows"]), len(REASONS)*3)
        self.assertIsNone(by_reason(state["rows"], "udp_rate")[0]["port"])
        self.assertNotIn("secret", json.dumps(state))
        self.assertEqual(GuardLog(interval=301).interval, 300)

    def test_full_queue_bypass_and_privacy(self):
        b = self.b
        for _ in range(16):
            b.audit("local", "noop")
        for event_type in ["MC_ACTIVITY", "MC_ACTIVITY", "AUTH", "SECRET"]:
            b.emit(dict(event_id="test", ts=time.time(), event_type=event_type, protocol="tcp",
                        source_ip="192.0.2.71", dest_port=25565, data={"token": "SECRET"}))
        self.assertEqual((b.q.qsize(), b.dropped), (16, 4))
        row = b.guards.snapshot()["rows"][0]
        self.assertEqual(row["types"], {"MC_ACTIVITY": 2, "AUTH": 1, "OTHER": 1})
        row["types"]["AUTH"] = 999
        b.start()
        b.stop()
        events = self.reader.q("SELECT * FROM events")
        self.assertEqual(len(events), 1)
        item = events[0]
        self.assertEqual((item["event_type"], item["origin"]), ("GUARD", "SYSTEM"))
        d = json.loads(item["data"])
        self.assertEqual((d["reason"], d["count"], d["types"]["AUTH"]), ("queue_full", 4, 1))
        self.assertLessEqual(d["first_ts"], d["last_ts"])
        self.assertEqual(item["dest_port"], 25565)
        self.assertEqual(b.guards.snapshot()["pending"], 0)
        raw = json.dumps(self.journal())
        self.assertNotIn("SECRET", raw)
        self.assertNotIn("192.0.2.71", raw)
        self.assertTrue(web.verify_chain(SimpleNamespace(events=b.events_dir))["valid"])
        self.assertTrue(all(sum(w["types"]) == 0 for w in public_stats.snapshot(b.db_path)["windows"]))

    def test_disk_recovery_without_fresh_events(self):
        b = self.b
        b.reserve = 500
        log = io.StringIO()
        with patch("hp.bus.shutil.disk_usage") as usage, redirect_stderr(log):
            usage.return_value.free = 1
            b.start()
            try:
                self.assertFalse(b.submit({"kind": "audit", "row": {"detail": "PRIVATE"}}))
                self.assertTrue(b.pressured)
                self.assertFalse(self.reader.q("SELECT * FROM events"))
                self.assertIn("storage_low", {r["reason"] for r in b.guards.snapshot()["rows"]})
                deadline = time.monotonic()+3
                while not log.getvalue() and time.monotonic() < deadline:
                    time.sleep(.02)
                usage.return_value.free = 1000
                b._check_after = 0
                while b.guards.snapshot()["pending"] and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertFalse(b.guards.snapshot()["pending"])
                self.assertFalse(b.pressured)
                self.assertNotIn("PRIVATE", log.getvalue())
                self.assertEqual(len(log.getvalue().splitlines()), 1)
            finally:
                b.stop()
        self.assertEqual({e["event"]["data"]["reason"] for e in self.journal()},
                         {"storage_low", "storage_pause", "storage_recovered"})

    def test_commit_retry_no_repeated_journal(self):
        b = self.b
        with sqlite3.connect(b.db_path) as db, redirect_stderr(io.StringIO()):
            db.executescript(bus.SCHEMA)
            self.addCleanup(db.close)
            b.guards.record("http_invalid", "tcp", 80, 1000)
            wrapper = Mock(wraps=db)
            wrapper.commit.side_effect = sqlite3.OperationalError("unavailable")
            b._flush_guards(wrapper, force=True)
            self.addCleanup(b._journal.close)
            self.assertEqual(b.failures, 1)
            self.assertEqual(b.written, 0)
            b.guards.record("http_invalid", "tcp", 80, 2)
            self.assertEqual(b.guards.snapshot()["pending"], 1002)
            b._pause_until = 0
            b._flush_guards(db, force=True)
            self.assertEqual(b.written, 2)
            self.assertEqual(b.guards.snapshot()["pending"], 0)
        self.assertEqual(len(self.journal()), 2)
        self.assertEqual([json.loads(r["data"])["count"] for r in self.reader.q(
            "SELECT data FROM events ORDER BY rowid")], [1000, 2])
        self.assertTrue(web.verify_chain(SimpleNamespace(events=b.events_dir))["valid"])

    def test_bounded_fallback_on_shutdown(self):
        b = self.b
        b.low_disk = True
        log = io.StringIO()
        with redirect_stderr(log):
            for _ in range(1000):
                b.guards.record("admission", "udp", 19132)
                b._flush_guards(None)
            b._flush_guards(None, force=True)
        lines = log.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[-1])["guard_pending"]["admission/udp"], 1000)

    def test_session_and_packet_limits(self):
        core = self.core
        m = SessionManager(core)
        args = ("192.0.2.1", 1, 25565, "tcp", "minecraft", SimpleNamespace(id="local", hostname="local"))
        session = m.new_session(*args)
        self.assertIsNone(m.new_session(*args))
        session.add_bytes(inb=session.byte_limit)
        m.end(session)
        udp = UDPDispatcher(SimpleNamespace(core=core))
        udp.tokens = 0
        with patch("hp.dispatcher.time.monotonic", return_value=udp.updated):
            udp._dispatch(b"PRIVATE", "192.0.2.1", 10, "local", 19132)
        rows = core.bus.guards.snapshot()["rows"]
        self.assertEqual({r["reason"] for r in rows}, {"peer_limit", "session_bytes", "udp_rate"})
        self.assertNotIn("192.0.2.1", json.dumps(rows))

    def test_timer_flush_and_continued_counting(self):
        b = self.b
        b.guards = GuardLog(interval=1)
        b.start()
        try:
            b.guards.record("udp_rate", "udp", 19132, 4)
            deadline = time.monotonic()+4
            while b.guards.snapshot()["pending"] and time.monotonic() < deadline:
                time.sleep(.03)
            self.assertEqual(b.guards.snapshot()["pending"], 0)
            self.assertEqual(len(self.reader.q("SELECT event_id FROM events")), 1)
            b.guards.record("udp_rate", "udp", 19132, 2)
        finally:
            b.stop()
        self.assertEqual([r["event"]["data"]["count"] for r in self.journal()], [4, 2])

    def test_protocol_hooks(self):
        async def check():
            ctx = stream(25565, bytes(1))
            ctx.core.bus = self.b
            await mc.minecraft_handler(ctx)
            ctx = stream(80, b"POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 12\r\n\r\n")
            ctx.core.bus = self.b
            ctx.limits = {"max_http_body": 8}
            await http.http_handler(ctx)
        asyncio.run(check())
        rows = self.b.guards.snapshot()["rows"]
        self.assertEqual({r["reason"] for r in rows}, {"mc_invalid", "http_size"})

    def test_admin_only_and_filter(self):
        self.core.settings = {}
        b = self.b
        b.guards.record("admission", "tcp", 443)
        b.start()
        b.stop()
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.core, "test-key"))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()

        def get(path, code, token):
            c = HTTPConnection(*server.server_address, timeout=3)
            try:
                c.request("GET", path, headers={"X-Token": token})
                r = c.getresponse()
                self.assertEqual(r.status, code)
                return json.loads(r.read())
            finally:
                c.close()
        self.assertNotIn("rows", get("/api/guards", 401, "PRIVATE"))
        state = get("/api/guards", 200, "test-key")
        self.assertEqual(state["rows"][0]["reason"], "console_auth")
        self.assertNotIn("PRIVATE", json.dumps(state))
        self.assertEqual(len(get("/api/events?type=GUARD&origin=SYSTEM", 200, "test-key")["events"]), 1)


if __name__ == "__main__":
    unittest.main()
