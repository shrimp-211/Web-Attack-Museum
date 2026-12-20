"""Failure and lifecycle checks with disposable state and loopback sockets."""
import asyncio
import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hp import bus, graph, metrics, web
from hp.__main__ import _test_settings, run
from hp.analyzer import Analyzer
from hp.core import Core


def event(key, ts=None):
    return {"event_id": str(key), "ts": ts if ts is not None else time.time(),
            "event_type": "PROBE", "data": {}}


class Storage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.writer = bus.EventBus(self.root / "state #1.db", self.root / "events",
                                   limits={"min_free_bytes": 0, "guard_interval": 300})
        self.addCleanup(self.writer.stop)
        self.reader = bus.Reader(self.writer.db_path)

    def rows(self):
        return self.reader.q("SELECT event_id FROM events WHERE event_type='PROBE' ORDER BY rowid")

    def test_bad_row_does_not_discard_neighbors(self):
        b = self.writer
        b.emit(event(1))
        b.audit("local", "test")
        b.audit("local", "malformed", detail=["invalid"])
        b.submit({"kind": "audit", "row": {}})
        b.emit(dict(event(2), dest_port=2**65))
        b.emit(dict(event(3), data={"bad": object()}))
        b.emit(event(4))
        with self.assertLogs("hp.bus", "WARNING"):
            b.start()
            b.stop()
        self.assertEqual([r["event_id"] for r in self.rows()], ["1", "4"])
        self.assertEqual(b.dropped, 4)
        self.assertEqual(self.reader.one("SELECT COUNT(*) n FROM audit")["n"], 1)
        self.assertTrue(web.verify_chain(SimpleNamespace(events=b.events_dir))["valid"])
        guard = self.reader.one("SELECT data FROM events WHERE event_type='GUARD'")
        self.assertEqual(json.loads(guard["data"])["count"], 4)

    def test_purge_cannot_commit_other_work(self):
        b = self.writer
        b.emit(event(1, 1))
        b.start()
        b.stop()
        b.start()
        # Simulate a partially applied writer batch while the queue is idle.
        b._db.execute("INSERT INTO audit(ts,action) VALUES(1,'pending')")
        try:
            with self.assertRaises(sqlite3.OperationalError):
                b.purge(1)
            self.assertTrue(b._db.in_transaction)
            self.assertFalse(self.reader.q("SELECT * FROM audit"))
        finally:
            b._db.rollback()
        b.purge(0)
        self.assertEqual(len(self.rows()), 1)
        b.purge(1)
        self.assertFalse(self.rows())
        self.assertFalse(self.reader.q("SELECT * FROM audit"))

    def test_partial_tail_preserved_and_late_event_chained(self):
        b = self.writer
        b.emit(dict(event(1), data={"note": "a"*80000}))
        b.start()
        b.stop()
        path = next(b.events_dir.glob("events-*.jsonl"))
        original = path.read_bytes()
        with path.open("ab") as out:
            out.write(b'{"partial":')
        b.q.capacity = 65536
        b.start()
        b.emit(event(2, time.time()-86400))
        b.stop()
        self.assertTrue(path.read_bytes().startswith(original+b'{"partial":\n'))
        last = json.loads(path.read_bytes().splitlines()[-1])
        self.assertEqual(last["prev_hash"], json.loads(original)["hash"])
        self.assertEqual(last["event"]["event_id"], "2")
        self.assertFalse(web.verify_chain(SimpleNamespace(events=b.events_dir))["valid"])

    def test_failed_writer_start_releases_resources(self):
        b = self.writer
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("no threads")), \
                self.assertRaisesRegex(RuntimeError, "no threads"):
            b.start()
        b.stop()
        self.assertIsNone(b._db)
        self.assertIsNone(b._journal)
        b.start()
        b.emit(event(1))
        b.stop()
        self.assertEqual(self.rows(), [{"event_id": "1"}])

    def test_graph_keeps_known_fields_when_legacy_values_are_missing(self):
        b = self.writer
        b.start()
        with closing(sqlite3.connect(b.db_path)) as db:
            db.execute("""INSERT INTO sessions(session_id,campaign_id,service_id,started)
                          VALUES('a','cmp','http',1),('b','cmp',NULL,2)""")
            db.executemany("""INSERT INTO events(event_id,session_id,campaign_id,event_type,data)
                              VALUES(?,'a','cmp','FILE',?)""",
                           [('1', '[]'), ('2', '{"path": ["bad"]}'), ('3', '{"path": "/ok"}')])
            db.commit()
        summary = graph.campaign_graph(self.reader, "cmp")["summary"]
        self.assertEqual(summary["services"], ["http"])
        diff = graph.behavior_diff(self.reader, "cmp")
        self.assertEqual(diff["services"]["removed"], ["http"])
        self.assertEqual(diff["files"]["removed"], ["/ok"])

    def test_stop_during_admission_and_restart(self):
        b = self.writer
        b.start()
        first = b._thread
        b.start()
        self.assertIs(first, b._thread)
        waiting, resume = threading.Event(), threading.Event()
        offer = b.q.offer

        def delayed(*args):
            waiting.set()
            resume.wait(3)
            return offer(*args)

        with patch.object(b.q, "offer", delayed), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(b.submit, {"kind": "event", "event": event(1)})
            self.assertTrue(waiting.wait(2))
            b.stop()
            resume.set()
            self.assertFalse(pending.result(timeout=2))
        self.assertTrue(b.q.empty())
        b.start()
        b.emit(event(2))
        b.stop()
        self.assertEqual(self.rows(), [{"event_id": "2"}])

    def test_analyzer_skips_bad_legacy_json_and_deduplicates(self):
        b = self.writer
        b.start()
        with closing(sqlite3.connect(b.db_path)) as db:
            db.executemany("INSERT INTO events(event_id,ts,event_type,data) VALUES(?,?,?,?)",
                [(str(i), time.time(), kind, "malformed") for i, kind in
                 enumerate(("AUTH", "DECEPTION", "PROBE"))])
            db.execute("""INSERT INTO events(event_id,ts,event_type,data)
                          VALUES('good',?,'DECEPTION','{"kind":"decoy_file"}')""", (time.time(),))
            db.execute("INSERT INTO uploads(upload_id,created,meta) VALUES('local',?,?)",
                       (time.time(), '{"analysis":[1]}'))
            db.commit()
        analyzer = Analyzer(SimpleNamespace(reader=self.reader, bus=b, settings={}))
        with patch.object(analyzer, "_exists", return_value=False), patch("hp.analyzer.now", return_value=time.time()):
            analyzer.run_once()
            analyzer.run_once()
        b.stop()
        self.assertEqual(self.reader.q("SELECT rule FROM findings ORDER BY rule"),
                         [{"rule": "decoy_file_access"}, {"rule": "file_upload"}])

    def test_shutdown_runs_even_if_startup_fails(self):
        core = Core(_test_settings(self.root))
        core.web = Mock()
        core.web.stop.side_effect = RuntimeError("test")
        with patch("hp.dispatcher.Dispatcher.start_test_listener", side_effect=OSError("busy")), \
                self.assertLogs("hp.core", "ERROR"), self.assertRaisesRegex(OSError, "busy"):
            asyncio.run(run(core, 80))
        self.assertIsNone(core.bus._db)
        self.assertIsNone(core.bus._thread)
        core.shutdown()
        core.web.stop.assert_called_once()


class Runtime(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "uses POSIX signals")
    def test_cli_loopback_and_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "production"
            env = dict(os.environ, HP_HOME=str(config), HP_DATA=str(config), HP_PCAP_DIR=str(config))
            invalid = subprocess.run([sys.executable, "-m", "hp", "--test-port", "0"], cwd=ROOT,
                                     env=env, capture_output=True, timeout=10)
            self.assertEqual(invalid.returncode, 2)
            log = Path(tmp) / "console.log"
            with log.open("wb") as out:
                process = subprocess.Popen([sys.executable, "-m", "hp", "--test-port", "80"],
                                           cwd=ROOT, env=env, stdout=out, stderr=out)
                try:
                    deadline = time.monotonic()+10
                    while True:
                        match = re.search(rb"test listener on 127\.0\.0\.1:(\d+)", log.read_bytes())
                        if match:
                            break
                        if process.poll() is not None or time.monotonic() > deadline:
                            self.fail(log.read_text())
                        time.sleep(.05)
                    port = int(match[1])
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as idle:
                        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                            conn.request("GET", "/", headers={"Connection": "close"})
                            self.assertEqual(conn.getresponse().status, 200)
                        process.send_signal(signal.SIGTERM)
                        self.assertEqual(process.wait(timeout=10), 0, log.read_text())
                        self.assertEqual(idle.recv(1), b"")
                    self.assertFalse(config.exists())
                    self.assertNotIn("Traceback", log.read_text())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()

    def test_metrics_error_recovery_and_shutdown(self):
        server = metrics.MetricsServer(SimpleNamespace(settings={"metrics_port": 0}))
        def fetch():
            with closing(HTTPConnection(*server.httpd.server_address, timeout=3)) as conn:
                conn.request("GET", "/metrics")
                response = conn.getresponse()
                return response.status, response.read()

        with patch.dict(os.environ, HP_METRICS_BRIDGE=""), patch.object(server, "_docker_loop"), \
                patch.object(server, "render", side_effect=[OSError("test"), "hp_test 1\n"]) as render:
            server.start()
            try:
                deadline = time.monotonic()+3
                while server.httpd is None and time.monotonic() < deadline:
                    time.sleep(.01)
                with self.assertLogs("hp.metrics", "ERROR"):
                    self.assertEqual(fetch()[0], 503)
                self.assertEqual(fetch()[0], 503)
                server._refresh_after = 0
                self.assertEqual(fetch(), (200, b"hp_test 1\n"))
                self.assertEqual(render.call_count, 2)
            finally:
                server.stop()
        self.assertFalse(server.is_alive())
        self.assertEqual(server.httpd.fileno(), -1)

    def test_metrics_stop_before_start(self):
        server = metrics.MetricsServer(SimpleNamespace(settings={"metrics_port": 0}))
        server.stop()
        server.start()
        server.join(timeout=2)
        self.assertFalse(server.is_alive())
        self.assertIsNone(server.httpd)


if __name__ == "__main__":
    unittest.main()
