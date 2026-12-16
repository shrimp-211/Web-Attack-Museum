"""Console and monitoring regression tests. Only synthetic data and loopback HTTP."""
import base64
import hashlib
import json
import os
import sqlite3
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
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp import bus, metrics, web


class Console(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "events #1.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(bus.SCHEMA)
        self.reader = bus.Reader(self.path)
        self.core = SimpleNamespace(reader=self.reader, personas=[], settings={})
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.core, "local"))
        self.addr = server.server_address
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()

    def get(self, path, status=200, login=True):
        with closing(HTTPConnection(*self.addr, timeout=4)) as conn:
            conn.request("GET", path, headers={"X-Token": "local"} if login else {})
            r = conn.getresponse()
            body = r.read()
            self.assertEqual(r.status, status, body[:80])
            if r.headers["Content-Type"] == "application/zip":
                self.assertEqual(int(r.headers["Content-Length"]), len(body))
                return body
            if path == "/":
                return body.decode(), r.headers["Content-Security-Policy"]
            return json.loads(body)

    def test_script_policy(self):
        login, policy = self.get("/", login=False)
        self.assertNotIn("<script>", login)
        self.assertIn("script-src 'none'", policy)
        page, policy = self.get("/")
        script = page.split("<script>")[1].split("</script>")[0]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}';", policy)
        self.assertIn("script-src-attr 'none'", policy)
        self.assertIn("form-action 'self'", policy)
        self.assertNotRegex(page, r"\son\w+\s*=")
        self.assertNotIn("__STYLE__", page)

    def test_ambiguous_headers(self):
        for header in ("X-Token", "Origin", "Authorization", "Sec-Fetch-Site", "Content-Type"):
            with self.subTest(header=header), closing(HTTPConnection(*self.addr, timeout=4)) as conn:
                conn.putrequest("GET", "/api/events")
                conn.putheader(header, "local")
                conn.putheader(header, "other")
                conn.endheaders()
                self.assertEqual(conn.getresponse().status, 400)

    def test_cursor_and_time_window(self):
        self.get("/api/events", 401, login=False)
        self.assertEqual(self.get("/api/events"), {"events": [], "next": None, "snapshot": None})
        now = 1750000000
        insert = """INSERT INTO events(event_id,ts,source_ip,dest_port,event_type,origin,service_id,data)
                    VALUES(?,?,'local',443,'GUARD','SYSTEM','guard',?)"""
        self.db.executemany(insert, [
            ("old", now - 3601, ""), ("edge", now - 3600, ""), ("a", now - .1, ""),
            ("b", now - .1, ""), ("c", now - .1, "x"*5000), ("future", now, "")])
        self.db.commit()
        path = "/api/events?limit=2&hours=1&type=GUARD&origin=SYSTEM&ip=local&port=443&service=guard"
        with patch("hp.console_events.time.time_ns", return_value=now * 10**9):
            first = self.get(path)
        self.assertEqual([e["event_id"] for e in first["events"]], ["c", "b"])
        self.assertNotIn("last_id", first["events"][0])
        self.assertEqual(len(first["events"][0]["data"]), 4096)
        self.assertEqual(first["events"][0]["truncated"], 1)
        # Both newer and backdated insertions must stay out of the current view.
        self.db.executemany(insert, [("new", now - .05, ""), ("late", now - 3, "")])
        self.db.commit()
        query = path + "&" + urlencode({"snapshot": first["snapshot"]})
        self.assertEqual(self.get(query), first)
        self.db.execute("DELETE FROM events WHERE event_id='b'")
        self.db.commit()
        second = self.get(query + "&" + urlencode({"before": first["next"]}))
        self.assertEqual([e["event_id"] for e in second["events"]], ["a", "edge"])
        self.assertIsNone(second["next"])
        self.assertEqual(first["snapshot"], second["snapshot"])
        self.assertFalse(self.get("/api/events?port=80")["events"])
        self.assertEqual(len(self.get("/api/events")["events"]), 7)

    def test_bad_filters_short_circuit(self):
        with patch.object(self.reader, "q") as query:
            for params in ("before=nan:5", "before=123:0", "before=1:9223372036854775808",
                           "snapshot=123", "snapshot=0:5", "hours=721", "hours=0", "port=-1",
                           "port=65536", "port=1&port=2", "type=" + "a"*257):
                self.get("/api/events?" + params, 400)
            query.assert_not_called()

    def test_report_policy_and_replacement(self):
        directory = self.path.parent
        self.core.paths = SimpleNamespace(reports=directory)
        archive = directory / "evidence-test.zip"
        archive.write_bytes(b"fixture")
        (directory / "evidence-folder.zip").mkdir()
        (directory / "evidence-invalid name.zip").write_bytes(b"invalid")
        if os.name == "posix":
            (directory / "evidence-link.zip").symlink_to(archive)
            self.get("/api/download?name=evidence-link.zip", 404)
        listing = self.get("/api/reports")["reports"]
        self.assertEqual([row["name"] for row in listing], [archive.name])
        url = "/api/download?name=" + archive.name
        self.assertEqual(self.get(url), b"fixture")
        self.get("/api/download?name=../other.zip", 400)
        self.get("/api/download?name=evidence-folder.zip", 404)
        other = directory / "replacement.zip"
        other.write_bytes(b"replacement")
        real_open = os.open

        def replace_then_open(filename, flags):
            other.replace(archive)
            return real_open(filename, flags)

        with patch("hp.console_reports.os.open", side_effect=replace_then_open):
            self.get(url, 404)

    def test_read_only_and_migration(self):
        with closing(self.reader.conn()) as db:
            self.assertEqual(db.execute("PRAGMA trusted_schema").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM events")
        self.db.executescript("""
            INSERT INTO events(event_id,ts) VALUES('keep',1);
            DROP INDEX idx_events_type_ts;
            CREATE INDEX idx_events_type ON events(event_type);
        """)
        self.db.executescript(bus.SCHEMA)
        self.db.executescript(bus.SCHEMA)
        indexes = {r[1] for r in self.db.execute("PRAGMA index_list(events)")}
        self.assertIn("idx_events_type_ts", indexes)
        self.assertNotIn("idx_events_type", indexes)
        self.assertEqual(self.reader.one("SELECT event_id FROM events"), {"event_id": "keep"})

    def test_dashboard_coalesces_and_refreshes(self):
        now = time.time()
        self.db.executemany("INSERT INTO events(event_id,ts) VALUES(?,?)",
                            [("a", now-30), ("b", now-4000), ("c", now-90000)])
        self.db.commit()
        with patch.object(self.reader, "overview", wraps=self.reader.overview) as overview:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(self.get, ["/api/overview"] * 4))
            overview.assert_called_once()
            self.assertTrue(all(item == results[0] for item in results))
            data = results[0]
            self.assertEqual(data["events_total"], 3)
            self.assertEqual(data["events_24h"], 2)
            self.assertEqual(data["series"], self.get("/api/series")["series"])
            self.assertEqual(sum(row["n"] for row in data["series"]), data["events_24h"])
            with patch.object(web.time, "monotonic", return_value=time.monotonic()+6):
                self.get("/api/overview")
            self.assertEqual(overview.call_count, 2)

    def test_metrics_labels_results_and_failure(self):
        self.db.executemany("""INSERT INTO events(event_id,ts,origin,event_type,service_id,data)
                               VALUES(?,1,'REAL','AUTH',?,?)""", [
            (str(i), 'a"b\\c\nsecond', value) for i, value in enumerate((
                '{"success":true}', '{"success":"1"}', '{"success":false}',
                '{"success":"other"}', '{}', 'malformed'))])
        self.db.commit()
        core = self.core
        core.bus = bus.EventBus(self.path, self.path.parent)
        core.sessions = Mock()
        core.sessions.counts.return_value = {}
        core.started_at, core.dispatcher = time.time(), None
        core.llm_unknown = core.synwatch = None
        server = metrics.MetricsServer(core)
        with patch("hp.metrics.socket.create_connection", side_effect=OSError), \
                patch.object(self.reader, "overview") as overview:
            output = server.render()
            overview.assert_not_called()
            self.assertIn("hp_metrics_db_up 1\n", output)
            self.assertIn("hp_events_total 6\n", output)
            self.assertNotIn("malformed", output)
            self.assertEqual(output.count("hp_real_auth_total"), 3)
            for result, n in (("success", 2), ("failure", 1), ("attempt", 3)):
                self.assertIn(r'hp_real_auth_total{service="a\"b\\c\nsecond",result="' +
                              result + '"} ' + str(n) + "\n", output)
            with patch.object(self.reader, "metrics", side_effect=sqlite3.OperationalError):
                failed = server.render()
            self.assertIn("hp_metrics_db_up 0\n", failed)
            self.assertNotIn("hp_events_total ", failed)
            self.assertIn("hp_sessions_active ", failed)


if __name__ == "__main__":
    unittest.main()
