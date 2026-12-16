"""Verify publication boundaries with synthetic records and optionally nginx."""
import http.client
import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hp import bus, public_stats


class PublicTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.path = self.tmp / "private.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(bus.SCHEMA)
        self.end = 490000 * 3600

    def test_export(self):
        rows = [(-720, "brute_force", "high"), (-168, "connection_flood", "medium"),
                (-24, "port_scan", "critical"), (-1, "decoy_file_access", "high"),
                (-1, "malicious_sample_upload", "medium"), (-1, "file_upload", "medium"),
                (-1, "unknown-secret", "high"), (-2, "port_scan", "info"),
                (0, "brute_force", "critical")]
        for i, (offset, rule, severity) in enumerate(rows):
            self.db.execute("INSERT INTO findings(finding_id,created,rule,severity,source_ip,detail)"
                            " VALUES (?,?,?,?,?,?)", (str(i), self.end+offset*3600, rule, severity,
                                                      "192.0.2.7", "<script>secret</script>"))
        self.db.commit()
        obj = public_stats.snapshot(self.path, self.end+900)
        self.assertEqual(obj["end"], self.end)
        self.assertEqual(public_stats.snapshot(self.path,self.end+899)["end"], self.end-3600)
        self.assertEqual([sum(w["types"]) for w in obj["windows"]], [4,5,6])
        day = obj["windows"][0]
        self.assertEqual(day["sources"], 1)
        self.assertEqual(day["series"][0], [1,1])
        self.assertEqual(day["series"][-1], [3,1])
        self.assertEqual(day["types"], [1,0,0,2,1,0])
        self.assertEqual(day["levels"], [2,1,1])
        self.assertEqual(day["hourly"][(self.end//3600+7)%24], 3)
        for marker in ("192.0.2", "script", "secret", "port_scan", "finding_id"):
            self.assertNotIn(marker, json.dumps(obj))

    def test_empty_and_failure(self):
        public_stats.publish(self.path, self.tmp)
        path = self.tmp/"stats.json"
        before = path.read_bytes()
        for w in json.loads(before)["windows"]:
            self.assertEqual(sum(w["types"]), 0)
        with self.assertRaises(sqlite3.Error):
            public_stats.publish(self.tmp/"missing",self.tmp)
        self.assertEqual(path.read_bytes(),before)
        self.assertFalse((self.tmp/"missing").exists())

    @unittest.skipUnless(shutil.which("nginx"), "requires nginx in PATH")
    def test_static_listener(self):
        public_stats.publish(self.path, self.tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port = sock.getsockname()[1]
        conf = (ROOT/"visitor/nginx.conf").read_text().replace("/opt/honeypot",str(ROOT))
        conf = conf.replace("/var/lib/hp-public",str(self.tmp)).replace(":18092;", f":{port};")
        (self.tmp/"logs").mkdir()
        (self.tmp/"test.conf").write_text("daemon off; master_process off; events {} http {"+conf+"}")
        proc = subprocess.Popen(["nginx","-p",str(self.tmp),"-c","test.conf"])
        try:
            for i in range(80):
                try:
                    socket.create_connection(("127.0.0.1",port),timeout=.25).close()
                    break
                except OSError:
                    time.sleep(.025)
            def check(method,path,status):
                conn = http.client.HTTPConnection("127.0.0.1",port,timeout=3)
                try:
                    conn.request(method,path)
                    res = conn.getresponse()
                    body = res.read()
                    self.assertEqual(res.status,status,path)
                    self.assertIn("default-src 'none'",res.headers["Content-Security-Policy"])
                    self.assertEqual(res.headers["X-Frame-Options"],"DENY")
                    if path=="/" and status==200:
                        self.assertIn("text/html",res.headers['Content-Type'])
                    if path=="/stats.json" and method=="GET":
                        self.assertEqual(body,(self.tmp/"stats.json").read_bytes())
                finally:
                    conn.close()
            for path in ("/","/stats.json","/museum.css","/museum.js","/mark.svg","/globe.svg"):
                check("GET",path,200)
            for path in ("/api/overview","/api/credentials","/private.db","/settings.json","/index.html"):
                check("GET",path,404)
            check("HEAD","/stats.json",200)
            check("POST","/stats.json",405)
            check("GET","/?token=invalid",400)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
