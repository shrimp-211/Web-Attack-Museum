"""Compare console reads on synthetic data, without opening network listeners.

Run from the checkout to measure. A positional path selects another checkout.
"""
import sqlite3
import statistics
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root.resolve()))
from hp import bus, metrics


def populate(path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript(bus.SCHEMA)
        now = time.time()
        start = time.perf_counter()
        db.execute("""
            WITH RECURSIVE items(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM items WHERE n<40000)
            INSERT INTO sessions(session_id,source_ip,dest_port,started,status,meta)
            SELECT n, printf('source%d',n%1024),n%811,?-n,'closed',hex(zeroblob(100))
            FROM items""", (now,))
        db.execute("""
            WITH RECURSIVE items(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM items WHERE n<100000)
            INSERT INTO events(event_id,ts,source_ip,event_type,origin,service_id,data)
            SELECT n, ?+n-100000, printf('source%d',n%1024),iif(n%7=0,'AUTH','ACCESS'),
                iif(n%13=0,'REAL','SIMULATED'),'local',json_object('success',n%2,'extra',hex(zeroblob(150)))
            FROM items""", (now,))
        db.commit()
        return (time.perf_counter() - start) * 1000


def median_ms(func):
    func()  # warm up
    samples = []
    for _ in range(7):
        start = time.perf_counter()
        func()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def measure(path):
    reader = bus.Reader(path)
    core = SimpleNamespace(reader=reader, settings={}, sessions=SimpleNamespace(counts=dict),
                           started_at=time.time(), dispatcher=None, llm_unknown=None, synwatch=None,
                           bus=bus.EventBus(path, path.parent))
    server = metrics.MetricsServer(core)

    def dashboard():
        data = reader.overview()
        if "series" not in data:
            reader.series()
        assert data["events_total"] == 100000

    def event_filter():
        # Use the same projection, order and page size on both schemas.
        rows = reader.q("""SELECT rowid,ts,substr(data,1,4096) AS data FROM events
                          WHERE event_type=? ORDER BY ts DESC,rowid DESC LIMIT 101""", ("ACCESS",))
        assert len(rows) == 101

    with patch("hp.metrics.socket.create_connection", side_effect=OSError):
        assert "hp_events_total 100000\n" in server.render()
        return median_ms(server.render), median_ms(dashboard), median_ms(event_filter)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bench.db"
        write = populate(path)
        scrape, dashboard, events = measure(path)
        print(f"{root}: {path.stat().st_size / 2**20:.2f} MiB, bulk insert {write:.1f} ms")
        print(f"Metrics {scrape:.2f} ms, dashboard {dashboard:.2f} ms, event filter {events:.2f} ms")
