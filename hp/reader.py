"""Bounded read-only SQLite queries shared by the console and monitoring."""
from __future__ import annotations

import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from .util import now


class ReadBudgetExceeded(sqlite3.OperationalError):
    """A complete result set would exceed the in-memory query budget."""


# Keep monitoring independent of the dashboard's rankings and event payloads.
_TOTALS = """
    SELECT (SELECT COUNT(*) FROM events) AS events_total,
           (SELECT COUNT(*) FROM credentials WHERE synthetic=0) AS creds_total,
           (SELECT COUNT(*) FROM decoys) AS decoys_total,
           (SELECT COUNT(*) FROM decoy_triggers) AS triggers_total,
           (SELECT COUNT(*) FROM uploads) AS uploads_total,
           (SELECT COUNT(*) FROM findings) AS findings_total
"""
_SERIES = """
    SELECT CAST(ts/? AS INTEGER)*? AS bucket, COUNT(*) AS n
    FROM events WHERE ts>? GROUP BY bucket ORDER BY bucket
"""


def _rows(cursor):
    rows, remaining = [], 16 * 1024 * 1024
    for row in cursor:
        record = dict(row)
        remaining -= sys.getsizeof(record) + sum(map(sys.getsizeof, row))
        if remaining < 0 or len(rows) >= 50000:
            raise ReadBudgetExceeded("query too large")
        rows.append(record)
    return rows


class Reader:
    def __init__(self, db_path: Path):
        self.db_path = str(db_path)
        self._uri = Path(db_path).absolute().as_uri() + "?mode=ro"

    def conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self._uri, uri=True, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        c.execute("PRAGMA trusted_schema=OFF")
        deadline = time.monotonic() + 10
        c.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
        return c

    def q(self, sql: str, args: tuple = ()) -> list[dict]:
        with closing(self.conn()) as c:
            return _rows(c.execute(sql, args))

    def one(self, sql: str, args: tuple = ()) -> dict | None:
        with closing(self.conn()) as c:
            rows = _rows(c.execute(sql, args).fetchmany(1))
            return rows[0] if rows else None

    def metrics(self) -> dict:
        """A single read transaction, without console queries or raw event rows."""
        with closing(self.conn()) as c:
            c.execute("BEGIN")
            counts = dict(c.execute(_TOTALS).fetchone())
            counts["origins"] = _rows(c.execute(
                "SELECT origin, COUNT(*) n FROM events GROUP BY origin"))
            # Group by the exported label, so NULL, missing and unexpected values
            # produce one series per service. Legacy malformed JSON is an attempt.
            counts["auth"] = _rows(c.execute("""
                SELECT service_id, CASE
                    WHEN NOT json_valid(data) THEN 'attempt'
                    WHEN json_extract(data,'$.success') IN (1,'1') THEN 'success'
                    WHEN json_extract(data,'$.success') IN (0,'0') THEN 'failure'
                    ELSE 'attempt' END AS result, COUNT(*) n
                FROM events WHERE origin='REAL' AND event_type='AUTH'
                GROUP BY service_id, result
            """))
            return counts

    def overview(self) -> dict:
        with closing(self.conn()) as c:
            c.execute("BEGIN")
            at = now()
            since = at - 86400
            out = dict(c.execute(_TOTALS).fetchone())
            out.update(c.execute("""
                SELECT (SELECT COUNT(*) FROM sessions) AS sessions_total,
                       (SELECT COUNT(*) FROM sessions WHERE status='active' AND ended IS NULL) AS sessions_active,
                       (SELECT COUNT(*) FROM sessions WHERE started>?) AS sessions_24h,
                       (SELECT COUNT(*) FROM credentials WHERE synthetic=1) AS creds_synthetic,
                       (SELECT COUNT(*) FROM commands) AS commands_total
            """, (since,)).fetchone())
            out["as_of"] = at
            out["series"] = _rows(c.execute(_SERIES, (3600, 3600, since)))
            out["events_24h"] = sum(row["n"] for row in out["series"])
            out["top_ports"] = _rows(c.execute("""
                SELECT dest_port, COUNT(*) n, COUNT(DISTINCT source_ip) srcs
                FROM sessions GROUP BY dest_port ORDER BY n DESC, dest_port LIMIT 10
            """))
            out["top_sources"] = _rows(c.execute("""
                SELECT source_ip, COUNT(*) n, COUNT(DISTINCT dest_port) ports
                FROM sessions GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT 10
            """))
            out["by_type"] = _rows(c.execute("""
                SELECT event_type, COUNT(*) n FROM events
                GROUP BY event_type ORDER BY n DESC, event_type LIMIT 14
            """))
            out["recent"] = _rows(c.execute("""
                SELECT event_id,ts,source_ip,dest_port,service_id,event_type,persona_id,session_id,
                       substr(data,1,1800) AS data
                FROM events ORDER BY ts DESC, rowid DESC LIMIT 20
            """))
            return out

    def series(self, hours: int = 24, bucket: int = 3600) -> list[dict]:
        return self.q(_SERIES, (bucket, bucket, now() - hours * 3600))

    def timeline(self, campaign_id: str, limit: int = 2000) -> list[dict]:
        return self.q(
            "SELECT e.* FROM events e WHERE e.campaign_id=? ORDER BY e.ts ASC LIMIT ?",
            (campaign_id, limit))
