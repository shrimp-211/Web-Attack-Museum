"""One-way export of numeric aggregates for the isolated visitor site."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

# Position is the public schema. Only these identifiers count as attack alerts.
GROUPS = (
    ("port_scan",),
    ("brute_force",),
    ("connection_flood",),
    ("password_dictionary_upload", "malicious_sample_upload", "file_upload"),
    ("honeytoken_credential_reuse", "decoy_file_access"),
    ("destructive_or_credential_command",),
)
LEVELS = ("medium", "high", "critical")
WINDOWS = ((24, 1), (168, 6), (720, 24))  # hours, bucket width in hours
HOUR = 3600
RULES = {rule: i for i, group in enumerate(GROUPS) for rule in group}
MARKS = ",".join("?" for _ in RULES)
WHERE = (f"created >= ? AND created < ? AND rule IN ({MARKS}) "
         "AND severity IN ('medium','high','critical')")


def aggregate(db, end, hours, step):
    start = end - hours * HOUR
    width = step * HOUR
    series = [[0, 0] for _ in range(hours // step)]
    types, levels, hourly = [0] * len(GROUPS), [0] * len(LEVELS), [0] * 24
    # Keep all identifying values inside SQLite. Never serialize SQL rows.
    rows = db.execute(f"""
        SELECT CAST((created - ?) / ? AS INTEGER), rule, severity,
               (CAST(created / 3600 AS INTEGER) + 8) % 24, COUNT(*)
        FROM findings WHERE {WHERE} GROUP BY 1,2,3,4
    """, (start, width, start, end, *RULES))
    for bucket, rule, level, hour, n in rows:
        types[RULES[rule]] += n
        levels[LEVELS.index(level)] += n
        hourly[hour] += n
        series[bucket][0] += n
        if level in ("critical", "high"):
            series[bucket][1] += n
    sources, = db.execute(f"""
        SELECT COUNT(DISTINCT NULLIF(source_ip, '')) FROM findings WHERE {WHERE}
    """, (start, end, *RULES)).fetchone()
    return dict(types=types, levels=levels, hourly=hourly, series=series, sources=sources)


def snapshot(path: Path, now=None, delay_minutes=15):
    if not 15 <= delay_minutes <= 1440:
        raise ValueError("delay must be 15..1440 minutes")
    end = int((time.time() if now is None else now) - delay_minutes * 60) // HOUR * HOUR
    deadline = time.monotonic() + 20
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
        db.execute("BEGIN")
        windows = [aggregate(db, end, hours, step) for hours, step in WINDOWS]
    return {"version": 1, "end": end, "windows": windows}


def publish(database: Path, directory: Path, delay_minutes=15):
    data = snapshot(database, delay_minutes=delay_minutes)
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".totals-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as out:
            json.dump(data, out, separators=(",", ":"), allow_nan=False)
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o644)
        os.replace(tmp, directory / "stats.json")
    finally:
        Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default = Path(os.environ.get("HP_DATA", "/var/lib/honeypot")) / "data" / "hp.db"
    parser.add_argument("--database", type=Path, default=default)
    parser.add_argument("--out", type=Path, default=Path("/var/lib/hp-public"))
    parser.add_argument("--delay-minutes", type=int, default=15)
    args = parser.parse_args()
    publish(args.database, args.out, args.delay_minutes)
