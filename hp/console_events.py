"""Bounded event previews for the authenticated console."""
from __future__ import annotations

import re
import time

_COLUMNS = """rowid AS cursor,event_id,ts,ts_iso,session_id,campaign_id,
    source_ip,source_port,dest_port,protocol,service_id,persona_id,event_type,phase,origin,
    confidence,seq,parent_event_id,evidence_hash,context_json,substr(data,1,4096) AS data,
    length(data)>4096 AS truncated"""
PREVIEW = f"SELECT {_COLUMNS} FROM events"

_FILTERS = {
    "ip": "source_ip", "type": "event_type", "origin": "origin",
    "protocol": "protocol", "phase": "phase", "service": "service_id",
    "port": "dest_port",
}


def _number(value, maximum):
    if not re.fullmatch(r"[0-9]{1,19}", value) or not 1 <= int(value) <= maximum:
        raise ValueError("invalid positive integer")
    return int(value)


def event_page(reader, query):
    """Freeze the insertion boundary and time window, then seek by (ts, rowid)."""
    def arg(key, default=""):
        values = query.get(key, [default])
        if len(values) != 1:
            raise ValueError("ambiguous filter")
        return values[0]

    limit = min(_number(arg("limit", "200"), 3000), 2000)
    where, args = [], []
    for key, column in _FILTERS.items():
        value = arg(key)
        if value:
            if len(value) > 256:
                raise ValueError("filter too long")
            where.append(column + "=?")
            args.append(_number(value, 65535) if key == "port" else value)

    snapshot = arg("snapshot")
    if snapshot:
        stamp, _, row = snapshot.partition(":")
        until = _number(stamp, 10**15)
        watermark = _number(row, 2**63 - 1)
    else:
        until = time.time_ns() // 1_000_000
        watermark = None

    if arg("hours"):
        hours = _number(arg("hours"), 720)
        where.append("ts>=? AND ts<?")
        args.extend((until / 1000 - hours * 3600, until / 1000))
    if arg("before"):
        stamp, _, row = arg("before").partition(":")
        if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,18})?", stamp):
            raise ValueError("invalid timestamp")
        where.append("(ts,rowid)<(?,?)")
        args.extend((float(stamp), _number(row, 2**63 - 1)))

    # A scalar subquery runs once, in the same SQLite snapshot as page one.
    # Later requests also exclude backdated arrivals beyond this rowid.
    sql = PREVIEW
    if watermark is None:
        sql = f"SELECT {_COLUMNS}, (SELECT MAX(rowid) FROM events) AS last_id FROM events"
    else:
        where.append("rowid<=?")
        args.append(watermark)
    if where:
        sql += " WHERE " + " AND ".join(where)
    rows = reader.q(sql + " ORDER BY ts DESC,rowid DESC LIMIT ?", (*args, limit + 1))
    if watermark is None and rows:
        snapshot = f"{until}:{rows[0]['last_id']}"
        for row in rows:
            del row["last_id"]
    before = None
    if len(rows) > limit:
        rows.pop()
        last = rows[-1]
        before = f"{last['ts']}:{last['cursor']}"
    return {"events": rows, "snapshot": snapshot or None, "next": before}
