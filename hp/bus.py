"""Append-only event journal (hash chained) + SQLite index for the platform."""
from __future__ import annotations

import json
import logging
import math
import os
import queue
import shutil
import sys
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from .event_context import describe
from .guard_log import GuardLog
# Preserve the public imports used by existing plugins and tools.
from .reader import ReadBudgetExceeded, Reader
from .util import canonical, sha256_hex, now

log = logging.getLogger("hp.bus")

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    campaign_id TEXT,
    source_ip TEXT,
    source_port INTEGER,
    dest_port INTEGER,
    protocol TEXT,
    service_id TEXT,
    persona_id TEXT,
    started REAL,
    ended REAL,
    status TEXT DEFAULT 'active',
    event_count INTEGER DEFAULT 0,
    auth_ok INTEGER DEFAULT 0,
    auth_fail INTEGER DEFAULT 0,
    cmd_count INTEGER DEFAULT 0,
    bytes_in INTEGER DEFAULT 0,
    bytes_out INTEGER DEFAULT 0,
    client_fp TEXT,
    meta TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_src_port ON sessions(source_ip, dest_port);
CREATE INDEX IF NOT EXISTS idx_sessions_port_src ON sessions(dest_port, source_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(status) WHERE status='active' AND ended IS NULL;
DROP INDEX IF EXISTS idx_sessions_src;
CREATE INDEX IF NOT EXISTS idx_sessions_started ON sessions(started);
CREATE INDEX IF NOT EXISTS idx_sessions_campaign ON sessions(campaign_id);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    ts REAL,
    ts_iso TEXT,
    session_id TEXT,
    campaign_id TEXT,
    source_ip TEXT,
    source_port INTEGER,
    dest_port INTEGER,
    protocol TEXT,
    service_id TEXT,
    persona_id TEXT,
    event_type TEXT,
    phase TEXT,
    origin TEXT,
    confidence REAL,
    seq INTEGER,
    parent_event_id TEXT,
    data TEXT,
    evidence_hash TEXT,
    context_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_src_ts ON events(source_ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_origin_ts ON events(origin, ts);
CREATE INDEX IF NOT EXISTS idx_events_real_auth ON events(origin, event_type, ts)
    WHERE origin='REAL' AND event_type='AUTH';
-- Retire the old prefix indexes only after their replacements exist.
DROP INDEX IF EXISTS idx_events_src;
DROP INDEX IF EXISTS idx_events_type;
CREATE INDEX IF NOT EXISTS idx_events_mc_ts ON events(ts) WHERE event_type='MC_ACTIVITY';

CREATE TABLE IF NOT EXISTS credentials (
    credential_id TEXT PRIMARY KEY,
    session_id TEXT,
    campaign_id TEXT,
    source_ip TEXT,
    username TEXT,
    service_id TEXT,
    credential_type TEXT,
    capture_ts REAL,
    source_event_id TEXT,
    password_hmac TEXT,
    encrypted_ref TEXT,
    synthetic INTEGER DEFAULT 0,
    source_lure TEXT,
    meta TEXT,
    revealed_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_creds_hmac ON credentials(password_hmac);
CREATE INDEX IF NOT EXISTS idx_creds_session ON credentials(session_id);
CREATE INDEX IF NOT EXISTS idx_creds_ts ON credentials(capture_ts);
CREATE INDEX IF NOT EXISTS idx_creds_kind_ts ON credentials(synthetic, capture_ts DESC);

CREATE TABLE IF NOT EXISTS auth_bindings (
    source_ip TEXT NOT NULL,
    service TEXT NOT NULL,
    password_hmac TEXT NOT NULL,
    username TEXT,
    created REAL,
    PRIMARY KEY (source_ip, service)
);
CREATE INDEX IF NOT EXISTS idx_auth_binding_created ON auth_bindings(created);

CREATE TABLE IF NOT EXISTS decoys (
    lure_id TEXT PRIMARY KEY,
    persona_id TEXT,
    path TEXT,
    kind TEXT,
    description TEXT,
    created REAL,
    trigger_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS decoy_triggers (
    trigger_id INTEGER PRIMARY KEY AUTOINCREMENT,
    lure_id TEXT,
    session_id TEXT,
    source_ip TEXT,
    ts REAL,
    action TEXT,
    meta TEXT
);
CREATE INDEX IF NOT EXISTS idx_triggers_lure ON decoy_triggers(lure_id);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    ts REAL,
    cmd TEXT,
    output TEXT,
    attack_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_session ON commands(session_id);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    campaign_id TEXT,
    session_id TEXT,
    source_ip TEXT,
    rule TEXT,
    severity TEXT,
    attack_id TEXT,
    created REAL,
    evidence TEXT,
    detail TEXT,
    dedupe TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_campaign ON findings(campaign_id);
CREATE INDEX IF NOT EXISTS idx_findings_created ON findings(created);
CREATE INDEX IF NOT EXISTS idx_findings_dedupe ON findings(dedupe);

CREATE TABLE IF NOT EXISTS uploads (
    upload_id TEXT PRIMARY KEY,
    session_id TEXT,
    filename TEXT,
    size INTEGER,
    sha256 TEXT,
    stored_ref TEXT,
    created REAL,
    source_ip TEXT,
    service_id TEXT,
    meta TEXT
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    actor TEXT,
    action TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS ai_reports (
    ai_id TEXT PRIMARY KEY,
    campaign_id TEXT,
    created REAL,
    provider TEXT,
    model TEXT,
    content TEXT,
    evidence_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_campaign ON ai_reports(campaign_id, created);

CREATE TABLE IF NOT EXISTS llm_unknown (
    record_id TEXT PRIMARY KEY,
    ts REAL,
    session_id TEXT,
    source_ip TEXT,
    dest_port INTEGER,
    persona_id TEXT,
    protocol_guess TEXT,
    request_b64 TEXT,
    response_b64 TEXT,
    confidence REAL,
    provider TEXT,
    model TEXT,
    latency_ms INTEGER,
    cached INTEGER DEFAULT 0,
    reasoning TEXT,
    event_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_ts ON llm_unknown(ts);
CREATE INDEX IF NOT EXISTS idx_llm_session ON llm_unknown(session_id);

CREATE TABLE IF NOT EXISTS protocol_detections (
    detection_id TEXT PRIMARY KEY,
    ts REAL,
    session_id TEXT,
    source_ip TEXT,
    dest_port INTEGER,
    service TEXT,
    confidence REAL,
    source TEXT,
    provider TEXT,
    model TEXT,
    reason TEXT,
    event_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_detection_ts ON protocol_detections(ts);
CREATE INDEX IF NOT EXISTS idx_detection_port ON protocol_detections(dest_port);

CREATE TABLE IF NOT EXISTS llm_cache (
    key TEXT PRIMARY KEY,
    response_b64 TEXT,
    protocol_guess TEXT,
    confidence REAL,
    reasoning TEXT,
    next_action TEXT,
    provider TEXT,
    model TEXT,
    created REAL,
    hits INTEGER DEFAULT 0
);
"""


def _weight(value, depth=0):
    """Conservative estimate for the built-in, acyclic event payloads."""
    size = sys.getsizeof(value)
    if depth >= 12:
        return size
    if isinstance(value, dict):
        return size + sum(sys.getsizeof(k)+_weight(v, depth+1) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return size + sum(_weight(v, depth+1) for v in value)
    return size


class BudgetQueue(queue.Queue):
    def __init__(self, count, capacity):
        super().__init__(maxsize=count)
        self.capacity = capacity
        self.bytes_used = 0

    def offer(self, item, stopped=None):
        size = _weight(item)
        with self.not_full:
            # Serialize admission with stop(), including producers still sizing an item.
            if stopped is not None and stopped.is_set():
                return False
            if self._qsize() >= self.maxsize or size+self.bytes_used > self.capacity:
                return False
            self._put((size, item))
            self.bytes_used += size
            self.not_empty.notify()
            return True

    def _get(self):
        size, item = super()._get()
        self.bytes_used -= size
        return item


class EventBus:
    def __init__(self, db_path: Path, events_dir: Path, retention_days: int = 30, *, limits=None):
        self.db_path = Path(db_path)
        self.events_dir = Path(events_dir)
        self.retention_days = retention_days
        limits = limits or {}
        self.guards = GuardLog(limits.get("guard_interval", 10))
        self.q = BudgetQueue(max(16, int(limits.get("queue_items", 8192))),
                             max(65536, int(limits.get("queue_bytes", 33554432))))
        self.reserve = max(0, int(limits.get("min_free_bytes", 536870912)))
        self.low_disk = False
        self.failures = 0
        self._check_after = 0.0
        self._pause_until = 0.0
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lifecycle = threading.Lock()
        self._db: sqlite3.Connection | None = None
        self._journal = None
        self._journal_day = ""
        self._last_hash = "0" * 64
        self._lock = threading.Lock()
        self.dropped = 0
        self.written = 0

    # ---- lifecycle -------------------------------------------------------
    def start(self):
        with self._lifecycle:
            if self._thread and self._thread.is_alive():
                return
            try:
                self._start()
            except Exception:
                self._stop.set()
                self._thread = None
                self._close()
                raise

    def _start(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.events_dir.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=30)
        self._db.executescript(SCHEMA)
        if "context_json" not in {row[1] for row in self._db.execute("PRAGMA table_info(events)")}:
            self._db.execute("ALTER TABLE events ADD COLUMN context_json TEXT")
        # sessions left "active" by a previous crash/restart are stale
        self._db.execute("UPDATE sessions SET status='closed', ended=COALESCE(ended, ?) "
                         "WHERE status='active'", (now(),))
        self._db.commit()
        self._last_hash = self._recover_last_hash()
        self._open_journal(now())
        self._stop.clear()
        self._thread = threading.Thread(target=self._writer_loop, name="hp-event-writer", daemon=True)
        self._thread.start()

    def stop(self):
        with self._lifecycle:
            with self.q.mutex:
                self._stop.set()
            if self._thread:
                self._thread.join(timeout=300)
                if self._thread.is_alive():
                    # Never close a connection that the writer is still using.
                    raise TimeoutError("event writer has not drained")
                self._thread = None
            self._close()

    def _close(self):
        if self._db:
            self._db.close()
            self._db = None
        if self._journal:
            self._journal.close()
            self._journal = None

    def _recover_last_hash(self) -> str:
        # Read complete records backwards. A torn tail must not obscure a
        # preceding large record or silently cause a new zero-hash chain.
        files = sorted(self.events_dir.glob("events-" + "[0-9]" * 8 + ".jsonl"))
        self._journal_day = files[-1].stem.removeprefix("events-") if files else ""
        for path in reversed(files):
            with path.open("rb") as source:
                size = source.seek(0, os.SEEK_END)
                back = min(size, 65536)
                # The queue budget may have been reduced since the last run.
                limit = min(size, max(8 * 1024 * 1024, self.q.capacity))
                while back:
                    source.seek(size - back)
                    raw = source.read(back)
                    if back < size:
                        raw = raw.partition(b"\n")[2]
                    for line in reversed(raw.splitlines()):
                        try:
                            obj = json.loads(line)
                        except (ValueError, RecursionError):
                            continue
                        digest = obj.get("hash") if isinstance(obj, dict) else None
                        if (isinstance(digest, str) and len(digest) == 64
                                and all(c in "0123456789abcdef" for c in digest)):
                            return digest
                    if back >= limit:
                        if back < size:
                            raise ValueError("no complete journal record within recovery budget")
                        break
                    back = min(limit, back * 2)
        return "0" * 64

    def _open_journal(self, ts: float):
        # Never go back to a previous file when delayed events arrive after UTC midnight.
        day = max(self._journal_day, time.strftime("%Y%m%d", time.gmtime(ts)))
        if self._journal and not self._journal.closed and day == self._journal_day:
            return
        if self._journal:
            self._journal.close()
        self.events_dir.mkdir(parents=True, exist_ok=True)
        path = self.events_dir / f"events-{day}.jsonl"
        self._journal = open(path, "a+b")
        if self._journal.seek(0, os.SEEK_END):
            self._journal.seek(-1, os.SEEK_END)
            if self._journal.read(1) != b"\n":
                # Keep every original byte. Verification still flags a damaged
                # fragment, but the next record will have its own JSONL line.
                self._journal.write(b"\n")
                self._journal.flush()
        self._journal_day = day

    # ---- produce ---------------------------------------------------------
    def disk_low(self):
        t = time.monotonic()
        if t >= self._check_after and self.reserve:
            self._check_after = t+1
            was_low = self.low_disk
            try:
                self.low_disk = min(shutil.disk_usage(p).free for p in (self.events_dir, self.db_path.parent)) < self.reserve
            except OSError:
                self.low_disk = True
            if self.low_disk != was_low:
                self.guards.record("storage_pause" if self.low_disk else "storage_recovered")
        return self.low_disk

    @property
    def pressured(self):
        return (self._stop.is_set() or self.disk_low() or time.monotonic() < self._pause_until
                or self.q.bytes_used >= self.q.capacity*0.8 or self.q.qsize() >= self.q.maxsize*0.8
                or self._thread is not None and not self._thread.is_alive())

    def submit(self, item: dict):
        # Never wait on disk or a stalled consumer while holding the session lock.
        if not isinstance(item, dict):
            self._lost("writer_failure", {})
            return False
        if self.disk_low():
            reason = "storage_low"
        elif self._stop.is_set() or time.monotonic() < self._pause_until:
            reason = "writer_paused"
        elif not self.q.offer(item, self._stop):
            reason = "writer_paused" if self._stop.is_set() else "queue_full"
        else:
            return True
        self._lost(reason, item)
        return False

    def _lost(self, reason, item):
        self.dropped += 1
        row = item.get("event") or item.get("row") or {}
        if not isinstance(row, dict):
            row = {}
        kind = (row.get("event_type") or "OTHER") if item.get("kind") == "event" else "OTHER_WRITE"
        self.guards.record(reason, row.get("protocol"), row.get("dest_port"), kind=kind)

    def emit(self, event: dict) -> str:
        if "context" not in event:
            event = {**event, "context": describe(event)}
        self.submit({"kind": "event", "event": event})
        return event["event_id"]

    def upsert_session(self, row: dict):
        self.submit({"kind": "session", "row": row})

    def insert_credential(self, row: dict):
        self.submit({"kind": "credential", "row": row})

    def decoy_trigger(self, lure_id: str, session_id: str, source_ip: str, action: str, meta: dict | None = None):
        self.submit({"kind": "trigger", "lure_id": lure_id, "session_id": session_id,
                     "source_ip": source_ip, "ts": now(), "action": action,
                     "meta": json.dumps(meta or {}, ensure_ascii=False)})

    def command(self, session_id: str, cmd: str, output: str, attack_id: str | None):
        self.submit({"kind": "command", "session_id": session_id, "ts": now(),
                     "cmd": cmd, "output": output, "attack_id": attack_id})

    def finding(self, row: dict):
        self.submit({"kind": "finding", "row": row})

    def upload(self, row: dict):
        self.submit({"kind": "upload", "row": row})

    def insert_ai(self, row: dict):
        self.submit({"kind": "ai", "row": row})

    def insert_llm_unknown(self, row: dict):
        self.submit({"kind": "llm_unknown", "row": row})

    def insert_llm_cache(self, row: dict):
        self.submit({"kind": "llm_cache", "row": row})

    def insert_detection(self, row: dict):
        self.submit({"kind": "detection", "row": row})

    def insert_auth_binding(self, row: dict):
        self.submit({"kind": "auth_binding", "row": row})

    def delete_credential(self, credential_id: str):
        self.submit({"kind": "cred_delete", "credential_id": credential_id})

    def audit(self, actor: str, action: str, detail: str = ""):
        self.submit({"kind": "audit", "row": {"ts": now(), "actor": actor,
                                              "action": action, "detail": detail}})

    # ---- writer ----------------------------------------------------------
    def _flush_guards(self, db, force=False):
        # Bypass the normal queue, but never bypass the disk reserve or the
        # writer cooldown. In-flight IDs survive retries, including SQL errors.
        if self.disk_low() or time.monotonic() < self._pause_until:
            self.guards.fallback(force)
            return
        # At shutdown drain a possible retry batch and the newer counters.
        for _ in range(2 if force else 1):
            batch = self.guards.prepare(force)
            if not batch:
                return
            try:
                written = self._apply_batch(db, batch, guard_batch=True)
                self._journal.flush()
                db.commit()
                self.written += written
            except Exception:
                self.failures += 1
                self._pause_until = time.monotonic()+2
                try:
                    db.rollback()
                except sqlite3.Error:
                    pass
                self.guards.fallback(force)
                return
            self.guards.committed()

    def _writer_loop(self):
        assert self._db is not None
        db = self._db
        while not self._stop.is_set() or not self.q.empty():
            self._flush_guards(db)
            batch = []
            try:
                item = self.q.get(timeout=0.5)
                batch.append(item)
            except queue.Empty:
                continue
            drain_deadline = time.time() + 0.2
            batch_bytes = 0
            while len(batch) < 256 and time.time() < drain_deadline:
                batch_bytes += _weight(batch[-1])
                if batch_bytes >= 2*1024*1024:
                    break
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            if self.disk_low() or time.monotonic() < self._pause_until:
                reason = "storage_low" if self.low_disk else "writer_paused"
                for item in batch:
                    self._lost(reason, item)
                continue
            try:
                written = self._apply_batch(db, batch)
                if self._journal:
                    self._journal.flush()
                db.commit()
                self.written += written
            except Exception as exc:  # never let one bad row kill the writer
                self.failures += 1
                for item in batch:
                    self._lost("writer_failure", item)
                self._pause_until = time.monotonic()+2
                try:
                    db.rollback()
                except Exception:
                    pass
                try:
                    with open(self.events_dir / "writer-errors.log", "a", encoding="utf-8") as fh:
                        fh.write(f"{time.time()} batch error: {exc}\n")
                except Exception:
                    pass

        self._flush_guards(db, force=True)

    def _apply_batch(self, db: sqlite3.Connection, batch: list[dict], *, guard_batch=False) -> int:
        event_rows = []
        for item in batch:
            try:
                if item.get("kind") == "event":
                    event_rows.append(self._event_row(item, guard_batch))
                else:
                    if "row" in item and not isinstance(item["row"], dict):
                        raise TypeError("invalid row")
                    self._apply_row(db, item)
            except (KeyError, ValueError, TypeError, OverflowError, RecursionError,
                    sqlite3.IntegrityError, sqlite3.DataError, sqlite3.InterfaceError,
                    sqlite3.ProgrammingError) as exc:
                # Reject malformed input locally. I/O, locks and transaction errors
                # must still propagate to the batch rollback and pressure handling.
                if guard_batch or (isinstance(exc, (sqlite3.ProgrammingError, sqlite3.InterfaceError))
                                   and not str(exc).startswith("Error binding parameter")):
                    raise
                self.failures += 1
                self._lost("writer_failure", item)
                if self.failures == 1:
                    log.warning("invalid writer record (%s)", type(exc).__name__)
        if event_rows:
            db.executemany("""INSERT OR IGNORE INTO events
                (event_id,ts,ts_iso,session_id,campaign_id,source_ip,source_port,dest_port,protocol,
                 service_id,persona_id,event_type,phase,origin,confidence,seq,parent_event_id,data,
                 evidence_hash,context_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", event_rows)
        return len(event_rows)

    def _event_row(self, item, guard_batch):
        evt = item["event"]
        if not isinstance(evt, dict) or not isinstance(evt.get("event_id"), str):
            raise ValueError("invalid event")
        ts = evt["ts"]
        if not isinstance(ts, (int, float)) or not math.isfinite(ts) or not 0 <= ts < 253402300800:
            raise ValueError("invalid event time")
        fields = (evt["event_id"], ts, evt.get("ts_iso"), evt.get("session_id"),
                  evt.get("campaign_id"), evt.get("source_ip"), evt.get("source_port"),
                  evt.get("dest_port"), evt.get("protocol"), evt.get("service_id"),
                  evt.get("persona_id"), evt.get("event_type"), evt.get("phase"),
                  evt.get("origin"), evt.get("confidence"), evt.get("seq"), evt.get("parent_event_id"))
        for value in fields:
            if value is not None and not isinstance(value, (str, int, float)):
                raise TypeError("invalid event column")
            if isinstance(value, int) and not -(2**63) <= value < 2**63:
                raise OverflowError("event column out of SQLite range")
        data = json.dumps(evt.get("data", {}), ensure_ascii=False)
        context = json.dumps(evt.get("context", {}), ensure_ascii=False, separators=(",", ":"))
        digest = item.get("_journaled") if guard_batch else None
        if digest is None:
            with self._lock:
                body = {k: v for k, v in evt.items() if k != "evidence_hash"}
                prev = self._last_hash
                digest = sha256_hex(prev.encode() + canonical(body))
                evt["evidence_hash"] = digest
                line = json.dumps({"prev_hash": prev, "hash": digest, "event": evt},
                                  ensure_ascii=False, separators=(",", ":"))
                self._open_journal(ts)
                self._journal.write((line + "\n").encode("utf-8"))
                self._last_hash = digest
            if guard_batch:
                item["_journaled"] = digest
        return (*fields, data, digest, context)

    def _apply_row(self, db, item):
        kind = item.get("kind")
        if kind == "session":
            r = item["row"]
            db.execute("""INSERT INTO sessions (session_id,campaign_id,source_ip,source_port,dest_port,
                protocol,service_id,persona_id,started,ended,status,event_count,auth_ok,auth_fail,
                cmd_count,bytes_in,bytes_out,client_fp,meta)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(session_id) DO UPDATE SET ended=excluded.ended,status=excluded.status,
                service_id=excluded.service_id, event_count=excluded.event_count,
                auth_ok=excluded.auth_ok,auth_fail=excluded.auth_fail,
                cmd_count=excluded.cmd_count,bytes_in=excluded.bytes_in,bytes_out=excluded.bytes_out,
                client_fp=excluded.client_fp,meta=excluded.meta""",
                (r["session_id"], r.get("campaign_id"), r.get("source_ip"), r.get("source_port"),
                 r.get("dest_port"), r.get("protocol"), r.get("service_id"), r.get("persona_id"),
                 r.get("started"), r.get("ended"), r.get("status"), r.get("event_count", 0),
                 r.get("auth_ok", 0), r.get("auth_fail", 0), r.get("cmd_count", 0),
                 r.get("bytes_in", 0), r.get("bytes_out", 0), r.get("client_fp"),
                 json.dumps(r.get("meta", {}), ensure_ascii=False)))
        elif kind == "credential":
            r = item["row"]
            db.execute("""INSERT INTO credentials (credential_id,session_id,campaign_id,source_ip,
                username,service_id,credential_type,capture_ts,source_event_id,password_hmac,
                encrypted_ref,synthetic,source_lure,meta) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(credential_id) DO NOTHING""",
                (r["credential_id"], r.get("session_id"), r.get("campaign_id"), r.get("source_ip"),
                 r.get("username"), r.get("service_id"), r.get("credential_type"),
                 r.get("capture_ts"), r.get("source_event_id"), r.get("password_hmac"),
                 r.get("encrypted_ref"), r.get("synthetic", 0), r.get("source_lure"),
                 json.dumps(r.get("meta", {}), ensure_ascii=False)))
        elif kind == "decoy":
            r = item["row"]
            db.execute("INSERT INTO decoys (lure_id,persona_id,path,kind,description,created) "
                       "VALUES (?,?,?,?,?,?) ON CONFLICT(lure_id) DO NOTHING",
                       (r["lure_id"], r["persona_id"], r["path"], r["kind"],
                        r["description"], r["created"]))
        elif kind == "trigger":
            db.execute("INSERT INTO decoy_triggers (lure_id,session_id,source_ip,ts,action,meta) VALUES (?,?,?,?,?,?)",
                       (item["lure_id"], item["session_id"], item["source_ip"], item["ts"],
                        item["action"], item["meta"]))
            db.execute("UPDATE decoys SET trigger_count=trigger_count+1 WHERE lure_id=?", (item["lure_id"],))
        elif kind == "command":
            db.execute("INSERT INTO commands (session_id,ts,cmd,output,attack_id) VALUES (?,?,?,?,?)",
                       (item["session_id"], item["ts"], item["cmd"], item["output"], item["attack_id"]))
        elif kind == "finding":
            r = item["row"]
            db.execute("""INSERT INTO findings (finding_id,campaign_id,session_id,source_ip,rule,
                severity,attack_id,created,evidence,detail,dedupe)
                SELECT ?,?,?,?,?,?,?,?,?,?,?11
                WHERE ?11 IS NULL OR NOT EXISTS (SELECT 1 FROM findings WHERE dedupe=?11)
                ON CONFLICT(finding_id) DO NOTHING""",
                (r["finding_id"], r.get("campaign_id"), r.get("session_id"), r.get("source_ip"),
                 r.get("rule"), r.get("severity"), r.get("attack_id"), r.get("created", now()),
                 json.dumps(r.get("evidence", {}), ensure_ascii=False), r.get("detail", ""),
                 r.get("dedupe")))
        elif kind == "upload":
            r = item["row"]
            db.execute("""INSERT INTO uploads (upload_id,session_id,filename,size,sha256,stored_ref,
                created,source_ip,service_id,meta) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(upload_id) DO NOTHING""",
                (r["upload_id"], r.get("session_id"), r.get("filename"), r.get("size"),
                 r.get("sha256"), r.get("stored_ref"), r.get("created", now()),
                 r.get("source_ip"), r.get("service_id"),
                 json.dumps(r.get("meta", {}), ensure_ascii=False)))
        elif kind == "cred_delete":
            db.execute("DELETE FROM credentials WHERE credential_id=? AND synthetic=0",
                       (item["credential_id"],))
        elif kind == "ai":
            r = item["row"]
            db.execute("INSERT INTO ai_reports (ai_id,campaign_id,created,provider,model,content,evidence_hash) "
                       "VALUES (?,?,?,?,?,?,?) ON CONFLICT(ai_id) DO NOTHING",
                       (r["ai_id"], r["campaign_id"], r["created"], r["provider"],
                        r["model"], r["content"], r["evidence_hash"]))
        elif kind == "detection":
            r = item["row"]
            db.execute("""INSERT INTO protocol_detections (detection_id,ts,session_id,source_ip,
                dest_port,service,confidence,source,provider,model,reason,event_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(detection_id) DO NOTHING""",
                (r["detection_id"], r["ts"], r["session_id"], r["source_ip"],
                 r["dest_port"], r["service"], r["confidence"], r["source"],
                 r["provider"], r["model"], r["reason"], r["event_id"]))
        elif kind == "llm_cache":
            r = item["row"]
            db.execute("""INSERT INTO llm_cache (key,response_b64,protocol_guess,confidence,
                reasoning,next_action,provider,model,created,hits) VALUES (?,?,?,?,?,?,?,?,?,0)
                ON CONFLICT(key) DO UPDATE SET response_b64=excluded.response_b64,
                protocol_guess=excluded.protocol_guess, confidence=excluded.confidence,
                reasoning=excluded.reasoning, next_action=excluded.next_action,
                provider=excluded.provider, model=excluded.model, created=excluded.created""",
                (r["key"], r["response_b64"], r["protocol_guess"], r["confidence"],
                 r["reasoning"], r["next_action"], r["provider"], r["model"],
                 r["created"]))
        elif kind == "llm_unknown":
            r = item["row"]
            db.execute("""INSERT INTO llm_unknown (record_id,ts,session_id,source_ip,dest_port,
                persona_id,protocol_guess,request_b64,response_b64,confidence,provider,model,
                latency_ms,cached,reasoning,event_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(record_id) DO NOTHING""",
                (r["record_id"], r["ts"], r["session_id"], r["source_ip"], r["dest_port"],
                 r["persona_id"], r["protocol_guess"], r["request_b64"], r["response_b64"],
                 r["confidence"], r["provider"], r["model"], r["latency_ms"],
                 r["cached"], r["reasoning"], r["event_id"]))
        elif kind == "auth_binding":
            r = item["row"]
            db.execute("""INSERT INTO auth_bindings
                (source_ip,service,password_hmac,username,created)
                VALUES (?,?,?,?,?) ON CONFLICT(source_ip,service) DO NOTHING""",
                (r["source_ip"], r["service"], r["password_hmac"],
                 r.get("username", ""), now()))
        elif kind == "audit":
            r = item["row"]
            db.execute("INSERT INTO audit (ts,actor,action,detail) VALUES (?,?,?,?)",
                       (r["ts"], r["actor"], r["action"], r["detail"]))
        else:
            raise ValueError("unknown writer record")

    def purge(self, retention_days: int | None = None):
        days = retention_days if retention_days is not None else self.retention_days
        if not days or int(days) <= 0:
            return  # 0 or negative disables all evidence deletion.
        cutoff = now() - int(days) * 86400
        # The analyzer runs on another thread. Its commit must never include
        # partially applied writer work. Retry contention on the next sweep.
        uri = self.db_path.absolute().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db, db:
            db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM decoy_triggers WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM llm_cache WHERE created < ?", (cutoff,))
            db.execute("DELETE FROM protocol_detections WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
