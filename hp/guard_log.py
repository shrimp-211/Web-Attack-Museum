"""Bounded summaries of protective actions. No network-supplied text or payloads."""
from __future__ import annotations

import json
import sys
import threading
import time

from .event_context import describe
from .util import event_id, iso

# Entries are keyed only by a constant reason and a transport, never a peer,
# URL, destination port or exception string. Counts have different units.
REASONS = {
    "storage_pause": ("磁盘空间不足，暂停写入", "次"),
    "storage_recovered": ("磁盘空间恢复", "次"),
    "queue_full": ("队列容量不足", "条记录"),
    "storage_low": ("存储空间不足", "条记录"),
    "writer_paused": ("写入暂停", "条记录"),
    "writer_failure": ("写入批次失败", "条记录"),
    "log_line": ("采集日志行超长", "行"),
    "admission": ("系统繁忙，暂停接入", "次"),
    "global_limit": ("并发连接已满", "次"),
    "peer_limit": ("同一来源并发超限", "次"),
    "peer_rate": ("来源接入频率超限", "次"),
    "udp_rate": ("UDP 流量限速", "个包"),
    "syn_limit": ("SYN 观察表已满", "个包"),
    "session_bytes": ("会话流量超限", "个会话"),
    "session_events": ("会话事件超限", "个会话"),
    "session_seconds": ("会话时长超限", "个会话"),
    "session_pressure": ("资源紧张，中止会话", "个会话"),
    "tls_failed": ("TLS 握手失败", "次"),
    "http_invalid": ("HTTP 请求格式异常", "次"),
    "http_size": ("HTTP 请求过大", "次"),
    "http_timeout": ("HTTP 请求超时", "次"),
    "body_busy": ("大消息处理名额已满", "次"),
    "frame_size": ("协议帧或行超限", "次"),
    "smtp_limit": ("邮件或收件人数超限", "次"),
    "smtp_incomplete": ("邮件传输中断", "次"),
    "ftp_limit": ("FTP 上传超限", "次"),
    "ssh_busy": ("SSH 连接名额不足", "次"),
    "sftp_limit": ("SFTP 文件或句柄超限", "次"),
    "analysis_skipped": ("超出同步分析大小", "个文件"),
    "protocol_invalid": ("协议消息格式异常", "次"),
    "handler_error": ("协议处理失败", "次"),
    "mc_invalid": ("MC 消息格式异常", "次"),
    "mc_incomplete": ("MC 消息不完整", "次"),
    "mc_denied": ("MC 模拟拒绝", "次"),
    "console_auth": ("控制台认证未通过", "次"),
    "console_rate": ("控制台登录限速", "次"),
    "console_forbidden": ("控制台拒绝访问", "次"),
    "console_invalid": ("控制台请求不合规", "次"),
    "console_busy": ("控制台负载限制", "次"),
    "metrics_busy": ("监控端点负载限制", "次"),
}


def note(core, reason, protocol="system", port=None):
    """The lightweight simulators and SDK may run without the core writer."""
    log = getattr(getattr(core, "bus", None), "guards", None)
    if isinstance(log, GuardLog):
        log.record(reason, protocol, port)


class GuardLog:
    def __init__(self, interval=10):
        self.interval = min(300, max(1, int(interval)))
        self._lock = threading.Lock()
        self._pending = {}
        self._inflight = []
        self._due = time.monotonic() + self.interval
        self._warn_after = 0.0
        self._total = 0

    def record(self, reason, protocol="system", port=None, count=1, kind=None):
        if reason not in REASONS or type(count) is not int or count <= 0:
            return
        if protocol not in ("tcp", "udp"):
            protocol = "system"
        if type(port) is not int or not 1 <= port <= 65535:
            port = None
        key = (reason, protocol)
        with self._lock:
            ts = time.time()
            entry = self._pending.get(key)
            if entry is None:
                label, unit = REASONS[reason]
                entry = dict(reason=reason, label=label, unit=unit, protocol=protocol,
                             port=port, first_ts=ts, count=0)
                self._pending[key] = entry
            if entry["port"] != port:
                entry["port"] = None
            entry["last_ts"] = ts
            if kind is not None:
                category = kind if kind in ("MC_ACTIVITY", "PROBE", "CONNECT", "AUTH", "EXEC", "FILE",
                                             "HTTP_RESULT", "ERROR", "EXIT", "UPLOAD", "OTHER_WRITE") else "OTHER"
                types = entry.setdefault("types", {})
                types[category] = types.get(category, 0) + count
            entry["count"] += count
            self._total += count

    def snapshot(self):
        with self._lock:
            rows = [item["event"]["data"] for item in self._inflight]
            rows.extend(self._pending.values())
            rows = [dict(row, types=row["types"].copy()) if "types" in row else row.copy()
                    for row in rows]
            return dict(total=self._total, pending=sum(x["count"] for x in rows),
                        rows=rows, interval=self.interval)

    # Only the event writer calls the following methods. Producers never do I/O.
    def prepare(self, force=False):
        if not force and time.monotonic() < self._due:
            return []
        self._due = time.monotonic() + self.interval
        with self._lock:
            if self._inflight:
                return self._inflight
            ts = time.time()
            for row in self._pending.values():
                event = dict(event_id=event_id(), ts=ts, ts_iso=iso(ts),
                             event_type="GUARD", phase="protection", origin="SYSTEM",
                             service_id="guard", protocol=row["protocol"], dest_port=row["port"],
                             source_ip=None, session_id=None, campaign_id=None, confidence=1.0,
                             data=row)
                event["context"] = describe(event)
                self._inflight.append({"kind": "event", "event": event})
            self._pending = {}
            return self._inflight

    def committed(self):
        with self._lock:
            self._inflight = []

    def fallback(self, force=False):
        # Keep summaries for recovery. Do not call the core file logger on a
        # full filesystem. Each stderr line is a snapshot, not another delta.
        self._due = 0.0
        if not force and time.monotonic() < self._warn_after:
            return
        state = self.snapshot()
        if not state["pending"]:
            return
        self._warn_after = time.monotonic()+60
        counts = {}
        for row in state["rows"]:
            key = row["reason"]+"/"+row["protocol"]
            counts[key] = counts.get(key, 0)+row["count"]
        try:
            print(json.dumps({"guard_pending": counts, "ts": time.time(),
                              "oldest": min(r["first_ts"] for r in state["rows"])}),
                  file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass
