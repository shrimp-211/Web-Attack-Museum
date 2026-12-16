"""Bounded, content-free event annotations for both journals and the console."""
from __future__ import annotations

import time
from collections import Counter

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")
GROUPS = {
    "GUARD": "防护摘要",
    "CONNECT": "连接", "EXIT": "结束", "ERROR": "错误", "AUTH": "认证", "ACCESS": "访问",
    "PROBE": "协议交互", "RECON": "探测", "MC_ACTIVITY": "MC 活动", "HTTP_RESULT": "HTTP 响应",
    "EXEC": "命令", "FILE": "文件", "UPLOAD": "上传", "DOWNLOAD": "下载", "DECEPTION": "诱饵",
    "IMPACT": "影响", "EXFILTRATION": "外传", "PERSISTENCE": "持久化", "NETWORK": "网络",
    "PRIVILEGE": "权限", "LATERAL": "横向活动",
}
DETAILS = {"raw_stream": "数据流", "raw_request": "HTTP 请求", "websocket_opened": "WS 连接",
           "websocket_frame": "WS 帧", "rate_limited": "限流", "tls_handshake_failed": "TLS 错误",
           "sftp_subsystem_opened": "SFTP 通道", "netconf_subsystem_opened": "NETCONF 通道"}
OUTCOMES = ("seen", "reply", "allowed", "denied", "invalid", "incomplete", "ignored",
            "missing", "error", "closed", "success", "failed")


def describe(event):
    """No arbitrary client-supplied strings, paths, headers or identifiers."""
    data = event.get("data")
    if not isinstance(data, dict):
        data = {}
    kind = event.get("event_type")
    detail = data.get("detail")
    group = GROUPS.get(kind, "其他")
    if kind == "PROBE" and isinstance(detail, str):
        group = DETAILS.get(detail, group)
    ctx = {"group": group, "fields": len(data)}
    if data.get("direction") in ("client", "server"):
        ctx["direction"] = data["direction"]
    if data.get("method") in METHODS:
        ctx["method"] = data["method"]
    status = data.get("status")
    if type(status) is int and 100 <= status <= 599:
        ctx["status"] = status
        ctx["outcome"] = "failed" if status >= 400 else "success"
    if data.get("result") in OUTCOMES:
        ctx["outcome"] = data["result"]
    elif type(data.get("success")) is bool:
        ctx["outcome"] = "success" if data["success"] else "failed"
    elif kind == "ERROR":
        ctx["outcome"] = "error"
    for key in ("size", "body_bytes", "payload_bytes", "request_bytes", "response_bytes", "handler_ms"):
        value = data.get(key)
        if type(value) is int and 0 <= value < 2**53:
            ctx[key] = value
    return ctx


class SessionActivity:
    """Lifetime counters, no history buffer or per-client keys."""
    def __init__(self):
        self.start = self.last = time.monotonic_ns()
        self.previous = None
        self.rx = self.tx = self.max_gap = 0
        self.groups = Counter()
        self.outcomes = Counter()
        self.reads = self.writes = 0
        self.first_in = self.first_out = None
        self.end_reason = None

    def transfer(self, incoming, outgoing):
        if incoming > 0:
            self.reads += 1
            if self.first_in is None:
                self.first_in = self.age()
        if outgoing > 0:
            self.writes += 1
            if self.first_out is None:
                self.first_out = self.age()

    def age(self):
        return (time.monotonic_ns()-self.start)//1_000_000

    def observe(self, session, event):
        now = time.monotonic_ns()
        gap = (now-self.last)//1_000_000
        self.max_gap = max(self.max_gap, gap)
        ctx = describe(event)
        self.groups[ctx["group"]] += 1
        if "outcome" in ctx:
            self.outcomes[ctx["outcome"]] += 1
        ctx.update(elapsed_ms=(now-self.start)//1_000_000, gap_ms=gap,
                   in_delta=session.bytes_in-self.rx, out_delta=session.bytes_out-self.tx)
        if self.previous:
            ctx["previous_id"] = self.previous
        if getattr(session, "tls", False):
            ctx["tls"] = True
        self.previous = event["event_id"]
        self.last, self.rx, self.tx = now, session.bytes_in, session.bytes_out
        return ctx

    def snapshot(self):
        return dict(duration_ms=self.age(), max_gap_ms=self.max_gap, first_in_ms=self.first_in,
                    first_out_ms=self.first_out, reads=self.reads, writes=self.writes,
                    groups=dict(self.groups), outcomes=dict(self.outcomes), end_reason=self.end_reason)
