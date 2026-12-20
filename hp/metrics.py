"""Prometheus metrics endpoint for the honeypot core (port 9101 by default)."""
from __future__ import annotations

import logging
import os
import re
import selectors
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler

from .guard_log import note
from .guards import BoundedHTTPServer

log = logging.getLogger("hp.metrics")


def _labels(**values) -> str:
    """Escape dynamic values for Prometheus text exposition."""
    def escape(value):
        return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    return "{" + ",".join(f'{key}="{escape(value)}"' for key, value in values.items()) + "}"


def _meminfo() -> dict:
    out = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                k, v = line.split(":", 1)
                out[k] = int(v.strip().split()[0]) * 1024
    except Exception:
        pass
    return out


def _loadavg() -> tuple[float, float, float]:
    try:
        return os.getloadavg()
    except Exception:
        return (0.0, 0.0, 0.0)


def _uptime() -> float:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            return float(fh.read().split()[0])
    except Exception:
        return 0.0


def _parse_mem(s: str) -> float:
    m = re.match(r"([\d.]+)\s*([KMGTP]i?B)", s.strip(), re.I)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = {"kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3,
            "tib": 1024 ** 4, "pib": 1024 ** 5,
            "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3}.get(unit, 1)
    return val * mult


class MetricsServer(threading.Thread):
    def __init__(self, core):
        super().__init__(name="hp-metrics", daemon=True)
        self.core = core
        self.port = int(core.settings.get("metrics_port", 9101))
        self.stop_event = threading.Event()
        self.httpd = None
        self.bridge = None
        self._render_lock = threading.Lock()
        self._refresh_after = 0.0
        self._snapshot = b""
        self.started_at = time.time()
        self.docker_stats: dict[str, dict] = {}
        self._docker_lock = threading.Lock()
        self._docker_thread = threading.Thread(target=self._docker_loop, daemon=True)

    def run(self):
        handler = self._handler()
        def overloaded():
            note(self.core, "metrics_busy", "tcp", self.port)
        try:
            if self.stop_event.is_set():
                return
            host = self.core.settings.get("metrics_host", "127.0.0.1")
            self.httpd = BoundedHTTPServer((host, self.port), handler, workers=4, on_busy=overloaded)
            # The packaged Prometheus uses Docker's host-gateway alias.
            gateway = os.environ.get("HP_METRICS_BRIDGE")
            if host == "127.0.0.1" and gateway and gateway not in ("0.0.0.0", host):
                try:
                    self.bridge = BoundedHTTPServer((gateway, self.port), handler, workers=4, on_busy=overloaded)
                except OSError as exc:
                    log.warning("metrics bridge disabled: %s", exc)
            # One owner for both listeners. BaseServer.shutdown() can deadlock
            # if startup fails or stop() races with entry into serve_forever().
            with selectors.DefaultSelector() as selector:
                for server in (self.httpd, self.bridge):
                    if server:
                        server.timeout = 0
                        selector.register(server, selectors.EVENT_READ)
                self._docker_thread.start()
                while not self.stop_event.is_set():
                    for key, _ in selector.select(timeout=0.25):
                        key.fileobj.handle_request()
        except Exception as exc:
            log.warning("metrics server failed: %s", exc)
        finally:
            self.stop_event.set()
            for server in (self.httpd, self.bridge):
                if server:
                    server.server_close()

    def stop(self):
        self.stop_event.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=2)

    def _docker_loop(self):
        while not self.stop_event.is_set():
            try:
                out = subprocess.run(
                    ["docker", "stats", "--no-stream", "--format",
                     "{{.Name}}|{{.MemUsage}}|{{.CPUPerc}}"],
                    capture_output=True, text=True, timeout=8)
                stats = {}
                for line in out.stdout.splitlines():
                    parts = line.split("|")
                    if len(parts) >= 3:
                        mem = parts[1].split("/")[0].strip()
                        cpu = parts[2].strip().rstrip("%")
                        stats[parts[0]] = {"mem": _parse_mem(mem),
                                           "cpu": float(cpu) if cpu else 0.0}
                with self._docker_lock:
                    self.docker_stats = stats
            except Exception:
                pass
            self.stop_event.wait(10)

    def _handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path not in ("/metrics", "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                if not server._render_lock.acquire(timeout=2):
                    self.send_error(503, "Metrics busy")
                    return
                try:
                    if time.monotonic() >= server._refresh_after:
                        try:
                            server._snapshot = server.render().encode()
                        except Exception:
                            log.exception("metrics rendering failed")
                            server._snapshot = b""
                        server._refresh_after = time.monotonic() + 5
                    body = server._snapshot
                finally:
                    server._render_lock.release()
                if not body:
                    self.send_error(503, "Metrics unavailable")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        return Handler

    def render(self) -> str:
        core = self.core
        lines = []
        def add(name, value, labels="", help_text=""):
            if help_text:
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name}{labels} {value}")

        try:
            counts = core.reader.metrics()
        except sqlite3.Error:
            # A failed read must not look like all stored evidence disappeared.
            add("hp_metrics_db_up", 0)
        else:
            add("hp_metrics_db_up", 1)
            for key in ("events", "creds", "decoys", "findings", "uploads", "triggers"):
                name = "credentials" if key == "creds" else key
                add(f"hp_{name}_total", counts[key + "_total"])
            for row in counts["origins"]:
                add("hp_events_by_origin", row["n"], _labels(origin=row["origin"]))
            for row in counts["auth"]:
                add("hp_real_auth_total", row["n"],
                    _labels(service=row["service_id"], result=row["result"]))
        sessions = core.sessions.counts()
        mem = _meminfo()
        disk = shutil.disk_usage("/")
        add("hp_uptime_seconds", int(time.time() - core.started_at))
        add("hp_sessions_active", sessions.get("active", 0))
        add("hp_sessions_total", sessions.get("total", 0))
        add("hp_sessions_rejected", sessions.get("rejected", 0))
        guards = core.bus.guards.snapshot()
        add("hp_guard_pending", guards["pending"])
        add("hp_guard_observations_total", guards["total"])
        add("hp_events_queue", core.bus.q.qsize())
        add("hp_queue_estimated_bytes", core.bus.q.bytes_used)
        add("hp_storage_low", int(core.bus.disk_low()))
        add("hp_admission_paused", int(core.bus.pressured))
        add("hp_writer_failures_total", core.bus.failures)
        add("hp_udp_throttled_total", getattr(getattr(core.dispatcher, "_udp", None), "throttled", 0))
        add("hp_events_written_total", core.bus.written)
        add("hp_events_dropped_total", core.bus.dropped)
        add("hp_memory_available_bytes", mem.get("MemAvailable", 0))
        add("hp_memory_total_bytes", mem.get("MemTotal", 0))
        add("hp_disk_free_bytes", disk.free)
        add("hp_disk_total_bytes", disk.total)
        la = _loadavg()
        for i, v in enumerate(la):
            add(f"hp_load{i+1}", v)
        dyn = getattr(core, "dynbackends", None)
        if dyn is not None:
            try:
                st = dyn.stats()
                add("hp_dyn_backends_running", st.get("running", 0))
                add("hp_dyn_backends_pinned", st.get("pinned", 0))
                add("hp_dyn_backend_starts_total", st.get("starts_total", 0))
                add("hp_dyn_backend_stops_total", st.get("stops_total", 0))
                add("hp_dyn_backend_errors_total", st.get("errors_total", 0))
                for row in st.get("services", []):
                    labels = _labels(service=row.get("service", ""))
                    add("hp_dyn_backend_up", int(bool(row.get("running"))), labels)
                    add("hp_dyn_backend_enabled", int(bool(row.get("enabled"))), labels)
                    add("hp_dyn_backend_connections", row.get("connections", 0), labels)
                    add("hp_dyn_backend_retry_seconds", row.get("retry_in", 0), labels)
            except Exception:
                pass
        for svc, port in (("tacacs", 49), ("mssql", 1433), ("oracle", 1521)):
            started = time.time()
            up = 0
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                    up = 1
            except OSError:
                pass
            add("hp_backend_up", up, _labels(service=svc))
            add("hp_backend_probe_seconds", time.time() - started,
                _labels(service=svc))
        if core.llm_unknown:
            st = core.llm_unknown.stats()
            add("hp_llm_unknown_generated_total", st.get("generated", 0))
            add("hp_llm_unknown_cache_hits_total", st.get("cache_hits", 0))
            add("hp_llm_unknown_day_calls", st.get("day_calls", 0))
            add("hp_llm_unknown_cache_size", st.get("cache_size", 0))
            add("hp_llm_configured", 1 if st.get("provider") == "openai" else 0)
        if core.synwatch:
            st = core.synwatch.stats()
            add("hp_syn_packets_total", st.get("packets", 0))
            add("hp_syn_scan_sources_total", st.get("scan_sources", 0))
        with self._docker_lock:
            stats = dict(self.docker_stats)
        running = 0
        for name, s in stats.items():
            running += 1
            add("hp_container_memory_bytes", int(s["mem"]), _labels(name=name))
            add("hp_container_cpu_percent", s["cpu"], _labels(name=name))
        add("hp_real_containers_running", running)
        return "\n".join(lines) + "\n"
