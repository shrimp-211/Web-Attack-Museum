#!/usr/bin/env python3
"""hp-oracle: Oracle TNS (SQL*Net) listener simulator for the hp2 honeypot.

This is a listener-level simulator, not an Oracle database.  It implements the
parts of the TNS protocol that scanners and ``tnsping`` exercise:

  * the 8-byte TNS packet header (length, checksum, type, reserved,
    header checksum);
  * CONNECT (type 1) parsing for SERVICE_NAME / SID / COMMAND;
  * ACCEPT (type 2) with a tnsping-compatible
    ``(DESCRIPTION=(TMP=)(VSNNUM=...)(ERR=0))`` accept-data payload;
  * REFUSE (type 4) carrying ORA-12514 for unknown services;
  * JSON-lines events on stdout;
  * Prometheus text metrics on 0.0.0.0:9104/metrics.

Only the Python standard library is used.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import signal
import socket
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# TNS framing
# ---------------------------------------------------------------------------

HEADER_LEN = 8

PACKET_CONNECT = 1
PACKET_ACCEPT = 2
PACKET_ACK = 3
PACKET_REFUSE = 4
PACKET_DATA = 6
PACKET_ABORT = 9
PACKET_RESEND = 11
PACKET_MARKER = 12
PACKET_CONTROL = 14

TNS_PACKET_NAMES = {
    PACKET_CONNECT: "CONNECT",
    PACKET_ACCEPT: "ACCEPT",
    PACKET_ACK: "ACK",
    PACKET_REFUSE: "REFUSE",
    PACKET_DATA: "DATA",
    PACKET_ABORT: "ABORT",
    PACKET_RESEND: "RESEND",
    PACKET_MARKER: "MARKER",
    PACKET_CONTROL: "CONTROL",
}

# Fixed, plausible listener banner: Oracle 10.2.0.1.0 (0x0A200100).
DEFAULT_VSNNUM = 169869568
NS_VERSION = 0x0139          # 10.2-era TNS/NS protocol version
NS_VERSION_MIN = 0x0130
REFUSE_NS_VERSION = 0x0133   # version field used by the project REFUSE style

DEFAULT_SERVICES = ("ORCL", "ORCLPDB1", "XEPDB1", "PROD", "CORP")


# ---------------------------------------------------------------------------
# Configuration (environment overrides, all optional)
# ---------------------------------------------------------------------------

def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip(), 10)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


TNS_HOST = os.environ.get("HP_TNS_HOST", "0.0.0.0")
TNS_PORT = _env_int("HP_TNS_PORT", 1521)
METRICS_HOST = os.environ.get("HP_TNS_METRICS_HOST", "0.0.0.0")
METRICS_PORT = _env_int("HP_TNS_METRICS_PORT", 9104)

SERVICES = frozenset(
    part.strip().upper()
    for part in os.environ.get(
        "HP_TNS_SERVICES", ",".join(DEFAULT_SERVICES)
    ).split(",")
    if part.strip()
)

LISTENER_VSNNUM = max(
    0, min(_env_int("HP_TNS_VSNNUM", DEFAULT_VSNNUM), 0xFFFFFFFF)
)
CONNECT_TIMEOUT = max(1.0, _env_float("HP_TNS_CONNECT_TIMEOUT", 30.0))
DRAIN_TIMEOUT = max(0.1, _env_float("HP_TNS_DRAIN_TIMEOUT", 2.5))
DRAIN_MAX_PACKETS = max(0, _env_int("HP_TNS_DRAIN_MAX", 4))
SEND_TIMEOUT = 5.0
METRICS_TIMEOUT = 5.0

log = logging.getLogger("hp-oracle")


# ---------------------------------------------------------------------------
# Helpers and state
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class TnsPacket:
    raw: bytes
    length: int
    checksum: int
    ptype: int
    reserved: int
    header_checksum: int
    body: bytes


@dataclass(slots=True)
class ConnectInfo:
    version: int | None = None
    compatible: int | None = None
    sdu: int | None = None
    tdu: int | None = None
    connect_data_length: int = 0
    connect_data_offset: int = 0
    complete: bool = True
    descriptor: str = ""
    service: str | None = None
    sid: str | None = None
    command: str | None = None
    program: str | None = None


@dataclass(slots=True)
class Stats:
    connections: int = 0
    active: int = 0
    accepts: int = 0
    refuses: int = 0
    bytes_rx: int = 0
    data_packets: int = 0

    def render(self) -> str:
        """Render Prometheus text exposition format (no labels)."""
        lines = [
            "# HELP hp_tns_connections_total TCP connections accepted by the TNS listener.",
            "# TYPE hp_tns_connections_total counter",
            f"hp_tns_connections_total {self.connections}",
            "# HELP hp_tns_active Currently open TCP connections.",
            "# TYPE hp_tns_active gauge",
            f"hp_tns_active {self.active}",
            "# HELP hp_tns_accept_total TNS ACCEPT packets sent.",
            "# TYPE hp_tns_accept_total counter",
            f"hp_tns_accept_total {self.accepts}",
            "# HELP hp_tns_refuse_total TNS REFUSE packets sent.",
            "# TYPE hp_tns_refuse_total counter",
            f"hp_tns_refuse_total {self.refuses}",
            "# HELP hp_tns_bytes_total Bytes received from TNS clients.",
            "# TYPE hp_tns_bytes_total counter",
            f"hp_tns_bytes_total {self.bytes_rx}",
            "# HELP hp_tns_data_total TNS DATA packets received.",
            "# TYPE hp_tns_data_total counter",
            f"hp_tns_data_total {self.data_packets}",
        ]
        return "\n".join(lines) + "\n"


class EofError(Exception):
    """Peer closed cleanly before a complete TNS packet."""


class TnsFrameError(Exception):
    """Malformed TNS framing."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def emit(event: str, src: str, **fields: object) -> None:
    """Write one JSON object per line to stdout."""
    record: dict[str, object] = {"event": event, "ts": _utc_now(), "src": src}
    record.update(fields)
    try:
        sys.stdout.write(
            json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n"
        )
        sys.stdout.flush()
    except (BrokenPipeError, OSError, ValueError):
        # Losing stdout must not take the listener down.
        pass


# ---------------------------------------------------------------------------
# TNS packet construction
# ---------------------------------------------------------------------------

def build_tns_packet(ptype: int, body: bytes) -> bytes:
    total = HEADER_LEN + len(body)
    if total > 0xFFFF:
        raise ValueError("TNS packet exceeds 65535 bytes")
    # length (BE, includes header), packet checksum, type, reserved,
    # header checksum.  Checksums are zero (disabled), as in most captures.
    return struct.pack(">HHBBH", total, 0, ptype, 0, 0) + body


def choose_ns_version(client_version: int | None) -> int:
    """Negotiate a plausible NS version for the ACCEPT packet."""
    if client_version is not None and NS_VERSION_MIN <= client_version <= 0x013F:
        return min(client_version, NS_VERSION)
    return NS_VERSION


def build_accept(client_version: int | None = None) -> bytes:
    """Build a tnsping-compatible TNS ACCEPT (type 2).

    Accept data layout (offsets from the start of the packet):

        0x08 version                 (2, BE)
        0x0a global service options  (2, BE)
        0x0c SDU                     (2, BE)
        0x0e max TDU                 (2, BE)
        0x10 value-of-one            (2, little-endian 1 => 01 00)
        0x12 accept data length      (2, BE)
        0x14 accept data offset      (2, BE) -- 0x20
        0x16 connect flags 0/1       (2)
        0x18 unknown18                (8 zero bytes)
        0x20 accept data              (ASCII DESCRIPTION)

    The description with ERR=0 is what tnsping inspects.
    """
    accept_data = (
        f"(DESCRIPTION=(TMP=)(VSNNUM={LISTENER_VSNNUM})(ERR=0))"
    ).encode("ascii")
    body = struct.pack(
        ">HHHHHHH",
        choose_ns_version(client_version),  # accepted NS version
        0x0E01,                            # global service options
        0x2000,                            # SDU 8192
        0x7FFF,                            # max TDU 32767
        0x0100,                            # value of one (bytes: 01 00)
        len(accept_data),                  # accept data length
        0x20,                              # accept data offset
    )
    body += b"\x41\x01"   # connect flags 0 and 1
    body += b"\x00" * 8   # unknown18; makes accept data land at 0x20
    body += accept_data
    return build_tns_packet(PACKET_ACCEPT, body)


def build_refuse(code: int = 12514) -> bytes:
    """Build a TNS REFUSE (type 4) in the project's existing style.

    This mirrors the REFUSE framing in hp/sim/db.py: a 16-bit length,
    two zero bytes, the 0x0133 version field, then an ASCII DESCRIPTION.
    """
    description = (
        f"(DESCRIPTION=(ERR={code})(VSNNUM={LISTENER_VSNNUM})"
        f"(ERROR_STACK=(ERROR=(CODE={code})(EMPTY=TRUE))))"
    ).encode("ascii")
    body = struct.pack(">H", len(description) + 4) + b"\x00\x00"
    body += struct.pack(">H", REFUSE_NS_VERSION) + description
    return build_tns_packet(PACKET_REFUSE, body)


# ---------------------------------------------------------------------------
# CONNECT parsing
# ---------------------------------------------------------------------------

CONNECT_FIELD_RE = re.compile(
    r"(SERVICE_NAME|SID|COMMAND|PROGRAM)\s*=\s*([^)]*)",
    re.IGNORECASE,
)


def _clean_field(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip().strip("\"'").strip()
    return value or None


def _extract_connect_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for match in CONNECT_FIELD_RE.finditer(text):
        key = match.group(1).upper()
        if key in fields:
            continue
        cleaned = _clean_field(match.group(2))
        if cleaned:
            fields[key] = cleaned
    return fields


def apply_connect_fields(info: ConnectInfo) -> None:
    fields = _extract_connect_fields(info.descriptor)
    info.service = fields.get("SERVICE_NAME")
    info.sid = fields.get("SID")
    raw_command = fields.get("COMMAND")
    info.command = raw_command.lower() if raw_command else None
    info.program = fields.get("PROGRAM")


def parse_connect(packet: TnsPacket) -> ConnectInfo:
    info = ConnectInfo()
    body = packet.body

    if len(body) >= 20:
        (
            info.version,
            info.compatible,
            _service_options,
            info.sdu,
            info.tdu,
            _nt_protocol,
            _line_turnaround,
            _value_of_one,
            info.connect_data_length,
            info.connect_data_offset,
        ) = struct.unpack(">10H", body[:20])

    text = ""
    if info.connect_data_length and info.connect_data_offset >= HEADER_LEN:
        start = info.connect_data_offset
        end = start + info.connect_data_length
        if start < len(packet.raw):
            info.complete = end <= len(packet.raw)
            text = packet.raw[start:min(end, len(packet.raw))].decode(
                "latin-1", "replace"
            )

    if not text:
        # No usable length/offset pair: fall back to scanning the whole body.
        # This also covers long connect data whose continuation was not
        # advertised in the fixed header fields.
        text = body.decode("latin-1", "replace")
        info.complete = True

    info.descriptor = text
    apply_connect_fields(info)
    return info


def primary_service(info: ConnectInfo) -> str | None:
    return info.service or info.sid


def is_known_service(name: str | None) -> bool:
    if not name:
        return False
    normalized = name.strip().strip("\"'").upper()
    if normalized in SERVICES:
        return True
    # Real listeners commonly resolve a default-domain qualified service.
    return normalized.split(".", 1)[0] in SERVICES


# ---------------------------------------------------------------------------
# Socket I/O
# ---------------------------------------------------------------------------

async def read_tns_packet(
    reader: asyncio.StreamReader, timeout: float
) -> TnsPacket:
    try:
        header = await asyncio.wait_for(reader.readexactly(HEADER_LEN), timeout)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            raise EofError from None
        raise TnsFrameError(
            f"short TNS header ({len(exc.partial)} of {HEADER_LEN} bytes)"
        ) from None
    except ConnectionError as exc:
        raise EofError from exc

    length, checksum, ptype, reserved, header_checksum = struct.unpack(
        ">HHBBH", header
    )
    if length < HEADER_LEN:
        raise TnsFrameError(f"invalid TNS packet length {length}")

    try:
        body = await asyncio.wait_for(
            reader.readexactly(length - HEADER_LEN), timeout
        )
    except asyncio.IncompleteReadError as exc:
        raise TnsFrameError(
            f"short TNS body ({len(exc.partial)} of {length - HEADER_LEN} bytes)"
        ) from None
    except ConnectionError as exc:
        raise EofError from exc

    return TnsPacket(
        raw=header + body,
        length=length,
        checksum=checksum,
        ptype=ptype,
        reserved=reserved,
        header_checksum=header_checksum,
        body=body,
    )


async def send_packet(
    writer: asyncio.StreamWriter, packet: bytes, src: str, sport: int
) -> bool:
    try:
        writer.write(packet)
        await asyncio.wait_for(writer.drain(), SEND_TIMEOUT)
        return True
    except (ConnectionError, asyncio.TimeoutError, OSError) as exc:
        emit(
            "error",
            src,
            sport=sport,
            reason="send_failed",
            detail=type(exc).__name__,
        )
        return False


async def collect_connect_continuation(
    reader: asyncio.StreamReader,
    info: ConnectInfo,
    src: str,
    sport: int,
    stats: Stats,
) -> None:
    """Best-effort support for connect data split across a DATA packet.

    Most clients put the whole descriptor in the CONNECT packet.  A few older
    stacks send the tail in a following DATA packet; append and re-parse it.
    """
    if info.complete:
        return

    for _ in range(4):
        if info.complete or len(info.descriptor) >= info.connect_data_length:
            break
        try:
            extra = await read_tns_packet(reader, 1.0)
        except asyncio.TimeoutError:
            break
        except (EofError, ConnectionError):
            break
        except TnsFrameError as exc:
            emit(
                "invalid",
                src,
                sport=sport,
                reason=str(exc),
                phase="connect_data",
            )
            break

        stats.bytes_rx += len(extra.raw)
        if extra.ptype != PACKET_DATA:
            emit(
                "packet",
                src,
                sport=sport,
                packet_type=extra.ptype,
                packet_name=TNS_PACKET_NAMES.get(extra.ptype, "UNKNOWN"),
                bytes=len(extra.raw),
                phase="connect_data",
            )
            break

        stats.data_packets += 1
        info.descriptor += extra.body.decode("latin-1", "replace")
        info.complete = len(info.descriptor) >= info.connect_data_length
        emit(
            "data",
            src,
            sport=sport,
            service=None,
            command=info.command,
            packet_type=PACKET_DATA,
            bytes=len(extra.raw),
            phase="connect_data",
        )

    apply_connect_fields(info)


async def drain_session(
    reader: asyncio.StreamReader,
    src: str,
    sport: int,
    service: str | None,
    command: str | None,
    stats: Stats,
    max_packets: int,
    idle_timeout: float,
) -> None:
    """Read a few packets after a response, log them, and let the caller close.

    This simulates the listener handing a session to a database: the real
    payload would be Oracle Net/TTC login traffic.  Here it is only observed.
    """
    for _ in range(max_packets):
        try:
            packet = await read_tns_packet(reader, idle_timeout)
        except asyncio.TimeoutError:
            return
        except (EofError, ConnectionError):
            return
        except TnsFrameError as exc:
            emit(
                "invalid",
                src,
                sport=sport,
                reason=str(exc),
                phase="post_response",
            )
            return

        stats.bytes_rx += len(packet.raw)
        ptype = packet.ptype

        if ptype == PACKET_DATA:
            stats.data_packets += 1
            emit(
                "data",
                src,
                sport=sport,
                service=service,
                command=command,
                packet_type=ptype,
                bytes=len(packet.raw),
                phase="post_response",
            )
        elif ptype == PACKET_ABORT:
            emit(
                "abort",
                src,
                sport=sport,
                service=service,
                command=command,
                packet_type=ptype,
                bytes=len(packet.raw),
            )
            return
        elif ptype in (PACKET_ACK, PACKET_RESEND, PACKET_MARKER, PACKET_CONTROL):
            emit(
                TNS_PACKET_NAMES[ptype].lower(),
                src,
                sport=sport,
                service=service,
                command=command,
                packet_type=ptype,
                bytes=len(packet.raw),
            )
        else:
            emit(
                "packet",
                src,
                sport=sport,
                service=service,
                command=command,
                packet_type=ptype,
                packet_name=TNS_PACKET_NAMES.get(ptype, "UNKNOWN"),
                bytes=len(packet.raw),
            )


# ---------------------------------------------------------------------------
# Connection handling
# ---------------------------------------------------------------------------

async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stats: Stats,
) -> None:
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and peer:
        src = str(peer[0])
        try:
            sport = int(peer[1])
        except (IndexError, TypeError, ValueError):
            sport = 0
    else:
        src = "unknown"
        sport = 0

    stats.connections += 1
    stats.active += 1

    try:
        emit("tcp_open", src, sport=sport)
        sock = writer.get_extra_info("socket")
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        try:
            packet = await read_tns_packet(reader, CONNECT_TIMEOUT)
        except asyncio.TimeoutError:
            emit(
                "error",
                src,
                sport=sport,
                reason="connect_timeout",
                bytes=0,
            )
            return
        except (EofError, ConnectionError):
            return
        except TnsFrameError as exc:
            emit("invalid", src, sport=sport, reason=str(exc))
            return

        stats.bytes_rx += len(packet.raw)
        ptype = packet.ptype

        if ptype == PACKET_CONNECT:
            info = parse_connect(packet)
            if not info.complete and info.connect_data_length:
                await collect_connect_continuation(
                    reader, info, src, sport, stats
                )

            service = primary_service(info)
            command = info.command
            emit(
                "connect",
                src,
                sport=sport,
                service=service,
                command=command,
                program=info.program,
                bytes=len(packet.raw),
                packet_type=ptype,
                client_version=(
                    None if info.version is None else f"0x{info.version:04x}"
                ),
            )

            if command in ("version", "ping"):
                # tnsping: accepted for any service, recognized or not.
                response = build_accept(info.version)
                if await send_packet(writer, response, src, sport):
                    stats.accepts += 1
                    emit(
                        "accept",
                        src,
                        sport=sport,
                        service=service,
                        command=command,
                        bytes=len(response),
                        connect_bytes=len(packet.raw),
                    )
                await drain_session(
                    reader,
                    src,
                    sport,
                    service,
                    command,
                    stats,
                    max_packets=2,
                    idle_timeout=1.0,
                )
                return

            if is_known_service(service):
                # Recognized database service: ACCEPT, observe a little login
                # traffic, then close.  No handoff/authentication is performed.
                response = build_accept(info.version)
                if await send_packet(writer, response, src, sport):
                    stats.accepts += 1
                    emit(
                        "accept",
                        src,
                        sport=sport,
                        service=service,
                        command=command,
                        bytes=len(response),
                        connect_bytes=len(packet.raw),
                    )
                await drain_session(
                    reader,
                    src,
                    sport,
                    service,
                    command,
                    stats,
                    max_packets=DRAIN_MAX_PACKETS,
                    idle_timeout=DRAIN_TIMEOUT,
                )
                return

            response = build_refuse(12514)
            if await send_packet(writer, response, src, sport):
                stats.refuses += 1
                emit(
                    "refuse",
                    src,
                    sport=sport,
                    service=service,
                    command=command,
                    error=12514,
                    bytes=len(response),
                    connect_bytes=len(packet.raw),
                )
            return

        if ptype == PACKET_DATA:
            stats.data_packets += 1
            emit(
                "data",
                src,
                sport=sport,
                service=None,
                command=None,
                packet_type=ptype,
                bytes=len(packet.raw),
                phase="initial",
            )
            await drain_session(
                reader,
                src,
                sport,
                None,
                None,
                stats,
                max_packets=min(DRAIN_MAX_PACKETS, 2),
                idle_timeout=1.0,
            )
            return

        if ptype == PACKET_ABORT:
            emit(
                "abort",
                src,
                sport=sport,
                packet_type=ptype,
                bytes=len(packet.raw),
            )
            return

        if ptype in (PACKET_ACK, PACKET_RESEND, PACKET_MARKER, PACKET_CONTROL):
            emit(
                TNS_PACKET_NAMES[ptype].lower(),
                src,
                sport=sport,
                packet_type=ptype,
                bytes=len(packet.raw),
            )
            return

        emit(
            "packet",
            src,
            sport=sport,
            packet_type=ptype,
            packet_name=TNS_PACKET_NAMES.get(ptype, "UNKNOWN"),
            bytes=len(packet.raw),
        )

    except asyncio.CancelledError:
        raise
    except Exception as exc:  # keep one bad client from killing the server
        log.warning(
            "connection %s:%s failed: %s: %s",
            src,
            sport,
            type(exc).__name__,
            exc,
        )
    finally:
        stats.active -= 1
        try:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 3.0)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Prometheus metrics HTTP endpoint
# ---------------------------------------------------------------------------

async def handle_metrics(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stats: Stats,
) -> None:
    try:
        request_line = await asyncio.wait_for(reader.readline(), METRICS_TIMEOUT)
        if not request_line:
            return

        parts = request_line.split()
        method = parts[0] if parts else b"GET"
        target = (
            parts[1].decode("latin-1", "replace") if len(parts) > 1 else ""
        )

        # Consume request headers (bounded) before replying.
        for _ in range(64):
            line = await asyncio.wait_for(reader.readline(), METRICS_TIMEOUT)
            if line in (b"\r\n", b"\n", b""):
                break

        path = target.split("?", 1)[0]
        if path in ("/metrics", "/metrics/"):
            body = stats.render().encode("utf-8")
            status = "200 OK"
            content_type = "text/plain; version=0.0.4; charset=utf-8"
        else:
            body = b"not found\n"
            status = "404 Not Found"
            content_type = "text/plain; charset=utf-8"

        headers = (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers)
        if method.upper() != b"HEAD":
            writer.write(body)
        await asyncio.wait_for(writer.drain(), SEND_TIMEOUT)

    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    except Exception as exc:
        log.debug("metrics request failed: %s: %s", type(exc).__name__, exc)
    finally:
        try:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 2.0)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def _wait_stop_event(event: asyncio.Event) -> None:
    await event.wait()


async def amain() -> None:
    stats = Stats()

    tns_server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, stats),
        TNS_HOST,
        TNS_PORT,
        backlog=128,
        reuse_address=True,
    )
    metrics_server = await asyncio.start_server(
        lambda r, w: handle_metrics(r, w, stats),
        METRICS_HOST,
        METRICS_PORT,
        backlog=64,
        reuse_address=True,
    )

    log.info(
        "hp-oracle listening: tns=%s:%d metrics=%s:%d services=%s vsnnum=%d",
        TNS_HOST,
        TNS_PORT,
        METRICS_HOST,
        METRICS_PORT,
        ",".join(sorted(SERVICES)) or "(none)",
        LISTENER_VSNNUM,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
            loop.add_signal_handler(sig, stop_event.set)

    serve_tasks = [
        asyncio.create_task(tns_server.serve_forever(), name="hp-tns"),
        asyncio.create_task(
            metrics_server.serve_forever(), name="hp-tns-metrics"
        ),
    ]
    stop_task = asyncio.create_task(
        _wait_stop_event(stop_event), name="hp-tns-stop"
    )
    all_tasks = serve_tasks + [stop_task]

    try:
        done, pending = await asyncio.wait(
            all_tasks, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            if task is stop_task:
                continue
            exc = task.exception()
            if exc is not None:
                raise exc
    finally:
        for task in all_tasks:
            task.cancel()
        await asyncio.gather(*all_tasks, return_exceptions=True)
        tns_server.close()
        metrics_server.close()
        await asyncio.gather(
            tns_server.wait_closed(),
            metrics_server.wait_closed(),
            return_exceptions=True,
        )
        log.info("hp-oracle stopped")


def main() -> None:
    level_name = os.environ.get("HP_TNS_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
