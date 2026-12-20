"""Full-port TCP/UDP dispatcher.

TCP: nftables REDIRECTs every inbound port (except admin SSH + direct listeners)
to tcp_proxy_port. SO_ORIGINAL_DST recovers the original destination port.

UDP: nftables TPROXY + policy routing sends every inbound datagram to
udp_proxy_port; IP_RECVORIGDSTADDR recovers the original destination.
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import logging
import os
import socket
import ssl
import struct
import time
from pathlib import Path

from .guard_log import note
from .backendproxy import try_backend
from .guards import busy
from .sim import METADATA_TCP, METADATA_UDP, UDP_SERVICES, REG, http
from .sim.base import Ctx, MetadataCtx
from .sim import udp as udp_sim
from .util import get_original_dst

log = logging.getLogger("hp.dispatch")

SO_ORIGINAL_DST = 80
IP_TRANSPARENT = 19
IP_RECVORIGDSTADDR = 20
IP_ORIGDSTADDR = 20

# Protocols where the server sends the first bytes.
SERVER_FIRST_PORTS = {
    21, 25, 110, 143, 587, 873, 3306, 5900, 5901, 6667, 6697, 548, 25565, 4190,
}
# Protocols that begin with a TLS ClientHello.
TLS_FIRST_PORTS = {
    443, 465, 636, 993, 995, 5986, 8443, 8883, 5061, 2376, 6443, 8006,
    9443, 10443, 4443, 8444, 32443, 2380, 3269, 5671, 5223,
}
HTTP_PREFIXES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ",
                 b"PATCH ", b"CONNECT ", b"TRACE ")
# Ports where the catalog service is trustworthy even when the client speaks
# first (or sends nothing yet).  Arbitrary high ports rely on protocol
# detection instead, to avoid routing SSH-on-any-port to an HTTP backend.
CATALOG_BACKEND_PORTS = {
    21, 22, 23, 25, 53, 80, 102, 110, 143, 389, 443, 445, 548, 587, 631,
    636, 873, 993, 995, 1025, 1433, 1521, 1723, 1881, 1883, 2022, 2049,
    2375, 3000, 3001, 3306, 3389, 5000, 5432, 5672, 5900, 5984, 6333,
    6379, 7700, 8080, 8108, 8443, 8554, 8581, 9000, 9092, 11211, 27017,
}


def _ensure_tls_cert(paths) -> tuple[str, str]:
    cert = Path(paths.keys) / "tls.crt"
    key = Path(paths.keys) / "tls.key"
    if cert.exists() and key.exists():
        return str(cert), str(key)
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Internal Services"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder()
         .subject_name(name).issuer_name(name)
         .public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=825))
         .add_extension(x509.SubjectAlternativeName([
             x509.DNSName("localhost"), x509.DNSName("*.local"), x509.DNSName("*.internal"),
             x509.DNSName("*.corp.local"), x509.DNSName("*.home.lan"), x509.DNSName("*.iot.lan"),
         ]), critical=False)
         .sign(k, hashes.SHA256()))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    return str(cert), str(key)


class Dispatcher:
    def __init__(self, core):
        self.core = core
        self.servers: list[asyncio.AbstractServer] = []
        self.tasks: set[asyncio.Task] = set()
        self._closing = False
        self._ssl: ssl.SSLContext | None = None
        self._udp: UDPDispatcher | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def make_ssl(self) -> ssl.SSLContext | None:
        if self._ssl:
            return self._ssl
        try:
            cert, key = _ensure_tls_cert(self.core.paths)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl = ctx
        except Exception as exc:
            log.warning("TLS init failed: %s", exc)
            self._ssl = None
        return self._ssl

    async def start(self):
        self._loop = asyncio.get_running_loop()
        self.make_ssl()
        port = int(self.core.settings["tcp_proxy_port"])
        srv = await asyncio.start_server(self._client_cb, "0.0.0.0", port, backlog=1024,
                                         reuse_address=True)
        self.servers.append(srv)
        log.info("TCP dispatcher listening on :%d", port)
        self._udp = UDPDispatcher(self)
        self._udp.start()

    async def _client_cb(self, reader, writer, forced_port=None):
        if self._closing:
            writer.close()
            return
        limits = self.core.settings.limits
        full = len(self.tasks) >= int(limits.get("global_sessions", 500))
        if full or busy(self.core):
            note(self.core, "global_limit" if full else "admission", "tcp")
            self.core.sessions.rejected += 1
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            await asyncio.wait_for(self._handle(reader, writer, forced_port),
                                   max(10, int(limits.get("session_seconds", 900))))
        except asyncio.TimeoutError:
            writer.close()
        finally:
            self.tasks.discard(task)
            writer.close()

    async def _handle(self, reader, writer, forced_port: int | None = None):
        sess = None
        reason = "closed"
        try:
            sock = writer.get_extra_info("socket")
            peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
            src_ip, src_port = peer[0], peer[1]
            local = writer.get_extra_info("sockname") or ("0.0.0.0", 0)
            if forced_port is not None:
                dest_port = forced_port
            else:
                orig = get_original_dst(sock) if sock else None
                dest_port = orig[1] if orig else local[1]
            persona = self.core.persona_for(src_ip)
            # A cached port guess must not hijack a simulator or pre-read a
            # ClientHello before shared HTTPS routing has a chance to run.
            dedicated = dest_port in http.DEDICATED or dest_port in (25565, 25575, 25577)
            shared = dest_port in http.SHARED
            dyn = None
            manager = getattr(self.core, "dynbackends", None)
            mapped = manager.mapped_service(dest_port) if hasattr(manager, "mapped_service") else ""
            metadata = dest_port in METADATA_TCP and not mapped
            if not (dedicated or shared or mapped or metadata):
                try:
                    dyn = self.core.router.lookup(dest_port)
                except Exception:
                    pass
            service = (dyn["service"] if dyn else
                       (REG.service_for(dest_port) or persona.service_name(dest_port)))
            sess = self.core.new_session(src_ip, src_port, dest_port, "tcp", service, persona)
            if sess is None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), 3)
                except Exception:
                    pass
                return
            sess.emit("CONNECT", {"dest_port": dest_port, "service": service,
                                  "server_port": int(self.core.settings["tcp_proxy_port"])},
                      confidence=1.0)
            prefix = b""
            handshake_timeout = float(self.core.settings.limits.get("handshake_timeout", 25))
            tls = False
            dyn_service = dyn["service"] if dyn else None
            if dyn:
                # Temporarily mapped port. Still take a short look at the first
                # bytes: a stale mapping (another scanner spoke a different
                # protocol to this port) must not hijack every later client,
                # and server-first protocols need a grace period anyway.
                prefix = await self._peek(reader, sess, 16, 0.8)
                det = None
                if prefix:
                    try:
                        det = self.core.router.detect(prefix, dest_port)
                    except Exception:
                        det = None
                if (det and det.get("service") not in ("tls", "unknown", None)
                        and det["service"] != dyn_service
                        and self.core.router.deployed(det["service"])):
                    # Fresh evidence wins over the port-level cache.
                    dyn_service = det["service"]
                    service = dyn_service
                    sess.service = dyn_service
                    try:
                        self.core.router.record(sess, det, "heuristic")
                        self.core.router.remember(
                            dest_port, dyn_service,
                            confidence=float(det.get("confidence", 0.8)),
                            source="heuristic", reason=det.get("reason", ""))
                    except Exception:
                        pass
            elif dest_port in TLS_FIRST_PORTS:
                # Do not pre-read: the TLS layer must receive the ClientHello itself.
                ctx_ssl = self.make_ssl()
                if ctx_ssl is None:
                    sess.emit("ERROR", {"detail": "tls_context_missing"})
                    return
                try:
                    await asyncio.wait_for(
                        writer.start_tls(ctx_ssl, ssl_handshake_timeout=min(handshake_timeout, 15)), 20)
                    sess.tls = True
                    tls = True
                except Exception as exc:
                    note(self.core, "tls_failed", "tcp", dest_port)
                    sess.emit("ERROR", {"detail": "tls_handshake_failed", "error": str(exc)[:200]})
                    return
            elif dest_port in SERVER_FIRST_PORTS or (
                    mapped and not shared and manager.definition(mapped).get("server_first")):
                prefix = b""
            else:
                prefix = await self._peek(reader, sess, 16, min(handshake_timeout, 4.0))
                if len(prefix) >= 3 and prefix[0] == 0x16 and prefix[1] == 0x03:
                    # TLS on a non-standard port: bytes are already consumed, so we
                    # can only record it (full upgrade would lose the ClientHello).
                    sess.emit("PROBE", {"detail": "tls_client_hello_nonstandard_port",
                                        "port": dest_port, "size": len(prefix)})
                    return
            # Select an in-process route before considering generic HTTP or
            # port_map. Replay the complete, unmodified prefix to either side.
            simulate = dedicated
            if shared:
                if tls:
                    prefix = await self._peek(reader, sess, 16, min(handshake_timeout, 4.0))
                if not prefix:
                    return
                if prefix.startswith(HTTP_PREFIXES) or any(m.startswith(prefix) for m in HTTP_PREFIXES):
                    if b"\n" not in prefix:
                        try:
                            rest = await asyncio.wait_for(reader.readuntil(b"\n"), min(handshake_timeout, 5.0))
                        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                            return
                        sess.add_bytes(inb=len(rest))
                        prefix += rest
                    line = prefix.partition(b"\n")[0]
                    if len(line) > http.MAX_HEADER:
                        return
                    parts = line.decode("utf-8", "replace").split()
                    if len(parts) != 3:
                        return
                    try:
                        path, _ = http.request_target(parts[1])
                    except ValueError:
                        return
                    simulate = bool(http.special_app(dest_port, path))
            if metadata:
                ctx = MetadataCtx(self.core, persona, sess, reader, writer, dest_port, prefix, tls)
                try:
                    await asyncio.wait_for(REG.get(dest_port)(ctx), 30)
                    reason = "handler_end"
                except asyncio.TimeoutError:
                    reason = "idle_timeout"
                return
            if simulate:
                ctx = Ctx(self.core, persona, sess, reader, writer, dest_port, prefix, tls)
                await REG.get(dest_port)(ctx)
                reason = "handler_end"
                return
            # Prefer a dynamic real backend for the catalog service of this
            # port (or the protocol already detected on it).  The client is
            # held while the container starts; if it fails we fall through to
            # the normal simulator path.
            backend_service = mapped or dyn_service
            if not backend_service:
                det = None
                if prefix:
                    try:
                        det = self.core.router.detect(prefix, dest_port)
                    except Exception:
                        det = None
                if det and det.get("service") not in ("tls", "unknown", None):
                    backend_service = det["service"]
                elif dest_port in CATALOG_BACKEND_PORTS:
                    try:
                        cand = self.core.port_catalog.lookup(dest_port)
                        backend_service = cand.get("service")
                    except Exception:
                        backend_service = None
            ctxobj = Ctx(self.core, persona, sess, reader, writer, dest_port, prefix, tls)
            if (backend_service and backend_service not in ("tls", "unknown", "unassigned")
                    and getattr(self.core, "dynbackends", None) is not None):
                if await try_backend(ctxobj, backend_service, prefix=prefix,
                                     reason="port-map" if mapped else "port-catalog"):
                    reason = "real-backend"
                    return
            handler = (self.core.router.handler_for(dyn_service)
                       if dyn_service else REG.get(dest_port))
            if tls and handler is None:
                from .sim.http import http_handler
                handler = http_handler
            if handler is None:
                prefix2 = prefix or await self._peek(reader, sess, 8, 1.0)
                if prefix2.startswith(HTTP_PREFIXES):
                    from .sim.http import http_handler
                    handler = http_handler
            if handler is None:
                from .sim.generic import generic_handler
                handler = generic_handler
            await handler(ctxobj)
            reason = "handler_end"
        except asyncio.CancelledError:
            reason = "resource_limit" if sess and sess.exhausted else "cancelled"
        except Exception as exc:
            import traceback
            log.warning("handler error port=%s: %s", getattr(sess, "dest_port", "?"), exc)
            log.debug("handler traceback: %s", traceback.format_exc())
            if sess:
                note(self.core, "handler_error", "tcp", sess.dest_port)
                sess.emit("ERROR", {"detail": str(exc)[:300],
                                    "trace": traceback.format_exc()[-500:]})
            reason = "error"
        finally:
            if sess is not None:
                self.core.sessions.end(sess, reason)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 3)
            except Exception:
                pass

    async def _peek(self, reader, sess, n, timeout):
        try:
            data = await asyncio.wait_for(reader.read(n), timeout)
            if data:
                sess.add_bytes(inb=len(data))
            return data or b""
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return b""

    async def start_test_listener(self, simulated_port: int, host: str = "127.0.0.1") -> int:
        srv = await asyncio.start_server(
            lambda r, w: self._client_cb(r, w, forced_port=simulated_port), host, 0)
        self.servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    async def aclose(self):
        self.stop()
        if self.tasks:
            _, pending = await asyncio.wait(tuple(self.tasks), timeout=5)
            if pending:
                log.warning("%d connection tasks still stopping", len(pending))
        for server in self.servers:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=1)
            except asyncio.TimeoutError:
                log.warning("listener close timed out")

    def stop(self):
        if self._closing:
            return
        self._closing = True
        for task in list(self.tasks):
            task.cancel()
        for s in self.servers:
            s.close()
        if self._udp:
            self._udp.stop()


# ----------------------------------------------------------------------------
# UDP
# ----------------------------------------------------------------------------
class _UDPCtx:
    __slots__ = ("session", "persona", "core", "src_ip", "src_port", "dst_port")

    def __init__(self, session, persona, core, src_ip, src_port, dst_port):
        self.session = session
        self.persona = persona
        self.core = core
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_port = dst_port


class UDPDispatcher:
    def __init__(self, parent: Dispatcher):
        self.parent = parent
        self.core = parent.core
        self.sock: socket.socket | None = None
        self.reply_socks: dict[tuple[str, int], socket.socket] = {}
        self.sessions: dict[tuple, tuple] = {}
        self.loop: asyncio.AbstractEventLoop | None = None
        self.last_sweep = time.time()
        self.packet_limit = max(1, int(self.core.settings.limits.get("udp_per_second", 1500)))
        self.tokens = self.packet_limit
        self.updated = time.monotonic()
        self.throttled = 0

    def start(self):
        port = int(self.core.settings["udp_proxy_port"])
        self.loop = asyncio.get_running_loop()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
            except OSError:
                pass
            try:
                s.setsockopt(socket.SOL_IP, IP_RECVORIGDSTADDR, 1)
            except OSError:
                log.warning("IP_RECVORIGDSTADDR unsupported; UDP full-port disabled")
            s.bind(("0.0.0.0", port))
            s.setblocking(False)
            self.sock = s
            self.loop.add_reader(s.fileno(), self._readable)
            log.info("UDP dispatcher listening on :%d", port)
        except Exception as exc:
            log.warning("UDP dispatcher failed: %s", exc)

    def stop(self):
        if self.sock and self.loop:
            try:
                self.loop.remove_reader(self.sock.fileno())
            except Exception:
                pass
            self.sock.close()
        for s in self.reply_socks.values():
            try:
                s.close()
            except Exception:
                pass
        self.reply_socks.clear()

    def _readable(self):
        if not self.sock:
            return
        self._sweep()
        for _ in range(64):
            try:
                data, anc, flags, addr = self.sock.recvmsg(65535, socket.CMSG_SPACE(64))
            except BlockingIOError:
                return
            except OSError:
                return
            dst_ip, dst_port = None, None
            for level, ctype, cdata in anc:
                if level == socket.SOL_IP and ctype == IP_ORIGDSTADDR and len(cdata) >= 8:
                    try:
                        dst_port = struct.unpack("!H", cdata[2:4])[0]
                        dst_ip = socket.inet_ntoa(cdata[4:8])
                    except Exception:
                        pass
                    break
            if dst_port is None:
                continue  # not transparently intercepted
            self._dispatch(data, addr[0], addr[1], dst_ip, dst_port)

    def _dispatch(self, data: bytes, src_ip: str, src_port: int, dst_ip: str, dst_port: int):
        now = time.monotonic()
        self.tokens = min(self.packet_limit, self.tokens+(now-self.updated)*self.packet_limit)
        self.updated = now
        if self.tokens < 1 or busy(self.core):
            note(self.core, "udp_rate" if self.tokens < 1 else "admission", "udp", dst_port)
            self.throttled += 1
            return
        self.tokens -= 1
        key = (src_ip, src_port, dst_ip, dst_port)
        ent = self.sessions.get(key)
        session = None
        if ent:
            session, _ = ent
        if session is None or getattr(session, "closed", False):
            if len(self.sessions) >= int(self.core.settings.limits.get("global_sessions", 500)):
                note(self.core, "global_limit", "udp", dst_port)
                self.throttled += 1
                return
            persona = self.core.persona_for(src_ip)
            service = UDP_SERVICES.get(
                dst_port, REG.service_for(dst_port) or f"udp/{dst_port}")
            session = self.core.new_session(src_ip, src_port, dst_port, "udp", service, persona)
            if session is None:
                return
            session.emit("CONNECT", {"dest_port": dst_port, "service": service, "udp": True},
                         confidence=1.0)
            self.sessions[key] = (session, time.time())
        else:
            self.sessions[key] = (session, time.time())
        if getattr(session, "exhausted", False) is True:
            self.core.sessions.end(session, "resource_limit")
            self.sessions.pop(key, None)
            return
        session.add_bytes(inb=len(data))
        handler = udp_sim.HANDLERS.get(dst_port)
        ctx = _UDPCtx(session, session.persona, self.core, src_ip, src_port, dst_port)
        if dst_port not in METADATA_UDP:
            session.emit("PROBE", {"protocol": "udp", "dest_port": dst_port,
                                   "size": len(data),
                                   "payload_b64": base64.b64encode(data).decode("ascii")})
        reply = None
        try:
            if handler is not None:
                reply = handler(data, ctx)
            else:
                # generic UDP: record and stay silent
                reply = None
        except Exception as exc:
            note(self.core, "handler_error", "udp", dst_port)
            session.emit("ERROR", {"detail": f"udp handler: {exc}"})
        if reply:
            sent = self._send_reply(src_ip, src_port, dst_ip, dst_port, reply)
            if sent:
                session.add_bytes(outb=sent)
        session.touch()

    def _send_reply(self, src_ip, src_port, dst_ip, dst_port, payload: bytes):
        if isinstance(payload, str):
            payload = payload.encode("utf-8", "replace")
        key = (dst_ip, dst_port)
        s = self.reply_socks.get(key)
        if s is None:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
                except OSError:
                    pass
                s.bind((dst_ip, dst_port))
                s.setblocking(False)
                if len(self.reply_socks) >= 128:
                    self.reply_socks.pop(next(iter(self.reply_socks))).close()
                self.reply_socks[key] = s
            except OSError as exc:
                if s is not None:
                    s.close()
                log.debug("udp reply socket %s:%s failed: %s", dst_ip, dst_port, exc)
                return
        try:
            return s.sendto(payload, (src_ip, src_port))
        except OSError:
            pass

    def _sweep(self):
        t = time.time()
        if t - self.last_sweep < 10:
            return
        self.last_sweep = t
        for key, (session, last) in list(self.sessions.items()):
            if t - last > 90 or session.closed:
                self.core.sessions.end(session, "udp_idle")
                self.sessions.pop(key, None)
