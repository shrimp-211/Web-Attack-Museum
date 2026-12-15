"""Dynamic protocol detection and short-lived port routing for unknown ports."""
from __future__ import annotations

import re
import struct
import threading
import time

from .util import campaign_id, now, rand_id

HTTP_PREFIXES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ",
                 b"PATCH ", b"CONNECT ", b"TRACE ")

# services whose server sends the first bytes
SERVER_FIRST = {"ftp", "smtp", "pop3", "imap", "managesieve", "mysql", "vnc",
                "telnet", "ssh", "irc", "rtsp", "rsync", "afp"}

ALIASES = {
    "https": "http", "http2": "http", "tls": "tls",
    "smb2": "smb", "cifs": "smb", "sqlserver": "mssql", "tds": "mssql",
    "postgres": "postgresql", "pgsql": "postgresql", "rfb": "vnc",
    "amqps": "amqp", "mqtts": "mqtt", "imaps": "imap", "pop3s": "pop3",
    "smtps": "smtp", "imap4": "imap", "cql": "cassandra", "bolt": "bolt",
    "ethernet/ip": "ethernet-ip", "enip": "ethernet-ip",
    "iec104": "iec104", "iec-104": "iec104", "opc-ua": "opcua",
    "opcua": "opcua", "s7comm": "s7comm", "s7": "s7comm",
    "dicom": "dicom", "tacacs+": "tacacs", "zookeeper": "zookeeper",
    "stomp": "stomp", "git": "git", "cassandra": "cassandra",
    "managesieve": "managesieve", "sieve": "managesieve",
    "rtsp": "rtsp", "rtsps": "rtsp", "sip": "sip", "xmpp": "xmpp",
    "ldap": "ldap", "ldaps": "ldap", "kerberos": "kerberos",
    "rdp": "rdp", "vnc": "vnc", "redis": "redis", "memcached": "memcached",
    "mongodb": "mongodb", "mongo": "mongodb", "amqp": "amqp", "kafka": "kafka",
    "mqtt": "mqtt", "dns": "dns", "snmp": "snmp", "ntp": "ntp",
    "dhcp": "dhcp", "tftp": "tftp", "radius": "radius", "coap": "coap",
    "ssdp": "ssdp", "syslog": "syslog", "socks5": "socks5", "socks": "socks5",
    "pptp": "pptp", "modbus": "modbus", "dnp3": "dnp3", "ethernet-ip": "ethernet-ip",
    "ajp13": "ajp13", "ajp": "ajp13", "nrpe": "nrpe", "zabbix": "zabbix",
    "graphite": "graphite", "svn": "svn", "cvs": "cvs", "mgcp": "mgcp",
    "h323": "h323", "sccp": "sccp", "rtmp": "rtmp", "openvpn": "openvpn",
    "teamspeak": "teamspeak", "jetdirect": "jetdirect", "nfs": "nfs",
    "rpcbind": "rpcbind", "iscsi": "iscsi", "afp": "afp", "rsync": "rsync",
    "minecraft": "minecraft", "irc": "irc", "telnet": "telnet", "ftp": "ftp",
    "ssh": "ssh", "smtp": "smtp", "pop3": "pop3", "imap": "imap",
    "mysql": "mysql", "postgresql": "postgresql", "mssql": "mssql",
    "oracle": "oracle", "http": "http", "unknown": "unknown",
}


def _service_list() -> list[str]:
    from .sim import REG
    names = set(REG.tcp_service.values())
    names.discard("ssh")
    names.update({"ssh", "http", "ftp", "smtp", "pop3", "imap", "mysql",
                  "postgresql", "mssql", "oracle", "redis", "memcached",
                  "mongodb", "mqtt", "smb", "rdp", "ldap", "vnc", "sip",
                  "stomp", "cassandra", "zookeeper", "modbus", "opcua",
                  "s7comm", "dicom", "tacacs", "git"})
    return sorted(names)


class DynamicRouter:
    SERVER_FIRST = SERVER_FIRST

    def __init__(self, core):
        self.core = core
        self.ttl = float(core.settings.get("dynamic_route_ttl", 300))
        self.map: dict[int, dict] = {}
        self.lock = threading.Lock()

    # ---- detection -------------------------------------------------------
    def detect(self, prefix: bytes, port: int) -> dict | None:
        p = prefix or b""
        low = p.lower()
        if not p:
            return None
        if p.startswith(HTTP_PREFIXES):
            return self._hit("http", 0.99, "http_request")
        if p.startswith(b"SSH-"):
            return self._hit("ssh", 0.99, "ssh_banner")
        if p.startswith(b"\x16\x03"):
            return self._hit("tls", 0.9, "tls_client_hello")
        if p.startswith((b"\xfeSMB", b"\xffSMB")):
            return self._hit("smb", 0.99, "smb_header")
        if p.startswith(b"RFB "):
            return self._hit("vnc", 0.98, "rfb_banner")
        if p.startswith(b"\x03\x00") and len(p) >= 6 and p[5] == 0xE0:
            return self._hit("rdp", 0.95, "x224_connection_request")
        if len(p) >= 8 and struct.unpack("!I", p[:4])[0] >= 8:
            if struct.unpack("!I", p[4:8])[0] == 196608:
                return self._hit("postgresql", 0.95, "pg_startup")
        if len(p) >= 4 and p[:2] == b"\x00\x00" and 1 <= struct.unpack("!H", p[2:4])[0] <= 260:
            return self._hit("modbus", 0.65, "modbus_mbap")
        if p.startswith((b"*", b"+", b"$", b":")) and (b"\r\n" in p or len(p) >= 8):
            return self._hit("redis", 0.75, "resp")
        if low.startswith((b"ehlo ", b"helo ", b"mail from:", b"rcpt to:", b"auth ")):
            return self._hit("smtp", 0.95, "smtp_command")
        if low.startswith((b"capability", b"a1 ", b"a2 ", b"a3 ", b"a4 ", b"a5 ")):
            return self._hit("imap", 0.8, "imap_command")
        if low.startswith((b"connect\n", b"stomp\n", b"send\n", b"subscribe\n", b"disconnect\n")):
            return self._hit("stomp", 0.9, "stomp_frame")
        if low.startswith((b"register sip:", b"options sip:", b"invite sip:", b"bye sip:")):
            return self._hit("sip", 0.95, "sip_request")
        if low.startswith((b"options rtsp://", b"describe rtsp://", b"setup rtsp://", b"play rtsp://")):
            return self._hit("rtsp", 0.95, "rtsp_request")
        if low.startswith(b"nick "):
            return self._hit("irc", 0.8, "irc_nick")
        if p.startswith(b"\x05") and len(p) >= 2:
            return self._hit("socks5", 0.85, "socks5_greeting")
        if p.startswith(b"\x10") and len(p) >= 2:
            return self._hit("mqtt", 0.7, "mqtt_connect")
        if low.startswith((b"get ", b"set ", b"stats", b"version")) and port == 11211:
            return self._hit("memcached", 0.8, "memcached_command")
        if p.startswith(b"<?xml") or p.startswith(b"<stream"):
            if b"jabber" in low or b"stream" in low:
                return self._hit("xmpp", 0.7, "xmpp_stream")
        if p[0] == 0x30 and len(p) >= 4 and p[2] == 0x02:
            return self._hit("ldap", 0.45, "ldap_ber")
        if len(p) >= 4:
            try:
                first = int(p[:4], 16)
                if 4 <= first <= 8192 and p[4:].startswith((b"git-upload-pack", b"git-receive-pack")):
                    return self._hit("git", 0.95, "git_pktline")
            except Exception:
                pass
        # FTP/POP3 USER/PASS is ambiguous without a port hint; leave it to LLM.
        if port in (21, 2121) and low.startswith((b"user ", b"pass ")):
            return self._hit("ftp", 0.8, "ftp_command")
        if port in (110, 995) and low.startswith((b"user ", b"pass ")):
            return self._hit("pop3", 0.8, "pop3_command")
        return None

    def _hit(self, service: str, confidence: float, reason: str) -> dict:
        return {"service": service, "confidence": confidence, "reason": reason}

    # ---- handler lookup --------------------------------------------------
    def normalize(self, service: str) -> str | None:
        if not service:
            return None
        s = ALIASES.get(str(service).strip().lower(), str(service).strip().lower())
        return s

    def handler_for(self, service: str):
        s = self.normalize(service)
        if not s:
            return None
        if s == "ssh":
            from .sim.sshproxy import ssh_proxy_handler
            return ssh_proxy_handler
        from .sim import REG
        for port, svc in REG.tcp_service.items():
            if svc == s and REG.tcp.get(port) is not None:
                return REG.tcp[port]
        return None

    def deployed(self, service: str) -> bool:
        return self.handler_for(service) is not None

    # ---- temporary routing ----------------------------------------------
    def remember(self, port: int, service: str, *, confidence: float,
                 source: str, reason: str = "") -> dict:
        s = self.normalize(service) or service
        entry = {"port": int(port), "service": s, "confidence": float(confidence),
                 "source": source, "reason": reason, "detected_at": time.time(),
                 "expires_at": time.time() + self.ttl, "hits": 0}
        with self.lock:
            self.map[int(port)] = entry
        return entry

    def lookup(self, port: int) -> dict | None:
        with self.lock:
            e = self.map.get(int(port))
            if not e:
                return None
            if e["expires_at"] <= time.time():
                self.map.pop(int(port), None)
                return None
            e["hits"] += 1
            return dict(e)

    def clear(self):
        with self.lock:
            self.map.clear()

    def list(self) -> list[dict]:
        t = time.time()
        with self.lock:
            for k in [k for k, v in self.map.items() if v["expires_at"] <= t]:
                self.map.pop(k, None)
            return [dict(v) for v in sorted(self.map.values(), key=lambda x: x["port"])]

    # ---- recording -------------------------------------------------------
    def record(self, session, detection: dict, source: str, *, provider: str = "",
               model: str = "") -> str:
        service = self.normalize(detection.get("service")) or detection.get("service")
        confidence = float(detection.get("confidence", 0.5))
        reason = detection.get("reason", "")
        eid = session.emit(
            "PROBE",
            {"kind": "protocol_detected", "service": service,
             "confidence": confidence, "source": source,
             "provider": provider, "model": model, "reason": reason[:300]},
            service=service, confidence=confidence)
        try:
            self.core.bus.insert_detection({
                "detection_id": rand_id("det_", 16), "ts": now(),
                "session_id": session.id, "source_ip": session.source_ip,
                "dest_port": session.dest_port, "service": service,
                "confidence": confidence, "source": source,
                "provider": provider, "model": model,
                "reason": reason[:500], "event_id": eid,
            })
        except Exception:
            pass
        return eid
