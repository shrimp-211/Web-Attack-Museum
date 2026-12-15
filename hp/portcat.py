"""Full-port service catalog (1-65535).

The raw table is derived from nmap-services (port/protocol/service/frequency).
Every port can be looked up: assigned ports carry the observed service names and
a common open-source software default; unassigned ports are labelled by their
IANA range (well-known / user / dynamic-private) instead of inventing a service.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# Common service name -> (software, note).  Only well-known mappings are listed;
# other assigned services keep their nmap service name and no guessed product.
SOFTWARE = {
    "http": ("nginx", "HTTP server"),
    "http-alt": ("nginx", "alternate HTTP"),
    "http-proxy": ("squid", "HTTP proxy"),
    "https": ("nginx", "TLS HTTP"),
    "ssh": ("OpenSSH", "SSH server"),
    "ftp": ("vsftpd", "FTP server"),
    "ftp-data": ("vsftpd", "FTP data"),
    "smtp": ("Postfix", "SMTP server"),
    "smtps": ("Postfix", "SMTP over TLS"),
    "submission": ("Postfix", "mail submission"),
    "pop3": ("Dovecot", "POP3 server"),
    "pop3s": ("Dovecot", "POP3 over TLS"),
    "imap": ("Dovecot", "IMAP server"),
    "imaps": ("Dovecot", "IMAP over TLS"),
    "domain": ("BIND", "DNS server"),
    "dns": ("BIND", "DNS server"),
    "telnet": ("telnetd", "telnet server"),
    "mysql": ("MySQL/MariaDB", "database"),
    "postgresql": ("PostgreSQL", "database"),
    "ms-sql-s": ("Babelfish/Microsoft SQL Server", "TDS database"),
    "oracle": ("Oracle TNS listener", "Oracle database listener"),
    "redis": ("Redis", "key-value store"),
    "memcache": ("Memcached", "cache"),
    "mongodb": ("MongoDB", "document database"),
    "mqtt": ("Mosquitto", "MQTT broker"),
    "amqp": ("RabbitMQ", "message broker"),
    "kafka": ("Kafka", "event stream"),
    "ldap": ("OpenLDAP", "directory"),
    "ldaps": ("OpenLDAP", "LDAP over TLS"),
    "kerberos": ("MIT Kerberos", "KDC"),
    "rdp": ("xrdp", "Remote Desktop"),
    "ms-wbt-server": ("xrdp", "Remote Desktop"),
    "vnc": ("TigerVNC", "VNC server"),
    "rfb": ("TigerVNC", "VNC server"),
    "socks": ("Dante", "SOCKS proxy"),
    "ntp": ("chrony", "time service"),
    "snmp": ("net-snmp", "SNMP agent"),
    "tftp": ("tftpd-hpa", "TFTP server"),
    "bootps": ("ISC DHCP/dnsmasq", "DHCP server"),
    "bootpc": ("ISC DHCP/dnsmasq", "DHCP client"),
    "rsync": ("rsync", "file sync"),
    "nfs": ("nfs-kernel-server", "NFS"),
    "rpcbind": ("rpcbind", "portmapper"),
    "netbios-ns": ("Samba", "NetBIOS name service"),
    "netbios-ssn": ("Samba", "SMB/NetBIOS session"),
    "microsoft-ds": ("Samba", "SMB"),
    "sip": ("Kamailio", "SIP"),
    "rtsp": ("MediaMTX", "RTSP"),
    "irc": ("InspIRCd", "IRC"),
    "xmpp-client": ("Prosody", "XMPP client"),
    "xmpp-server": ("Prosody", "XMPP server"),
    "isakmp": ("strongSwan", "IPsec IKE"),
    "openvpn": ("OpenVPN", "VPN"),
    "pptp": ("pptpd", "PPTP VPN"),
    "l2tp": ("xl2tpd", "L2TP"),
    "modbus": ("pymodbus", "Modbus/TCP"),
    "ethernet-ip": ("OpENer", "EtherNet/IP"),
    "opcua": ("open62541", "OPC UA"),
    "s7comm": ("Snap7", "Siemens S7"),
    "iec104": ("lib60870", "IEC 60870-5-104"),
    "dnp3": ("opendnp3", "DNP3"),
    "dicom": ("Orthanc", "DICOM"),
    "ipp": ("CUPS", "printing"),
    "docker": ("Docker Engine", "container API"),
    "kubernetes": ("kube-apiserver", "Kubernetes API"),
    "etcd-client": ("etcd", "key-value store"),
    "consul": ("Consul", "service discovery"),
    "elasticsearch": ("Elasticsearch", "search"),
    "kibana": ("Kibana", "dashboard"),
    "zookeeper": ("ZooKeeper", "coordination"),
    "kafka": ("Kafka", "event stream"),
    "zabbix-agent": ("Zabbix agent", "monitoring"),
    "nrpe": ("Nagios NRPE", "monitoring"),
    "bgp": ("FRRouting", "BGP"),
    "radius": ("FreeRADIUS", "RADIUS"),
    "tacacs": ("tac_plus", "TACACS+"),
    "minecraft": ("PaperMC", "Minecraft"),
    "rtmp": ("SRS", "RTMP"),
    "stun": ("coturn", "STUN/TURN"),
    "syslog": ("rsyslog", "syslog"),
    "git": ("git-daemon", "Git"),
    "svn": ("Subversion", "SVN"),
    "cvs": ("CVS", "CVS"),
    "sieve": ("Dovecot Pigeonhole", "ManageSieve"),
    "wsd": ("wsdd", "WS-Discovery"),
    "mdns": ("Avahi", "mDNS"),
    "llmnr": ("systemd-resolved", "LLMNR"),
}

RANGE_NOTE = {
    "reserved": "reserved / invalid port",
    "well-known": "IANA well-known range, no registered service in catalog",
    "user": "IANA user range, no registered service in catalog",
    "dynamic": "IANA dynamic/private range (49152-65535), no standard service",
}


def _category(port: int) -> str:
    if port <= 0:
        return "reserved"
    if port <= 1023:
        return "well-known"
    if port <= 49151:
        return "user"
    return "dynamic"


class PortCatalog:
    def __init__(self, core=None):
        self.core = core
        self.by_port: dict[int, list[dict]] = {}
        self._load()

    def _load(self):
        candidates = []
        if self.core is not None:
            candidates.append(Path(self.core.paths.config) / "port_catalog_raw.json")
        candidates.append(Path(__file__).resolve().parent.parent / "config" / "port_catalog_raw.json")
        raw = None
        for p in candidates:
            if p.exists():
                try:
                    raw = json.loads(p.read_text(encoding="utf-8"))
                    break
                except Exception:
                    raw = None
        if not raw:
            return
        for r in raw:
            try:
                port = int(r["p"])
                proto = str(r.get("t", "tcp")).lower()
                if proto not in ("tcp", "udp", "sctp"):
                    continue
                svc = str(r.get("s", "")).strip().lower()
                entry = {"service": svc, "protocol": proto,
                         "frequency": float(r.get("f", 0) or 0)}
                soft = SOFTWARE.get(svc)
                if soft:
                    entry["software"], entry["software_note"] = soft
                self.by_port.setdefault(port, []).append(entry)
            except Exception:
                continue
        for entries in self.by_port.values():
            entries.sort(key=lambda e: (e["protocol"] != "tcp", -e["frequency"], e["service"]))

    def lookup(self, port: int) -> dict:
        port = int(port)
        entries = self.by_port.get(port, [])
        primary = entries[0] if entries else None
        cat = _category(port)
        if primary:
            service = primary["service"]
            assigned = service not in ("", "unknown")
            software = primary.get("software")
            note = primary.get("software_note", "")
        else:
            service = ""
            assigned = False
            software = None
            note = ""
        return {
            "port": port,
            "assigned": assigned,
            "category": cat,
            "service": service or "unassigned",
            "software": software,
            "note": note or RANGE_NOTE.get(cat, ""),
            "protocols": entries[:8],
            "source": "nmap-services" if entries else "IANA range",
        }

    def search(self, query: str = "", limit: int = 100) -> list[dict]:
        q = (query or "").strip().lower()
        try:
            limit = max(1, min(int(limit), 500))
        except Exception:
            limit = 100
        if not q:
            ports = sorted(self.by_port.keys(), key=lambda p: (-max(
                e["frequency"] for e in self.by_port[p]), p))
            return [self.lookup(p) for p in ports[:limit]]
        out = []
        seen = set()
        if re.fullmatch(r"\d+", q):
            port = int(q)
            if 0 <= port <= 65535:
                out.append(self.lookup(port))
                seen.add(port)
            if len(out) >= limit:
                return out
        for port in sorted(self.by_port):
            if port in seen:
                continue
            item = self.lookup(port)
            hay = f"{port} {item['service']} {item['software'] or ''}".lower()
            if q in hay:
                out.append(item)
                seen.add(port)
                if len(out) >= limit:
                    break
        return out

    def summary(self) -> dict:
        assigned = [p for p, e in self.by_port.items()
                    if any(x["service"] not in ("", "unknown") for x in e)]
        with_software = [p for p in assigned if self.lookup(p)["software"]]
        return {
            "ports_total": 65536,
            "ports_with_catalog": len(self.by_port),
            "ports_assigned": len(assigned),
            "ports_with_software": len(with_software),
            "dynamic_range": [49152, 65535],
            "source": "nmap-services (port/protocol/service/frequency)",
        }
