"""Simulator registry."""
from __future__ import annotations

from .base import Ctx


class Registry:
    def __init__(self):
        self.tcp: dict[int, tuple] = {}
        self.tcp_service: dict[int, str] = {}
        self.default = None

    def register(self, port: int, fn, service: str):
        self.tcp[int(port)] = fn
        self.tcp_service[int(port)] = service

    def register_default(self, fn):
        self.default = fn

    def get(self, port: int):
        return self.tcp.get(int(port), self.default)

    def service_for(self, port: int) -> str | None:
        return self.tcp_service.get(int(port))

    def ports(self) -> list[int]:
        return sorted(self.tcp)


REG = Registry()

# Import order defines precedence (later registrations override earlier ones).
from . import http, ftp, telnet, mail, db, windows, misc, mqtt, extra, udp, generic, mc  # noqa: E402

http.register(REG)
ftp.register(REG)
telnet.register(REG)
mail.register(REG)
db.register(REG)
windows.register(REG)
misc.register(REG)
mqtt.register(REG)
extra.register(REG)
generic.register(REG)
mc.register(REG)

from . import mc_protocols, telemetry  # noqa: E402

# These receive only bounded metadata. Keep explicit backend mappings authoritative.
METADATA_TCP = {**telemetry.TCP, 25566: (mc_protocols.classic_handler, "minecraft-classic"),
                25585: (mc_protocols.management_handler, "minecraft-msmp")}
METADATA_UDP = {**telemetry.UDP, 4445: (mc_protocols.lan_handler, "minecraft-lan")}
for _port, (_fn, _service) in METADATA_TCP.items():
    REG.register(_port, _fn, _service)
udp.HANDLERS.update({port: fn for port, (fn, _) in METADATA_UDP.items()})
UDP_SERVICES = {25565: "minecraft-query", 19132: "bedrock", 19133: "bedrock",
                **{port: name for port, (_, name) in METADATA_UDP.items()}}

udp.HANDLERS.update(extra.UDP_HANDLERS)
udp.HANDLERS.update(mc.UDP_HANDLERS)

# DNS over TCP
REG.register(53, udp.dns_tcp_handler, "dns")

# A few extra well-known protocol aliases / alternate ports
REG.register(2525, mail.smtp_handler, "smtp")
REG.register(3307, db.mysql_handler, "mysql")
REG.register(5433, db.postgres_handler, "postgresql")
REG.register(6380, db.redis_handler, "redis")
REG.register(26379, db.redis_handler, "redis-sentinel")
REG.register(27018, db.mongodb_handler, "mongodb")
REG.register(27019, db.mongodb_handler, "mongodb")
REG.register(9094, db.kafka_handler, "kafka")
REG.register(5269, misc.xmpp_handler, "xmpp")
REG.register(5671, db.amqp_handler, "amqps")
REG.register(5223, misc.xmpp_handler, "xmpps")

# Direct SSH listener owns these ports and is excluded from the nftables redirect.
for _p in (22, 2222, 830):
    REG.tcp_service[_p] = "ssh"

# Optional third-party simulator plugins (hp/plugins/*.py).
try:
    from ..sdk import load_plugins
    load_plugins(REG)
except Exception:
    pass
