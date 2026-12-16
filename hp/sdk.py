"""Simulator SDK metadata, maturity ratings and plugin loader."""
from __future__ import annotations

import importlib
from pathlib import Path

# service -> (display name, protocols, maturity, description)
META = {
    "ssh": ("SSH Shell", ["ssh", "sftp", "scp", "netconf"], "S3",
            "高交互假 shell、exec、SFTP、NETCONF 子系统"),
    "http": ("HTTP/HTTPS 应用", ["http", "https", "websocket"], "S3",
             "品牌化 Web 应用、登录捕获、上传、WebShell、WebSocket"),
    "ftp": ("FTP", ["ftp"], "S2", "登录、PASV/PORT、虚拟文件系统、上传"),
    "telnet": ("Telnet", ["telnet"], "S2", "登录与虚拟 shell"),
    "smtp": ("SMTP", ["smtp", "smtps"], "S2", "认证、邮件 DATA、附件落盘"),
    "pop3": ("POP3", ["pop3", "pop3s"], "S2", "登录与邮箱列表"),
    "imap": ("IMAP", ["imap", "imaps"], "S2", "LOGIN/AUTHENTICATE、邮箱与 FETCH"),
    "managesieve": ("ManageSieve", ["sieve"], "S1", "SASL PLAIN 与能力列表"),
    "mysql": ("MySQL/MariaDB", ["mysql"], "S2", "握手、认证材料、查询结果"),
    "postgresql": ("PostgreSQL", ["postgresql"], "S2", "clear-text 认证捕获与查询"),
    "mssql": ("MSSQL", ["tds"], "S1", "PRELOGIN/LOGIN7 认证与失败响应"),
    "oracle": ("Oracle TNS", ["tns"], "S1", "TNS CONNECT/REFUSE"),
    "redis": ("Redis", ["redis"], "S2", "PING/AUTH/INFO/CONFIG/KEYS 与写 Webshell 检测"),
    "memcached": ("Memcached", ["memcached"], "S1", "stats/get/set"),
    "mongodb": ("MongoDB", ["mongodb"], "S1", "OP_MSG isMaster/hello"),
    "amqp": ("RabbitMQ AMQP", ["amqp", "amqps"], "S2", "Connection.Start/Tune/Open、SASL PLAIN"),
    "kafka": ("Kafka", ["kafka"], "S1", "ApiVersions/Metadata"),
    "mqtt": ("MQTT", ["mqtt", "mqtts"], "S2", "CONNECT 认证、订阅/发布、PING"),
    "smb": ("SMB2", ["smb2"], "S1", "Negotiate/SessionSetup/NTLM challenge"),
    "rdp": ("RDP", ["rdp"], "S1", "X.224 协商与 mstshash 捕获"),
    "ldap": ("LDAP", ["ldap", "ldaps"], "S2", "Bind/搜索与 rootDSE"),
    "kerberos": ("Kerberos", ["kerberos"], "S1", "PREAUTH_REQUIRED 错误"),
    "vnc": ("VNC", ["rfb"], "S1", "RFB 3.8 与 VNC 认证挑战"),
    "msrpc": ("MSRPC", ["dcerpc"], "S1", "Bind ACK"),
    "rpcbind": ("RPCbind", ["rpc"], "S1", "DUMP 程序列表"),
    "nfs": ("NFS", ["nfs"], "S1", "RPC NULL/程序探测"),
    "rsync": ("rsync", ["rsync"], "S1", "模块列表"),
    "rtsp": ("RTSP", ["rtsp"], "S2", "OPTIONS/DESCRIBE/SETUP/PLAY 与 SDP"),
    "bgp": ("BGP", ["bgp"], "S1", "OPEN/KEEPALIVE"),
    "iscsi": ("iSCSI", ["iscsi"], "S0", "Login Response"),
    "afp": ("AFP", ["afp"], "S0", "AFP3.4 banner"),
    "xmpp": ("XMPP", ["xmpp"], "S1", "SASL PLAIN"),
    "irc": ("IRC", ["irc"], "S2", "注册/频道/PASS 捕获"),
    "minecraft": ("Minecraft Java", ["minecraft"], "S1", "握手、状态、Ping、登录拒绝"),
    "minecraft-proxy": ("Minecraft 代理", ["minecraft", "proxy-v1", "proxy-v2"], "S1", "可选代理头与 Java 握手"),
    "minecraft-rcon": ("Minecraft RCON", ["rcon"], "S1", "模拟控制台"),
    "bedrock": ("Minecraft 基岩版", ["raknet"], "S1", "UDP 状态与协商"),
    "minecraft-query": ("Minecraft Query", ["query"], "S1", "挑战与状态"),
    "minecraft-lan": ("Minecraft LAN", ["lan"], "S0", "被动公告识别"),
    "minecraft-classic": ("Minecraft Classic", ["classic"], "S1", "首包识别与拒绝"),
    "minecraft-msmp": ("Minecraft 管理协议", ["websocket", "json-rpc"], "S1", "只读发现与状态模拟"),
    "gearman": ("Gearman", ["gearman"], "S1", "只读管理查询与有限回显"),
    "beanstalkd": ("Beanstalkd", ["beanstalkd"], "S1", "只读队列统计与列表"),
    "semtech-udp": ("Semtech UDP", ["semtech-udp"], "S1", "上行包与轮询确认"),
    "netflow": ("NetFlow", ["netflow-v5", "netflow-v9"], "S0", "流量导出报文结构统计"),
    "ipfix": ("IPFIX", ["ipfix"], "S0", "数据集与模板集计数"),
    "dns": ("DNS", ["dns"], "S2", "A/PTR/MX/TXT、TCP/UDP"),
    "snmp": ("SNMP", ["snmp"], "S1", "GET/GetResponse、community 捕获"),
    "ntp": ("NTP", ["ntp"], "S1", "时间应答"),
    "dhcp": ("DHCP", ["dhcp"], "S1", "OFFER"),
    "tftp": ("TFTP", ["tftp"], "S0", "RRQ 错误响应"),
    "radius": ("RADIUS", ["radius"], "S1", "Access-Request 解析/Reject"),
    "sip": ("SIP", ["sip"], "S2", "REGISTER/OPTIONS、UDP/TCP/TLS"),
    "coap": ("CoAP", ["coap"], "S1", "2.05 Content"),
    "ssdp": ("SSDP/UPnP", ["ssdp"], "S1", "M-SEARCH 响应"),
    "mdns": ("mDNS", ["mdns"], "S1", "本地名称应答"),
    "syslog": ("Syslog", ["syslog"], "S0", "UDP 日志接收"),
    "socks5": ("SOCKS5", ["socks5"], "S1", "方法协商/用户名密码捕获"),
    "pptp": ("PPTP", ["pptp"], "S1", "Start-Control-Connection"),
    "modbus": ("Modbus/TCP", ["modbus"], "S1", "功能码与异常响应"),
    "iec104": ("IEC 60870-5-104", ["iec104"], "S1", "STARTDT/TESTFR"),
    "dnp3": ("DNP3", ["dnp3"], "S1", "链路层 ACK"),
    "ethernet-ip": ("EtherNet/IP", ["enip"], "S1", "ListIdentity"),
    "opcua": ("OPC UA", ["opcua"], "S1", "HEL/ACK/ERR"),
    "s7comm": ("Siemens S7comm", ["s7"], "S1", "ISO-TSAP Connection Confirm"),
    "dicom": ("DICOM", ["dicom"], "S1", "A-ASSOCIATE-RJ"),
    "tacacs": ("TACACS+", ["tacacs"], "S1", "认证请求/拒绝"),
    "zookeeper": ("ZooKeeper", ["zookeeper"], "S1", "四字命令"),
    "stomp": ("STOMP", ["stomp"], "S1", "CONNECTED/RECEIPT"),
    "git": ("Git daemon", ["git"], "S1", "upload-pack 引用广告"),
    "cassandra": ("Cassandra", ["cql"], "S1", "STARTUP/OPTIONS/ERROR"),
    "bolt": ("Neo4j Bolt", ["bolt"], "S0", "版本握手"),
    "teamspeak": ("TeamSpeak Query", ["ts3"], "S1", "TS3 banner/命令"),
    "jetdirect": ("JetDirect", ["raw-print", "http"], "S1", "RAW 打印与 9100 HTTP 分流"),
    "ajp13": ("AJP13", ["ajp"], "S0", "CPING/CPONG"),
    "nrpe": ("NRPE", ["nrpe"], "S1", "版本响应"),
    "zabbix": ("Zabbix trapper", ["zabbix"], "S1", "ZBXD 协议"),
    "graphite": ("Graphite", ["graphite"], "S0", "明文指标接收"),
    "svn": ("Subversion", ["svn"], "S0", "协议欢迎/成功"),
    "cvs": ("CVS pserver", ["cvs"], "S0", "I LOVE YOU banner"),
    "mgcp": ("MGCP", ["mgcp"], "S0", "200 OK"),
    "h323": ("H.323", ["h323"], "S0", "连接探测"),
    "sccp": ("SCCP", ["sccp"], "S0", "连接探测"),
    "nvr": ("NVR 私有协议", ["dahua/xmeye"], "S0", "连接探测"),
    "rtmp": ("RTMP", ["rtmp"], "S0", "握手"),
    "openvpn": ("OpenVPN TCP", ["openvpn"], "S0", "操作码探测"),
    "unknown": ("通用端口画像", ["mixed"], "S0", "任意端口确定性服务画像"),
    "generic": ("通用低交互", ["mixed"], "S0", "未识别流量记录"),
}

RATING_ORDER = {"S3": 3, "S2": 2, "S1": 1, "S0": 0}


def catalog(reader) -> list[dict]:
    from .sim import REG, UDP_SERVICES
    groups: dict[str, list[int]] = {}
    for port, svc in REG.tcp_service.items():
        groups.setdefault(svc or "unknown", []).append(int(port))
    # UDP services are separate in udp.HANDLERS; annotate common ports.
    udp_ports = {"dns": [53], "snmp": [161, 162], "ntp": [123], "dhcp": [67, 68],
                 "tftp": [69], "radius": [1812, 1813, 1645, 1646], "sip": [5060, 5061],
                 "coap": [5683, 5684], "ssdp": [1900], "mdns": [5353],
                 "syslog": [514], "stun": [3478, 3479], "gelf": [12201],
                 "statsd": [8125], "collectd": [25826], "ipmi": [623],
                 "netbios-ns": [137], "netbios-dgm": [138], "llmnr": [5355],
                 "ws-discovery": [3702], "bacnet": [47808]}
    for port, service in UDP_SERVICES.items():
        groups.setdefault(service, []).append(port)
    for svc, ports in udp_ports.items():
        groups.setdefault(svc, []).extend(ports)
    try:
        counts = {r["service_id"]: r for r in reader.q(
            "SELECT service_id, COUNT(*) n, MAX(ts) last FROM events "
            "WHERE ts > strftime('%s','now') - 86400 GROUP BY service_id")}
    except Exception:
        counts = {}
    out = []
    for svc, ports in sorted(groups.items()):
        name, protocols, rating, desc = META.get(
            svc, (svc, [svc], "S0", "协议模拟器"))
        c = counts.get(svc, {})
        out.append({
            "service": svc, "name": name, "protocols": protocols,
            "ports": sorted(set(ports)), "rating": rating,
            "rating_value": RATING_ORDER.get(rating, 0),
            "description": desc, "events_24h": int(c.get("n", 0)),
            "last_event": c.get("last"),
            "health": "up" if ports else "unknown",
        })
    out.sort(key=lambda x: (-x["rating_value"], x["service"]))
    return out


def load_plugins(reg) -> list[str]:
    """Load optional third-party simulators from hp/plugins/*.py.

    A plugin module must expose ``register(reg)`` and may expose ``META`` (dict)
    which is merged into sdk.META by service name.
    """
    loaded = []
    base = Path(__file__).resolve().parent / "plugins"
    if not base.exists():
        return loaded
    for f in sorted(base.glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"hp.plugins.{f.stem}")
            meta = getattr(mod, "META", None)
            if isinstance(meta, dict):
                for k, v in meta.items():
                    META.setdefault(k, v)
            if hasattr(mod, "register"):
                mod.register(reg)
                loaded.append(f.stem)
        except Exception:
            continue
    return loaded
