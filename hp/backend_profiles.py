"""Fixed, opt-in Docker profiles. Only routing and budgets are user editable."""
from __future__ import annotations

from . import labpolicy

# name -> (default public TCP port, Docker definition)
PROFILES = {
    "caddy": (18090, {
        "image": "caddy:2-alpine", "container_port": 8080,
        "command": ["caddy", "file-server", "--root", "/usr/share/caddy", "--listen", ":8080"],
        "user": "65534:65534",
    }),
    "apache": (18091, {
        "image": "httpd:2.4-alpine", "container_port": 80,
        "tmpfs": ["/usr/local/apache2/logs:rw,noexec,nosuid,nodev,size=4m"],
        "caps": ["NET_BIND_SERVICE", "SETUID", "SETGID"],
        "pids": 128, "memory": "96m",
    }),
    "nats": (4222, {
        "image": "nats:2.12-alpine", "container_port": 4222,
        "command": ["nats-server", "--port", "4222"], "server_first": True,
        "user": "65534:65534",
    }),
    "valkey": (6380, {
        "image": "valkey/valkey:8.1-alpine", "container_port": 6379,
        "user": "valkey", "command": [
            "valkey-server", "--save", "", "--appendonly", "no",
            "--maxmemory", "32mb", "--maxmemory-policy", "allkeys-lru",
            "--user", "default", "reset", "on", "nopass", "~*", "+get", "+exists", "+ping", "+hello",
        ],
    }),
}

# default, minimum, maximum and console label
TUNING = {
    "acquire_timeout": (25, 1, 600, "等待启动（秒）"),
    "connect_timeout": (6, 1, 60, "连接超时（秒）"),
    "proxy_idle_timeout": (600, 5, 86400, "双向空闲超时（秒）"),
    "buffer_bytes": (65536, 1024, 262144, "转发缓冲（字节）"),
    "failure_cooldown": (30, 0, 3600, "启动失败冷却（秒）"),
    "sweep_interval": (30, 1, 3600, "回收检查间隔（秒）"),
    "max_connections_per_service": (0, 0, 10000, "每服务并发上限（0 不限）"),
}


def defaults():
    return {**{k: v[0] for k, v in TUNING.items()},
            "profiles": {name: {"enabled": False, "ports": [port], "ttl": 1800}
                         for name, (port, _) in PROFILES.items()}}


def integer(value, lo, hi, key):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"{key} 应为 {lo} 至 {hi} 的整数")
    return value


def options(cfg, settings, definitions, port_map):
    """Validate without mutating any live routes. Never forward raw Docker options."""
    from .config import DEFAULTS
    from .sim.http import DEDICATED, SHARED

    result = defaults()
    for key, (default, lo, hi, _) in TUNING.items():
        result[key] = integer(cfg.get(key, default), lo, hi, key)
    custom = cfg.get("profiles", {})
    if not isinstance(custom, dict) or custom.keys() - PROFILES.keys():
        raise ValueError("profiles 只能包含内置服务")
    blocked = set(map(int, labpolicy.PORTS)) | set(DEDICATED) | {25565, 25575, 25577}
    for field in ("reserved_ports", "dedicated_app_ports", "ssh_direct_ports"):
        blocked.update(map(int, settings.get(field, DEFAULTS[field])))
    for field in ("admin_ssh_port", "tcp_proxy_port", "udp_proxy_port", "metrics_port"):
        blocked.add(int(settings.get(field, DEFAULTS[field])))
    blocked.add(int(settings.get("web", {}).get("port", DEFAULTS["web"]["port"])))
    lo, hi = map(int, settings.get("ftp_pasv_ports", DEFAULTS["ftp_pasv_ports"]))
    blocked.update(port_map)
    for definition in definitions.values():
        if definition.get("enabled", True):
            blocked.update(int(p) for p in definition.get("ports", []))
    for name, item in result["profiles"].items():
        patch = custom.get(name, {})
        if not isinstance(patch, dict) or patch.keys() - item.keys():
            raise ValueError(f"{name} 只支持 enabled、ports 和 ttl")
        item.update(patch)
        if type(item["enabled"]) is not bool:
            raise ValueError(f"{name}.enabled 必须为布尔值")
        integer(item["ttl"], 60, 604800, f"{name}.ttl")
        ports = item["ports"]
        if not isinstance(ports, list) or not 1 <= len(ports) <= 16:
            raise ValueError(f"{name} 需要 1 至 16 个端口")
        if item["enabled"] and name in definitions:
            raise ValueError(f"{name} 与现有后端重名")
        for port in ports:
            integer(port, 1, 65535, f"{name}.ports")
            if item["enabled"]:
                if port in SHARED and name in ("nats", "valkey"):
                    raise ValueError(f"{name} 不能绑定 HTTP 共享端口 {port}")
                if port in blocked or lo <= port <= hi:
                    raise ValueError(f"{name} 端口 {port} 已占用或保留")
                blocked.add(port)
        if len(set(ports)) != len(ports):
            raise ValueError(f"{name} 的端口重复")
    return result


def install(config, definitions, port_map):
    for name, item in config["profiles"].items():
        if name in definitions:
            continue
        definitions[name] = {
            "network": "hp-profile-" + name, "profile": True, "read_only": True,
            "memory": "64m", "cpus": "0.25", "pids": 64,
            **PROFILES[name][1], **item,
        }
        if item["enabled"]:
            port_map.update(dict.fromkeys(item["ports"], name))
