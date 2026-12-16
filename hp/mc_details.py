"""Bounded, passive classifiers. Only fixed labels and counts leave this module."""
from __future__ import annotations

import json
from urllib.parse import parse_qs

# These describe requests, including ones for which the simulator returns 404.
# Adding a label never registers a route or invokes the requested operation.
WEB_ACTIONS = {
    "read_file": "文件读取", "download_file": "文件下载", "upload_file": "文件上传",
    "delete_file": "文件删除", "rename_file": "文件重命名", "copy_file": "文件复制",
    "mkdir": "目录创建", "compress": "文件压缩", "extract": "文件解压",
    "chmod": "文件权限", "pull_file": "远程文件导入",
    "backup_create": "创建备份", "backup_delete": "删除备份", "backup_restore": "恢复备份",
    "backup_download": "下载备份", "backup_lock": "切换备份锁",
    "schedule_run": "执行定时任务", "schedule_tasks": "任务步骤",
    "databases": "数据库管理", "allocations": "网络分配", "startup": "启动配置",
    "subusers": "协作用户", "activity": "审计活动", "reinstall": "实例重装",
    "versions": "版本列表", "plugins": "插件管理", "mods": "模组管理",
    "logs": "查看日志", "properties": "服务器属性", "worlds": "世界管理",
    "whitelist": "白名单管理", "bans": "封禁列表", "operators": "管理员列表",
    "server_start": "启动实例", "server_stop": "停止实例", "server_restart": "重启实例",
    "server_kill": "强制停止实例", "api_browser": "接口目录",
    "map_tile": "地图瓦片", "map_texture": "地图纹理", "map_settings": "单图配置",
    "map_update": "地图增量请求", "player_stats": "玩家统计详情",
    "ws_auth": "WS 认证消息", "ws_stats": "WS 资源订阅", "ws_logs": "WS 日志订阅",
    "ws_command": "WS 控制台输入", "ws_power": "WS 电源请求",
}
FILE_KINDS = ("服务器配置", "访问控制", "插件", "模组", "世界存档", "玩家数据", "日志",
              "备份或压缩包", "运行库", "启动脚本", "其他")
POWER = {"start": "启动", "stop": "停止", "restart": "重启", "kill": "强制停止"}
DIMENSIONS = ("主世界", "下界", "末地", "其他")
FILE_ACTIONS = {
    "contents": "read_file", "read": "read_file", "download": "download_file",
    "upload": "upload_file", "delete": "delete_file", "rename": "rename_file",
    "copy": "copy_file", "create-folder": "mkdir", "compress": "compress",
    "decompress": "extract", "chmod": "chmod", "pull": "pull_file",
    "list": "directory", "write": "write",
}
RESOURCES = {
    "databases": "databases", "allocations": "allocations", "startup": "startup",
    "activity": "activity", "reinstall": "reinstall", "versions": "versions",
    "plugins": "plugins", "mods": "mods", "logs": "logs", "properties": "properties",
    "worlds": "worlds", "whitelist": "whitelist", "bans": "bans", "ops": "operators",
}
WS_ACTIONS = {"auth": "ws_auth", "send stats": "ws_stats", "send logs": "ws_logs",
              "send command": "ws_command", "set state": "ws_power"}


def file_kind(value):
    parts = value.lower().replace("\\", "/").strip("/").split("/")
    name = parts[-1]
    if name in ("server.properties", "bukkit.yml", "spigot.yml", "paper.yml", "velocity.toml",
                "paper-global.yml", "paper-world-defaults.yml", "eula.txt"):
        return "服务器配置"
    if name in ("ops.json", "whitelist.json", "banned-players.json", "banned-ips.json"):
        return "访问控制"
    if "playerdata" in parts or "advancements" in parts or "stats" in parts:
        return "玩家数据"
    if "logs" in parts or name.endswith((".log", ".log.gz")):
        return "日志"
    if "backups" in parts or name.endswith((".tar", ".tar.gz", ".tgz", ".zip", ".7z")):
        return "备份或压缩包"
    if "plugins" in parts:
        return "插件"
    if "mods" in parts:
        return "模组"
    if name == "level.dat" or name.endswith(".mca") or "region" in parts or "world" in parts:
        return "世界存档"
    if name.endswith((".sh", ".bat", ".cmd", ".ps1")):
        return "启动脚本"
    if name.endswith(".jar") or "libraries" in parts:
        return "运行库"
    return "其他"


def _body_object(req):
    body = req["body"]
    if not body or len(body) > 16384 or req.get("body_truncated"):
        return {}
    try:
        content = req["headers"].get("content-type", "").partition(";")[0].strip().lower()
        if content == "application/json":
            obj = json.loads(body.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        if content == "application/x-www-form-urlencoded":
            return {k: v[0] for k, v in parse_qs(body.decode(), max_num_fields=64).items()}
    except (ValueError, RecursionError):
        pass
    return {}


def _map(app, parts, fields):
    if app == "plan":
        if parts[:2] == ["v1", "players"] and len(parts) > 2:
            return "player_stats"
        return None
    world = ""
    if parts[:2] == ["up", "world"] and len(parts) > 2:
        world = parts[2]
    elif parts[0] in ("tiles", "maps") and len(parts) > 1:
        world = parts[1]
    elif parts[:2] == ["api", "live"] and len(parts) > 2:
        world = parts[2]
    if world:
        fields["dimension"] = {"world": "主世界", "overworld": "主世界",
                               "world_nether": "下界", "the_nether": "下界",
                               "world_the_end": "末地", "the_end": "末地"}.get(world, "其他")
    if app == "dynmap" and parts[:2] == ["up", "world"] and len(parts) == 4:
        if parts[3].isascii() and parts[3].isdigit() and parts[3].strip("0"):
            return "map_update"
    if parts[0] in ("tiles", "maps"):
        if parts[-1] == "settings.json":
            return "map_settings"
        if "textures" in parts:
            return "map_texture"
        if parts[-1].endswith((".png", ".jpg", ".webp", ".prbm", ".prbm.gz")):
            return "map_tile"
    return None


def web_details(app, req, default):
    path = req["path"].lower().strip("/")
    parts = path.split("/")
    method = req["method"]
    fields = {}
    if app in ("dynmap", "bluemap", "plan"):
        return _map(app, parts, fields) or default, fields
    if path == "apibrowser.html":
        return "api_browser", fields
    if not path.startswith(("api/", "v1/")):
        return default, fields

    if app == "mcsmanager" and parts[1] in ("protected_instance", "instance"):
        signal = {"open": "start"}.get(parts[-1], parts[-1])
        if signal in POWER:
            return "server_" + signal, {"power": POWER[signal]}
        if parts[-1] == "outputlog":
            return "logs", fields
    # Skip the variable server ID so its value cannot masquerade as a resource.
    resource = parts[1:]
    for i, token in enumerate(parts[:4]):
        if token in ("servers", "instances", "server", "instance"):
            resource = parts[i+2:]
            break
    if not resource:
        return "instances", fields
    last = resource[-1]
    if "files" in resource:
        action = FILE_ACTIONS.get(last, "files")
        # Never interpret a file write's body as a form or a command.
        body = _body_object(req) if action in ("compress", "delete_file", "rename_file",
                                                "mkdir", "copy_file", "chmod", "extract") else {}
        if isinstance(body.get("files"), list):
            fields["file_count"] = len(body["files"])
        for key in ("file", "directory", "root", "location"):
            value = (req.get("query", {}).get(key) or [None])[0] or body.get(key)
            if isinstance(value, str) and 0 < len(value) <= 2048:
                fields["file_kind"] = file_kind(value)
                break
        return action, fields
    if "backups" in resource:
        tail = resource[resource.index("backups")+1:]
        if not tail and method == "POST":
            return "backup_create", fields
        if len(tail) == 1 and method == "DELETE":
            return "backup_delete", fields
        if len(tail) == 2:
            return {"restore": "backup_restore", "download": "backup_download",
                    "lock": "backup_lock"}.get(last, "backups"), fields
        return "backups", fields
    if "schedules" in resource:
        if last == "execute":
            return "schedule_run", fields
        return ("schedule_tasks" if "tasks" in resource else "schedules"), fields
    if last == "power":
        signal = _body_object(req).get("signal")
        if isinstance(signal, str) and signal in POWER:
            fields["power"] = POWER[signal]
    if "users" in resource and "servers" in parts:
        return "subusers", fields
    if last in POWER and any(t in parts for t in ("server", "servers", "instance", "instances")):
        return "server_" + last, {"power": POWER[last]}
    for word in resource:
        if word in RESOURCES:
            return RESOURCES[word], fields
    return default, fields


def websocket_details(opcode, payload):
    action = {1: "text", 8: "close", 9: "ping", 10: "pong"}[opcode]
    fields = {}
    if opcode == 8 and len(payload) >= 2:
        fields["close_code"] = int.from_bytes(payload[:2], "big")
        fields["close_reason_bytes"] = len(payload)-2
    if opcode != 1 or len(payload) > 16384:
        return action, fields
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return action, fields
    if isinstance(obj, dict):
        event, args = obj.get("event"), obj.get("args")
        if isinstance(event, str):
            action = WS_ACTIONS.get(event, action)
        if isinstance(args, list):
            fields["arg_count"] = len(args)
            if action == "ws_power" and args and isinstance(args[0], str) and args[0] in POWER:
                fields["power"] = POWER[args[0]]
    return action, fields
