"""Structured Minecraft observations for the authenticated console only."""
from __future__ import annotations

import ipaddress
import json
import re
import time
from contextlib import closing

CHANNELS = {"java": "Java 版", "proxy": "Java 代理", "bedrock": "基岩版",
            "query": "Query", "rcon": "RCON", "panel": "管理面板",
            "map": "地图与统计", "ws": "WebSocket"}
RESULTS = {"seen": "收到", "reply": "已响应", "allowed": "模拟通过", "denied": "拒绝",
           "invalid": "格式异常", "incomplete": "未完成", "ignored": "未响应",
           "missing": "未找到", "error": "处理错误", "closed": "结束"}
ACTIONS = {
    "handshake": "握手", "legacy": "旧版探测", "status": "服务器状态", "ping": "延迟探测",
    "direct_ping": "直接 Ping", "login": "登录开始", "frame": "数据帧", "end": "会话汇总",
    "challenge": "挑战请求", "basic": "基本查询", "full": "完整查询", "token": "挑战校验",
    "open1": "连接协商一", "open2": "连接协商二", "game": "游戏数据报", "unknown": "未知消息",
    "auth": "认证", "command": "控制台命令", "response": "对端响应",
    "panel_login": "面板登录", "power": "电源控制", "console": "控制台访问",
    "directory": "文件列表", "write": "文件写入请求", "files": "文件管理",
    "schedules": "定时任务", "backups": "备份访问", "resources": "资源监控", "socket": "连接票据请求",
    "account": "账户与角色", "nodes": "节点信息", "instances": "实例列表与详情",
    "overview": "概览", "system": "系统信息", "map_config": "地图配置",
    "world": "世界状态", "tiles": "地图片段", "players": "玩家列表", "markers": "地图标记",
    "graphs": "统计图表", "maps": "地图目录", "page": "页面访问", "api": "其他接口",
    "upgrade": "协议升级", "text": "文本帧", "pong": "Pong", "close": "关闭帧",
}
FIELDS = {
    "version": "协议号", "server_version": "模拟协议号", "same_version": "版本一致",
    "port": "声明端口", "port_match": "端口相符", "intent": "请求状态",
    "host_bytes": "地址字节", "host_kind": "地址类型", "extra_parts": "扩展段数",
    "forge": "模组标记", "name_length": "名称长度", "standard_name": "常规名称",
    "uuid_field": "名称后至少 16 字节", "extra_bytes": "剩余字节", "online": "模拟在线",
    "max_players": "模拟人数上限", "elapsed_ms": "会话耗时 ms", "handler_ms": "处理 ms",
    "wait_ms": "等待下一包 ms", "request_bytes": "请求字节", "response_bytes": "响应字节",
    "packet_id": "包 ID", "declared": "声明长度", "mtu": "协商 MTU", "magic_ok": "魔数匹配",
    "category": "命令分类", "authenticated": "已认证",
    "attempts": "认证次数", "accepted": "模拟通过次数", "commands": "命令次数",
    "blocked": "未认证命令数", "parts": "分片数", "reason": "原因", "tls": "TLS",
    "depth": "路径层数", "body_format": "正文格式", "app": "应用", "method": "方法", "status": "响应码", "params": "参数种类数",
    "opcode": "操作码", "masked": "掩码", "frames": "已读包数",
}
APPS = ("pterodactyl", "pelican", "pterodactyl-wings", "crafty", "mcsmanager", "multicraft",
        "amp", "mineos", "dynmap", "bluemap", "plan")
ENUMS = {
    "channel": CHANNELS, "action": ACTIONS, "result": RESULTS, "app": APPS,
    "body_format": ("JSON", "表单", "多段表单", "文本", "其他"),
    "method": ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"),
    "host_kind": ("IPv4", "IPv6", "域名或主机名", "空", "非标准"),
    "forge": ("FML", "FML2", "FML3", "无"),
    "category": ("玩家查询", "服务信息", "插件查询", "权限管理", "玩家管理", "服务控制",
                 "世界设置", "消息", "帮助", "其他"),
    "reason": ("长度错误", "包体不全", "包头不全", "无效握手", "未知状态", "未收到后续包",
               "非预期包", "白名单", "魔数错误", "校验失败", "连接中断", "无效名称",
               "无效整数", "空连接", "帧格式错误", "模拟器异常"),
}


def clean(data):
    """Allow only bounded numbers, booleans and enumerated strings in both directions."""
    if not isinstance(data, dict):
        return {}
    result = {}
    for k, v in data.items():
        if k in ENUMS:
            if isinstance(v, str) and v in ENUMS[k]:
                result[k] = v
        elif k in FIELDS and type(v) in (int, bool) and -(2**32) <= v < 2**53:
            result[k] = v
    return result


def record(ctx, channel, action, result="seen", **fields):
    data = clean(dict(channel=channel, action=action, result=result, **fields))
    ctx.session.emit("MC_ACTIVITY", data)


def elapsed(start):
    return max(0, int((time.monotonic()-start)*1000))


def host_kind(raw):
    if not raw:
        return "空"
    try:
        text = raw.decode("ascii")
    except UnicodeError:
        return "非标准"
    try:
        return "IPv" + str(ipaddress.ip_address(text.strip("[]")).version)
    except ValueError:
        return "域名或主机名" if re.fullmatch(r"[a-zA-Z0-9_.-]+", text) else "非标准"


def command_category(command):
    word = command.strip().lower().lstrip("/").split(None, 1)
    name = word[0].rsplit(":", 1)[-1] if word else ""
    for group, names in (
        ("玩家查询", ("players", "list", "banlist")), ("服务信息", ("version", "tps", "status")),
        ("插件查询", ("plugins", "pl")), ("权限管理", ("op", "deop", "whitelist")),
        ("玩家管理", ("kick", "ban", "pardon", "tp", "give")), ("服务控制", ("stop", "save-all", "reload")),
        ("世界设置", ("weather", "gamerule", "difficulty", "time", "seed")),
        ("消息", ("say", "tell", "msg")), ("帮助", ("help", "?")),
    ):
        if name in names:
            return group
    return "其他"


def web_action(path):
    p = path.lower().strip("/")
    if p == "api/settings" or p == "standalone/dynmap_config.json":
        return "map_config"
    if p == "api/client":
        return "instances"
    if p.startswith("api/live/"):
        return "players"
    for suffix, action in (
        ("marker.json", "markers"), ("schedules", "schedules"),
        ("files/list", "directory"), ("files/write", "write"), ("settings.json", "map_config"),
        ("configuration", "map_config"), ("players.json", "players"), ("markers.json", "markers"),
        ("login", "panel_login"), ("power", "power"), ("command", "console"),
        ("commands", "console"), ("console", "console"), ("websocket", "socket"),
        ("getstatus", "resources"), ("getinstances", "instances"),
    ):
        if p == suffix or p.endswith("/" + suffix):
            return action
    tokens = set(p.split("/"))
    for name, words in (
        ("tiles", ("tiles",)), ("world", ("world", "dynmap_world.json")), ("players", ("players",)),
        ("markers", ("markers",)), ("graphs", ("graph",)), ("maps", ("maps",)),
        ("resources", ("resources", "stats")), ("backups", ("backups", "backup")),
        ("files", ("files",)), ("account", ("users", "account", "roles")),
        ("nodes", ("nodes",)), ("overview", ("overview",)), ("system", ("system",)),
        ("instances", ("server", "servers", "instance", "instances")),
    ):
        if tokens.intersection(words):
            return name
    return "api" if p.startswith(("api/", "v1/")) else "page"


def web_start(ctx, app, req):
    ctx.mc_request = None
    if app not in APPS:
        return
    method = req["method"]
    content = req["headers"].get("content-type", "").partition(";")[0].strip().lower()
    body_format = {"application/json": "JSON", "application/x-www-form-urlencoded": "表单",
                   "multipart/form-data": "多段表单", "text/plain": "文本"}.get(content, "其他")
    ctx.mc_request = (time.monotonic(), web_action(req["path"]), {
        "body_format": body_format if req["body"] else None,
        "depth": sum(bool(part) for part in req["path"].split("/")),
        "app": app, "tls": bool(ctx.tls), "method": method if method in ENUMS["method"] else "OTHER",
        "request_bytes": len(req["body"]), "params": len(req.get("query") or {}),
    })


def web_finish(ctx, status, size):
    if not getattr(ctx, "mc_request", None):
        return
    start, action, fields = ctx.mc_request
    ctx.mc_request = None
    channel = "map" if fields["app"] in ("dynmap", "bluemap", "plan") else "panel"
    if status == 101:
        channel, action = "ws", "upgrade"
    result = ("error" if status >= 500 else "denied" if status in (401,403) else
              "missing" if status == 404 else "invalid" if status >= 400 else "reply")
    if "authenticated" in fields:
        action = "panel_login"
        if status < 500:
            result = "allowed" if fields["authenticated"] else "denied"
    record(ctx, channel, action, result, **fields, status=status,
           response_bytes=size, handler_ms=elapsed(start))


def activity(reader, query):
    """A bounded, stable read of the MC-only event index. No raw event output."""
    def arg(name):
        return query.get(name, [""])[0]

    hours = int(arg("hours") or 24)
    take = int(arg("limit") or 50)
    if hours not in (1, 24, 168, 720) or not 1 <= take <= 100:
        raise ValueError("range")
    end = int(arg("until") or time.time_ns() // 1_000_000 + 1)
    if not 0 < end <= int(time.time()*1000) + 1000:
        raise ValueError("until")
    where = ["event_type='MC_ACTIVITY'", "ts>=?", "ts<=?", "json_valid(data)"]
    values = [end/1000-hours*3600, end/1000]
    for key in ("channel", "action", "result", "app", "category"):
        value = arg(key)
        if value:
            if value not in ENUMS[key]:
                raise ValueError(key)
            where.append(f"json_extract(data,'$.{key}')=?")
            values.append(value)
    if arg("ip"):
        where.append("source_ip=?")
        values.append(str(ipaddress.ip_address(arg("ip"))))
    if arg("session"):
        if not re.fullmatch(r"ses_[0-9a-f]{20}", arg("session")):
            raise ValueError("session")
        where.append("session_id=?")
        values.append(arg("session"))
    for key, column, upper in (("port", "dest_port", 65535), ("version", "json_extract(data,'$.version')", 2**32-1)):
        if arg(key):
            n = int(arg(key))
            if not (1 if key == "port" else 0) <= n <= upper:
                raise ValueError(key)
            where.append(column+"=?")
            values.append(n)
    matches = " FROM events WHERE " + " AND ".join(where)
    after = arg("before")
    if after and not re.fullmatch(r"[1-9][0-9]{0,17}", after):
        raise ValueError("before")
    with closing(reader.conn()) as db:
        db.execute("PRAGMA busy_timeout=1500")
        deadline = time.monotonic()+3
        db.set_progress_handler(lambda: time.monotonic()>deadline, 10000)
        db.execute("BEGIN")
        summary = dict(db.execute("""SELECT COUNT(*) n, COUNT(DISTINCT session_id) sessions,
            COUNT(DISTINCT source_ip) sources,
            COUNT(*) FILTER (WHERE json_extract(data,'$.result')='reply') replies,
            COUNT(*) FILTER (WHERE json_extract(data,'$.result') IN ('invalid','incomplete','error')) anomalies,
            COUNT(*) FILTER (WHERE json_extract(data,'$.result')='denied') denied""" + matches, values).fetchone())
        if after:
            matches += """ AND (ts,rowid)<(SELECT ts,rowid FROM events
                            WHERE event_type='MC_ACTIVITY' AND rowid=?)"""
            values.append(int(after))
        rows = db.execute("SELECT rowid AS cursor,ts,session_id,source_ip,dest_port,protocol,data" +
                          matches + " ORDER BY ts DESC, rowid DESC LIMIT ?", (*values, take+1)).fetchall()
    items = []
    for row in rows[:take]:
        item = dict(row)
        item["data"] = clean(json.loads(item["data"]))
        items.append(item)
    return {"items": items, "summary": summary, "until": end,
            "next": str(items[-1]["cursor"]) if len(rows)>take else None,
            "labels": {"channel": CHANNELS, "action": ACTIONS, "result": RESULTS,
                       "fields": FIELDS, "app": {app: app for app in APPS},
                       "category": {c: c for c in ENUMS["category"]}}}
