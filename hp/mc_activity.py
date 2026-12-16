"""Structured Minecraft observations for the authenticated console only."""
from __future__ import annotations

import ipaddress
import json
import re
import time
from contextlib import closing

from .guard_log import note
from . import mc_details

CHANNELS = {"msmp": "服务端管理 RPC", "classic": "Classic", "lan": "局域网公告",
            "java": "Java 版", "proxy": "Java 代理", "bedrock": "基岩版",
            "query": "Query", "rcon": "RCON", "panel": "管理面板",
            "map": "地图与统计", "ws": "WebSocket"}
RESULTS = {"seen": "收到", "reply": "已响应", "allowed": "模拟通过", "denied": "拒绝",
           "invalid": "格式异常", "incomplete": "未完成", "ignored": "未响应",
           "missing": "未找到", "error": "处理错误", "closed": "结束"}
ACTIONS = {
    "proxy_v1": "PROXY v1 头", "proxy_v2": "PROXY v2 头", "announce": "局域网公告",
    "identify": "Classic 识别", "rpc": "管理 RPC", "discover": "方法发现",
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
ACTIONS.update(mc_details.WEB_ACTIONS)
ACTIONS.update({
    "transfer": "服务器转移意图", "open_ping": "开放连接探测", "pong_peer": "对端离线响应",
    "open_reply1": "对端协商响应一", "open_reply2": "对端协商响应二",
    "incompatible": "协议不兼容通知", "ack": "确认数据报", "nack": "否认数据报",
    "connected": "连接态数据报", "already_connected": "已连接通知",
    "server_full": "连接已满通知", "banned": "连接拒绝通知",
})
END_CAUSES = {"handler_end": "处理结束", "idle_timeout": "空闲超时", "udp_idle": "UDP 空闲",
              "resource_limit": "资源限制", "shutdown": "服务关闭", "cancelled": "任务取消", "error": "处理出错", "closed": "连接结束"}
FIELDS = {
    "motd_bytes": "公告字节", "cpe": "Classic 扩展标记",
    "engine": "模拟服务端", "instance_state": "模拟实例状态", "instance_found": "实例匹配",
    "step": "会话序号", "previous": "上一动作", "gap_ms": "间隔 ms", "streak": "连续同类次数",
    "prior_seen": "已见前置步骤", "prior_ms": "距前置步骤 ms",
    "observations": "活动条数", "action_count": "动作种类", "repeats": "相邻同类次数",
    "last_action": "最后动作", "active_ms": "首末活动跨度 ms", "max_gap_ms": "最长间隔 ms",
    "invalid_count": "异常条数", "denied_count": "拒绝条数", "reply_count": "响应条数",
    "measured_in": "已计请求字节", "measured_out": "已计响应字节", "end_cause": "结束原因",
    "file_kind": "文件类别", "file_count": "目标项数", "power": "电源动作", "dimension": "维度",
    "close_code": "关闭码", "close_reason_bytes": "关闭说明字节", "arg_count": "参数数量",
    "chunked": "分块传输", "body_truncated": "正文限长截断", "path_encoded": "路径含转义",
    "intent_name": "握手意图", "version_relation": "协议号比较", "legacy_type": "旧版格式",
    "host_labels": "主机名段数", "trailing_dot": "末尾点号", "host_utf8": "地址编码有效",
    "name_utf8": "名称编码有效", "name_bytes": "名称字节", "name_ascii": "名称为 ASCII",
    "login_tail": "登录附加字段", "status_wait_ms": "等待状态请求 ms", "login_wait_ms": "等待登录包 ms",
    "phase": "处理阶段", "query_type": "查询类型", "query_form": "查询格式",
    "padding_ok": "填充有效", "mtu_offered": "模拟端提供 MTU", "address_family": "地址族",
    "padded_bytes": "附加填充字节", "reply_id": "响应包 ID", "packet_family": "数据包类别",
    "command_index": "命令序号", "namespaced": "含命名空间", "leading_slash": "带前导斜线",
    "has_selector": "包含目标选择器", "known_command": "模拟器已识别", "response_empty": "空回复",
    "re_auth": "重复认证", "auth_changed": "认证状态改变", "max_denied_run": "最长连续认证拒绝",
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
    "engine": ("paper", "forge"), "instance_state": ("running", "starting", "stopped"),
    "previous": ACTIONS, "last_action": ACTIONS, "end_cause": (*END_CAUSES.values(), "其他"),
    "file_kind": mc_details.FILE_KINDS, "power": tuple(mc_details.POWER.values()),
    "dimension": mc_details.DIMENSIONS, "intent_name": ("状态查询", "登录", "转移", "未知"),
    "version_relation": ("相同", "更低", "更高", "负值"),
    "legacy_type": ("短请求", "扩展请求", "带频道标记", "其他"),
    "login_tail": ("无", "不足 16 字节", "恰好 16 字节", "多于 16 字节"),
    "phase": ("握手", "状态", "登录", "延迟探测", "帧头", "长度", "掩码", "载荷"),
    "query_form": ("基本", "完整", "挑战", "其他"),
    "address_family": ("IPv4", "IPv6", "其他"),
    "packet_family": ("探测", "协商", "连接态", "通知", "游戏", "其他"),
    "channel": CHANNELS, "action": ACTIONS, "result": RESULTS, "app": APPS,
    "body_format": ("JSON", "表单", "多段表单", "文本", "其他"),
    "method": ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"),
    "host_kind": ("IPv4", "IPv6", "域名或主机名", "空", "非标准"),
    "forge": ("FML", "FML2", "FML3", "无"),
    "category": ("玩家查询", "服务信息", "插件查询", "权限管理", "玩家管理", "服务控制",
                 "存档管理", "计分板", "实体管理", "方块操作", "物品管理", "传送", "游戏模式",
                 "数据包", "性能诊断", "进度", "队伍", "边界管理", "经验与效果",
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


class Trace:
    """One bounded accumulator per session. Never keeps payloads or identities."""

    def __init__(self):
        self.first = self.last = None
        self.count = self.repeats = self.streak = 0
        self.invalid = self.denied = self.replies = 0
        self.requests = self.responses = self.max_gap = 0
        self.previous = self.channel = self.app = None
        self.actions = set()
        self.steps = {}

    def observe(self, data):
        now = time.monotonic()
        if self.first is None:
            self.first = now
        channel, action, result = data["channel"], data["action"], data["result"]
        if self.previous:
            gap = max(0, int((now-self.last)*1000))
            data.update(previous=self.previous, gap_ms=gap)
            self.max_gap = max(self.max_gap, gap)
        if self.previous == action and self.channel == channel and self.app == data.get("app"):
            self.streak += 1
            self.repeats += 1
            data["streak"] = self.streak
        else:
            self.streak = 1
        # Relate only steps observed in this UDP session. No cookie or client ID
        # is retained. This is an observation, not proof of protocol validity.
        precursor = {"basic": "challenge", "full": "challenge", "token": "challenge",
                     "open2": "open1", "game": "open2"}.get(action)
        if precursor:
            data["prior_seen"] = precursor in self.steps
            if precursor in self.steps:
                data["prior_ms"] = max(0, int((now-self.steps[precursor])*1000))
        if result == "reply" and action in ("challenge", "open1", "open2"):
            self.steps[action] = now
            if action == "open1":
                self.steps.pop("open2", None)
        self.count += 1
        data["step"] = self.count
        self.previous, self.channel, self.app = action, channel, data.get("app")
        self.actions.add(action)
        self.invalid += result in ("invalid", "incomplete", "error")
        self.denied += result == "denied"
        self.replies += result == "reply"
        self.requests += data.get("request_bytes", 0)
        self.responses += data.get("response_bytes", 0)
        self.last = now

    def summary(self):
        return dict(observations=self.count, action_count=len(self.actions),
                    repeats=self.repeats, last_action=self.previous, app=self.app,
                    active_ms=max(0, int((self.last-self.first)*1000)) if self.count else 0,
                    max_gap_ms=self.max_gap,
                    invalid_count=self.invalid, denied_count=self.denied, reply_count=self.replies,
                    measured_in=self.requests, measured_out=self.responses)


def finish(session, reason="handler_end", **fields):
    """Used by both explicit protocol endings and the session expiry path."""
    trace = getattr(session, "_mc_trace", None)
    if not trace or getattr(session, "_mc_ended", False):
        return
    session._mc_ended = True
    data = trace.summary()
    data.update(fields)
    data.update(channel=trace.channel, action="end", result="closed",
                end_cause=END_CAUSES.get(reason, "其他"))
    session.emit("MC_ACTIVITY", clean(data))


def record(ctx, channel, action, result="seen", **fields):
    session = ctx.session
    if getattr(session, "_mc_ended", False) or getattr(session, "closed", False):
        return
    if action == "end":
        if not getattr(session, "_mc_trace", None):
            session._mc_trace = Trace()
            session._mc_trace.channel = channel
        finish(session, **fields)
        return
    data = clean(dict(channel=channel, action=action, result=result, **fields))
    if not {"channel", "action", "result"} <= data.keys():
        return
    if result in ("invalid", "incomplete", "denied", "error"):
        reason = "mc_invalid" if result == "error" else "mc_"+result
        transport = getattr(session, "protocol", "udp" if channel in ("lan", "bedrock", "query") else "tcp")
        note(getattr(ctx, "core", None), reason, transport, getattr(ctx, "dest_port", getattr(ctx, "dst_port", None)))
    trace = getattr(session, "_mc_trace", None)
    if trace is None:
        session._mc_trace = trace = Trace()
    trace.observe(data)
    session.emit("MC_ACTIVITY", data)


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
        ("存档管理", ("save-all", "save-on", "save-off")),
        ("计分板", ("scoreboard", "trigger")), ("队伍", ("team", "teammsg", "tm")),
        ("实体管理", ("summon", "kill", "ride", "attribute")),
        ("方块操作", ("setblock", "fill", "clone", "fillbiome", "place")),
        ("物品管理", ("item", "give", "clear", "loot", "enchant")),
        ("传送", ("teleport", "tp", "spreadplayers", "spawnpoint", "setworldspawn")),
        ("游戏模式", ("gamemode", "defaultgamemode", "spectate")),
        ("数据包", ("datapack", "function", "schedule")),
        ("性能诊断", ("debug", "spark", "perf", "timings", "tick", "mspt")),
        ("进度", ("advancement", "recipe")), ("边界管理", ("worldborder", "forceload")),
        ("经验与效果", ("experience", "xp", "effect", "particle")),
        ("玩家查询", ("players", "list", "banlist")), ("服务信息", ("version", "tps", "status")),
        ("插件查询", ("plugins", "pl")), ("权限管理", ("op", "deop", "whitelist")),
        ("玩家管理", ("kick", "ban", "pardon", "ban-ip", "pardon-ip")), ("服务控制", ("stop", "restart", "reload")),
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
    action, details = mc_details.web_details(app, req, web_action(req["path"]))
    ctx.mc_request = (time.monotonic(), action, {
        **details,
        "chunked": req["headers"].get("transfer-encoding", "").lower() == "chunked",
        "body_truncated": bool(req.get("body_truncated")),
        "path_encoded": "%" in req.get("raw_target", "").partition("?")[0],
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


# Fixed SQL fragments only. An absent field on an older event never counts as false.
FOCUS = {
    "summary": ("会话汇总", "json_extract(data,'$.action')='end'"),
    "anomaly": ("异常与未完成", "json_extract(data,'$.result') IN ('invalid','incomplete','error')"),
    "unresolved": ("实例未匹配", "json_extract(data,'$.instance_found')=0"),
    "repeat": ("连续同类动作", "json_extract(data,'$.streak')>=2"),
    "prior": ("未见前置步骤", "json_extract(data,'$.prior_seen')=0"),
    "mismatch": ("协议号或端口不符", "(json_extract(data,'$.same_version')=0 OR json_extract(data,'$.port_match')=0)"),
    "reauth": ("重复认证", "json_extract(data,'$.re_auth')=1"),
    "control": ("控制台与电源请求", """json_extract(data,'$.action') IN
               ('console','command','power','ws_command','ws_power','server_start','server_stop',
                'server_restart','server_kill','reinstall')"""),
    "file": ("文件与备份请求", """json_extract(data,'$.action') IN
            ('files','read_file','download_file','upload_file','delete_file','rename_file',
             'copy_file','mkdir','compress','extract','chmod','pull_file','directory','write',
             'backups','backup_create','backup_delete','backup_restore','backup_download','backup_lock')"""),
}
FILTERS = ("channel", "action", "result", "app", "category", "reason", "method", "file_kind",
           "power", "dimension", "intent_name", "forge", "end_cause", "packet_family", "phase", "engine")


def filter_labels():
    labels = {"fields": FIELDS, "focus": {k: v[0] for k, v in FOCUS.items()}}
    for key in FILTERS:
        options = ENUMS[key]
        labels[key] = options if isinstance(options, dict) else {v: v for v in options}
    labels["engine"] = {"paper": "Paper", "forge": "Forge"}
    return labels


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
    focus = arg("focus")
    if focus:
        if focus not in FOCUS:
            raise ValueError("focus")
        where.append(FOCUS[focus][1])
    for key in FILTERS:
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
    for key, column, lower, upper in (("port", "dest_port", 1, 65535),
                                      ("version", "json_extract(data,'$.version')", 0, 2**32-1),
                                      ("status", "json_extract(data,'$.status')", 100, 599)):
        if arg(key):
            n = int(arg(key))
            if not lower <= n <= upper:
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
            "labels": filter_labels()}
