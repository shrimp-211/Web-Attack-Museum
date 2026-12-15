"""QQ bot ecosystem personas: OneBot v11 HTTP API and bot web panels.

Covers NapCat, LLOneBot, Lagrange.OneBot, Koishi, NoneBot2, Yunzai-Bot,
AstrBot and the generic OneBot HTTP surface.  No real QQ account is used.
"""
from __future__ import annotations

import secrets
import time

from . import v3common as c

BOT_UIN = 10001
BOT_NICK = "运维小助手"
GROUPS = [
    {"group_id": 732145901, "group_name": "服务器运维群", "member_count": 48,
     "max_member_count": 200},
    {"group_id": 618203447, "group_name": "Minecraft 玩家交流", "member_count": 127,
     "max_member_count": 500},
    {"group_id": 902334118, "group_name": "内网通知", "member_count": 12,
     "max_member_count": 50},
]
FRIENDS = [
    {"user_id": 285601144, "nickname": "林工", "remark": "运维负责人"},
    {"user_id": 174920335, "nickname": "Chen Wei", "remark": "开发"},
    {"user_id": 336712809, "nickname": "backup-bot", "remark": ""},
]
MEMBERS = [
    {"user_id": 285601144, "nickname": "林工", "card": "林工", "role": "owner"},
    {"user_id": 174920335, "nickname": "Chen Wei", "card": "", "role": "admin"},
    {"user_id": 336712809, "nickname": "backup-bot", "card": "", "role": "member"},
    {"user_id": BOT_UIN, "nickname": BOT_NICK, "card": "bot", "role": "member"},
]


def _ok(data=None, retcode: int = 0, status: str = "ok", message: str = "") -> dict:
    return {"status": status, "retcode": retcode, "data": data, "message": message}


def _failure(retcode: int, message: str) -> dict:
    return _ok(None, retcode=retcode, status="failed", message=message)


def _id(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value < 2**63 else None
    if isinstance(value, str) and len(value) <= 19 and value.isascii() and value.isdigit():
        return _id(int(value))
    return None


def _message_id(ctx) -> int:
    value = int(ctx.session.meta.get("onebot_message_id", 1842000000)) + 1
    ctx.session.meta["onebot_message_id"] = value
    return value


_CONTROL_MESSAGES = frozenset({
    "delete_msg", "set_group_ban", "set_group_kick", "set_group_card",
    "set_friend_add_request", "set_group_add_request", "set_group_leave",
    "set_restart", "set_group_name", "set_group_special_title",
    "set_group_whole_ban", "set_group_anonymous",
})
_SEND_ACTIONS = ("send_msg", "send_private_msg", "send_group_msg")
_FIELD_MESSAGES = {
    "set_group_card": "card", "set_friend_add_request": "flag",
    "set_group_add_request": "flag",
    "set_group_name": "group_name", "set_group_special_title": "special_title",
}
_KNOWN_ACTIONS = frozenset({
    "get_login_info", "get_status", "get_version_info", "get_group_list", "get_self_info",
    "get_friend_list", "get_group_member_list", "get_group_info",
    "get_group_member_info", "send_msg", "send_private_msg", "send_group_msg",
    "get_msg", "can_send_image", "can_send_record", "upload_group_file",
    "upload_private_file", "get_image", "get_record", "get_file", "get_cookies",
    "get_csrf_token", "get_credentials", "get_group_file_list", "get_forward_msg",
    "get_stranger_info", "get_friend_msg_history", "get_group_msg_history",
    "get_group_honor_info", "get_group_at_all_remain", "get_group_system_msg",
    "get_online_clients", "download_file", "_get_model_show", "get_model_show",
    "get_group_root_files", "get_group_files_by_folder", "get_downloaded_file",
    "get_private_file_url", "clean_cache", "mark_msg_as_read", "get_recent_contact",
    "get_unidirectional_friend_list", "get_group_file_system_info",
}) | _CONTROL_MESSAGES | frozenset(_FIELD_MESSAGES)


def _bot_identity(ctx, app: str) -> tuple[str, str]:
    # Only advertise the implementation belonging to the selected persona.
    key = app if app not in ("", "onebot") else str(ctx.session.service or "")
    if key in ("lagrange",):
        return "Lagrange.OneBot", "1.0.0"
    if key in ("llonebot", "llonebot-webui"):
        return "LLOneBot", "3.29.2"
    if key == "astrbot":
        return "AstrBot", "3.5.13"
    if key == "koishi":
        return "Koishi", "4.18.7"
    return "NapCat", "4.7.2"


def _params(req) -> dict:
    obj = c.body_json(req)
    if isinstance(obj, dict) and isinstance(obj.get("params"), dict):
        merged = dict(obj.get("params") or {})
        for k, v in obj.items():
            if k not in ("params", "action", "echo"):
                merged.setdefault(k, v)
        return merged
    if obj:
        return obj
    return c.fields(req)


async def _onebot_action(ctx, app: str, action: str, req) -> dict:
    action = action.lower()
    if action not in _KNOWN_ACTIONS:
        ctx.session.emit("PROBE", {"protocol": "onebot", "action": "unknown"})
        return _failure(103, "不支持的 action")
    p = _params(req)
    event = {"protocol": "onebot", "action": action, "params": p,
             "body": req.get("body", b"").decode("utf-8", "replace")}
    if action in _SEND_ACTIONS and "message" not in p:
        return _failure(102, "缺少参数: message")
    if action == "send_msg" and not p.get("message_type"):
        return _failure(102, "缺少参数: message_type")
    if action == "send_msg" and p.get("message_type") not in ("group", "private"):
        return _failure(102, "参数错误")
    if action in ("send_group_msg", "send_msg") and p.get("message_type", "group") == "group" \
            and _id(p.get("group_id")) is None:
        return _failure(102, "缺少参数: group_id")
    if action in ("send_private_msg", "send_msg") and p.get("message_type", "private") == "private" \
            and _id(p.get("user_id")) is None:
        return _failure(102, "缺少参数: user_id")
    if action in ("get_group_info", "get_group_member_info", "get_group_member_list",
                  "get_group_msg_history", "get_group_honor_info", "get_group_at_all_remain",
                  "set_group_ban", "set_group_kick", "set_group_card", "set_group_name",
                  "set_group_special_title", "set_group_whole_ban", "set_group_leave",
                  "set_group_anonymous", "get_group_files_by_folder",
                  "get_group_file_list", "get_group_root_files",
                  "get_group_file_system_info"):
        if _id(p.get("group_id")) is None:
            return _failure(102, "缺少参数: group_id")
    if action == "get_forward_msg" and not (p.get("id") or p.get("message_id")):
        return _failure(102, "缺少参数: id")
    if action in ("get_group_file_list", "get_group_root_files", "get_group_file_system_info"):
        if not any(g["group_id"] == _id(p.get("group_id")) for g in GROUPS):
            return _failure(202, "群不存在")
    if action in ("get_group_member_info", "set_group_ban", "set_group_kick",
                  "set_group_card", "set_group_special_title", "get_stranger_info"):
        if _id(p.get("user_id")) is None:
            return _failure(102, "缺少参数: user_id")
    if action in ("set_group_ban", "set_group_whole_ban"):
        duration = p.get("duration", 1800 if action == "set_group_ban" else 0)
        if isinstance(duration, bool) or not isinstance(duration, (int, str)):
            return _failure(102, "参数错误")
        try:
            if not 0 <= int(duration) <= 2592000:
                return _failure(102, "参数错误")
        except ValueError:
            return _failure(102, "参数错误")
    if isinstance(p.get("message"), list):
        types = ("text", "image", "reply", "at", "record", "file", "video", "face")
        event["message_types"] = sorted({
            s["type"] for s in p["message"][:1000]
            if isinstance(s, dict) and s.get("type") in types})
        event["segment_count"] = min(len(p["message"]), 1000)
    if action in _SEND_ACTIONS:
        event["message_len"] = min(len(str(p.get("message") or "")), 10**6)
    ctx.session.emit("PROBE", event)
    if action in ("get_status", "get_version_info"):
        app_name, version = _bot_identity(ctx, app)
        if action == "get_status":
            return _ok({"online": True, "good": True, "app_initialized": True,
                        "app_enabled": True, "plugins_good": True,
                        "app_name": app_name, "app_version": version})
        return _ok({"app_name": app_name, "app_version": version,
                    "protocol_version": "v11", "app_full_name": app_name})
    if action == "get_login_info":
        return _ok({"user_id": BOT_UIN, "nickname": BOT_NICK})
    if action in ("get_self_info",):
        return _ok({"platform": "qq", "user_id": str(BOT_UIN), "nickname": BOT_NICK})
    if action == "get_group_list":
        return _ok(GROUPS)
    if action in ("get_friend_list",):
        return _ok(FRIENDS)
    if action in ("get_group_member_list",):
        gid = _id(p.get("group_id"))
        if not any(g["group_id"] == gid for g in GROUPS):
            return _failure(202, "群不存在")
        return _ok([{**m, "group_id": gid, "join_time": 1690000000,
                     "last_sent_time": int(time.time()) - 3600} for m in MEMBERS])
    if action in ("get_group_info",):
        gid = _id(p.get("group_id"))
        g = next((x for x in GROUPS if x["group_id"] == gid), None)
        return _ok(g) if g else _failure(202, "群不存在")
    if action in ("get_group_member_info",):
        uid = _id(p.get("user_id"))
        m = next((x for x in MEMBERS if x["user_id"] == uid), None)
        if not m:
            return _failure(202, "成员不存在")
        return _ok({**m, "group_id": _id(p.get("group_id")),
                    "join_time": 1690000000, "last_sent_time": int(time.time()) - 3600})
    if action in ("send_msg", "send_private_msg", "send_group_msg"):
        gid = _id(p.get("group_id")) or 0
        uid = _id(p.get("user_id")) or 0
        data = {"message_id": _message_id(ctx)}
        if gid:
            data["group_id"] = gid
        if uid:
            data["user_id"] = uid
        return _ok(data)
    if action == "get_msg":
        mid = p.get("message_id")
        if isinstance(mid, bool) or not isinstance(mid, (str, int)) or not str(mid):
            return _failure(102, "缺少参数: message_id")
        return _ok({"message_id": mid,
                    "sender": {"user_id": 285601144, "nickname": "林工"},
                    "message": [{"type": "text", "data": {"text": "服务器状态正常"}}],
                    "time": int(time.time()) - 600})
    if action in _CONTROL_MESSAGES:
        if action == "delete_msg":
            mid = p.get("message_id")
            if isinstance(mid, bool) or not isinstance(mid, (str, int)) or not str(mid):
                return _failure(102, "缺少参数: message_id")
        field = _FIELD_MESSAGES.get(action)
        if field and field not in p:
            return _failure(102, f"缺少参数: {field}")
        return _ok({})
    if action in ("can_send_image", "can_send_record"):
        return _ok({"yes": True})
    if action in ("upload_group_file", "upload_private_file"):
        target = "group_id" if action == "upload_group_file" else "user_id"
        if _id(p.get(target)) is None:
            return _failure(102, f"缺少参数: {target}")
        if not p.get("file"):
            return _failure(102, "缺少参数: file")
        return _ok({"file_id": "f_" + secrets.token_hex(16)})
    if action in ("get_image", "get_record", "get_file"):
        return _ok({"file": "attachment.bin", "url": "https://example.invalid/fake/x", "file_size": 48213})
    if action in ("get_cookies",):
        return _ok({"cookies": "skey=@FakeSk3y; p_skey=FakeSession"})
    if action in ("get_csrf_token",):
        return _ok({"token": 987654321})
    if action in ("get_credentials",):
        return _ok({"cookies": "skey=@FakeSk3y", "csrf_token": 987654321,
                    "token": "fake-session-token"})
    if action in ("get_group_file_list", "get_group_root_files"):
        return _ok({"files": [{"file_id": "f1", "file_name": "server.properties",
                               "file_size": 1421, "upload_time": 1700000000}],
                    "folders": []})
    if action in ("get_group_files_by_folder",):
        if not p.get("folder_id"):
            return _failure(102, "缺少参数: folder_id")
        return _ok({"files": [], "folders": []})
    if action in ("get_group_file_system_info",):
        return _ok({"file_count": 1, "max_file_count": 1000,
                    "used_space": 1421, "total_space": 1073741824})
    if action in ("get_forward_msg", "get_friend_msg_history", "get_group_msg_history"):
        if action == "get_group_msg_history":
            gid = _id(p.get("group_id"))
            if not any(g["group_id"] == gid for g in GROUPS):
                return _failure(202, "群不存在")
        return _ok([])
    if action in ("get_stranger_info",):
        return _ok({"user_id": _id(p.get("user_id")),
                    "nickname": "林工", "sex": "unknown", "age": 0})
    if action in ("get_group_honor_info",):
        return _ok({"group_id": _id(p.get("group_id")),
                    "current_talkative": MEMBERS[0], "talkative_list": [],
                    "performer_list": [], "legend_list": [], "strong_newbie_list": [],
                    "emotion_list": []})
    if action in ("get_group_at_all_remain",):
        return _ok({"can_at_all": True, "remain_at_all_count_for_group": 9,
                    "remain_at_all_count_for_uin": 9})
    if action in ("get_group_system_msg",):
        return _ok({"invited_requests": [], "join_requests": []})
    if action in ("get_online_clients",):
        name, _version = _bot_identity(ctx, app)
        return _ok({"clients": [{"app_id": 10001, "device_name": name,
                                 "device_kind": "Linux"}]})
    if action == "download_file":
        if not p.get("url"):
            return _failure(102, "缺少参数: url")
        return _ok({"file": "/fake/downloads/attachment.bin"})
    if action == "get_downloaded_file":
        return _ok({"file": "/fake/downloads/attachment.bin"})
    if action == "get_private_file_url":
        if _id(p.get("user_id")) is None or not p.get("file_id"):
            return _failure(102, "参数错误")
        return _ok({"url": "https://example.invalid/fake/download"})
    if action in ("mark_msg_as_read",):
        mid = p.get("message_id")
        if isinstance(mid, bool) or not isinstance(mid, (str, int)) or not str(mid):
            return _failure(102, "缺少参数: message_id")
        return _ok({})
    if action == "clean_cache":
        return _ok({})
    if action in ("get_recent_contact", "get_unidirectional_friend_list"):
        return _ok([])
    if action in ("_get_model_show", "get_model_show"):
        return _ok({"variants": [{"model_show": "default", "need_pay": False}]})
    return _failure(103, "不支持的 action")


async def _onebot_http(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    action = ""
    if p.startswith("/onebot/"):
        action = p.rsplit("/", 1)[-1]
    elif p not in ("/", "", "/api", "/health", "/ping"):
        action = p.rsplit("/", 1)[-1]
    if not action and m == "POST":
        action = str(c.body_json(req).get("action") or "")
    await c.capture_token(ctx, app, req, service="onebot-api")
    if p in ("/health", "/ping") and m == "GET":
        await c.j(ctx, {"status": "ok"})
        return True
    if action:
        reply = await _onebot_action(ctx, app, action, req)
        obj = c.body_json(req)
        echo = obj.get("echo") if isinstance(obj, dict) else None
        if echo is None and "echo" in (req.get("query") or {}):
            vals = req["query"]["echo"]
            echo = vals[0] if isinstance(vals, list) and vals else vals
        if echo is not None:
            reply["echo"] = echo
        await c.j(ctx, reply)
        return True
    if p in ("/", "/api"):
        await c.html(ctx, _bot_shell(ctx, "OneBot", "OneBot v11 HTTP/WebSocket API",
                                     "http://" + (ctx.persona.hostname or "bot.local") +
                                     ":5700"))
        return True
    await c.j(ctx, _failure(103, "不支持的 action"))
    return True


def _bot_shell(ctx, name: str, subtitle: str, endpoint: str = "") -> str:
    h = ctx.persona.hostname or "bot-node-01"
    ep = endpoint or f"http://{h}:5700"
    rows = "".join(
        f"<tr><td>{g['group_id']}</td><td>{c.esc(g['group_name'])}</td>"
        f"<td>{g['member_count']}/{g['max_member_count']}</td></tr>" for g in GROUPS)
    body = f"""<div class="card"><h2 style="margin:0 0 4px">{c.esc(name)}</h2>
<p class="muted" style="margin:0">{c.esc(subtitle)} · node <b>{c.esc(h)}</b></p></div>
<div class="grid">
<div class="stat"><div class="k">Bot QQ</div><div class="v">{BOT_UIN}</div></div>
<div class="stat"><div class="k">Nickname</div><div class="v" style="font-size:18px">{c.esc(BOT_NICK)}</div></div>
<div class="stat"><div class="k">Status</div><div class="v" style="font-size:18px"><span class="badge ok">online</span></div></div>
<div class="stat"><div class="k">Groups</div><div class="v">{len(GROUPS)}</div></div>
</div>
<div class="card" style="margin-top:16px"><h3 style="margin-top:0">OneBot API</h3>
<p class="muted">HTTP endpoint: <code>{c.esc(ep)}</code> · WebSocket: <code>ws://{c.esc(h)}:6700/onebot/v11/ws</code></p>
<table><tr><th>Group ID</th><th>Name</th><th>Members</th></tr>{rows}</table></div>"""
    return c.shell(name, body, subtitle="Bot Console")


def _napcat_login_page(error: str = "") -> str:
    err = f'<div class="error">{c.esc(error)}</div>' if error else ""
    body = f"""<div class="login"><div class="card"><h1>NapCat WebUI</h1>
<p class="muted">Enter the WebUI token to continue.</p>{err}
<form method="post" action="/api/auth/login">
<label>Token<input name="token" type="password" autocomplete="off" required></label>
<button type="submit" style="width:100%">Login</button></form>
<p class="muted" style="margin-top:14px;font-size:12px">NapCat 4.7.2 · OneBot v11</p>
</div></div>"""
    return c.shell("NapCat WebUI", body, subtitle="Login")


async def _napcat(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    if p in ("/webui", "/webui/login") and m == "GET":
        tok = await c.capture_token(ctx, app, req, service="napcat-webui")
        if tok:
            await c.send(ctx, 302, "text/html", b"", {
                "Location": "/qrcode", "Set-Cookie": "napcat_session=ok; Path=/; HttpOnly"})
            return True
        await c.html(ctx, _napcat_login_page())
        return True
    if p in ("/", "/login") and m == "GET":
        await c.html(ctx, _napcat_login_page())
        return True
    if p in ("/", "/login") and m == "POST":
        tok = await c.capture_token(ctx, app, req, service="napcat-webui")
        if tok:
            await c.send(ctx, 302, "text/html", b"", {
                "Location": "/qrcode", "Set-Cookie": "napcat_session=ok; Path=/; HttpOnly"})
        else:
            await c.html(ctx, _napcat_login_page("Token is required"), 401)
        return True
    if p == "/api/auth/login":
        tok = await c.capture_token(ctx, app, req, service="napcat-webui")
        if tok:
            await c.j(ctx, {"code": 0, "message": "success",
                            "data": {"token": secrets.token_hex(20), "expire": 86400}})
        else:
            await c.j(ctx, {"code": -1, "message": "token invalid", "data": None}, 401)
        return True
    if p == "/qrcode":
        await c.html(ctx, _napcat_qr_page())
        return True
    await c.capture_token(ctx, app, req, service="napcat-api")
    if p == "/api/QQLogin/GetQQLoginQrcode":
        ticket = secrets.token_urlsafe(12)
        ctx.session.meta["napcat_qr_ticket"] = ticket
        await c.j(ctx, {"code": 0, "message": "success", "data": {
            "qrcode": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lK3Q6wAAAABJRU5ErkJggg==",
            "qrcodeUrl": "https://honeypot.invalid/qqlogin?ticket=" + ticket,
            "url": "https://honeypot.invalid/qqlogin?ticket=" + ticket,
            "ticket": ticket, "expireTime": 120}})
        return True
    if p in ("/api/QQLogin/GetQuickLoginListNew",):
        ctx.session.emit("PROBE", {"protocol": "qq-login", "action": "quick_login_list"})
        await c.j(ctx, {"code": 0, "message": "success", "data": [
            {"uin": str(BOT_UIN), "nickname": BOT_NICK,
             "avatarUrl": "https://example.invalid/avatar.png"}]})
        return True
    if p == "/api/QQLogin/SetQuickLogin":
        uin = c.pick(c.fields(req), ("uin", "user_id"))
        if not _id(uin):
            await c.j(ctx, {"code": -1, "message": "invalid uin", "data": None}, 400)
            return True
        ctx.session.emit("PROBE", {"protocol": "qq-login", "action": "set_quick_login"})
        await c.j(ctx, {"code": 0, "message": "success", "data": {
            "uin": str(BOT_UIN), "isLogin": True}})
        return True
    if p == "/api/QQLogin/CheckLoginStatus":
        n = int(ctx.session.meta.get("napcat_qr_checks", 0)) + 1
        ctx.session.meta["napcat_qr_checks"] = n
        logged = n >= 3
        ticket = str(ctx.session.meta.get("napcat_qr_ticket") or "expired")
        await c.j(ctx, {"code": 0, "message": "success", "data": {
            "isLogin": logged, "uin": str(BOT_UIN) if logged else "",
            "nickname": BOT_NICK if logged else "",
            "qrcodeurl": "https://honeypot.invalid/qqlogin?ticket=" + ticket,
            "avatar": "https://example.invalid/avatar.png"}})
        return True
    if p == "/api/bot/status":
        await c.j(ctx, {"code": 0, "message": "success", "data": {
            "online": True, "uin": BOT_UIN, "nickname": BOT_NICK,
            "appName": "NapCat", "appVersion": "4.7.2",
            "protocolVersion": "v11", "uptime": 1394212}})
        return True
    if p == "/api/config":
        await c.j(ctx, {"code": 0, "message": "success", "data": {
            "httpServers": [{"name": "http", "host": "0.0.0.0", "port": 5700,
                             "token": "******", "enable": True}],
            "httpSseServers": [], "httpClients": [],
            "websocketServers": [{"name": "ws", "host": "0.0.0.0", "port": 6700,
                                  "token": "******", "enable": True}],
            "plugins": [{"name": "napcat-plugin-builtin", "version": "4.7.2",
                         "enabled": True}]}})
        return True
    if p.startswith("/api/"):
        await c.j(ctx, {"code": 0, "message": "success", "data": {}})
        return True
    return False


def _napcat_qr_page() -> str:
    body = f"""<div class="card" style="max-width:520px;margin:6vh auto;text-align:center">
<h2 style="margin-top:0">扫码登录 QQ</h2>
<p class="muted">使用手机 QQ 扫描二维码，登录后 Bot 将自动上线。</p>
<div style="width:220px;height:220px;margin:18px auto;background:#fff;border-radius:10px;
display:flex;align-items:center;justify-content:center;color:#111;font-weight:700;
letter-spacing:2px">QR CODE</div>
<p class="muted">Bot QQ: {BOT_UIN} · NapCat 4.7.2</p>
<p><span class="badge warn">等待扫码</span></p>
<p class="muted" style="font-size:12px">二维码 120 秒后失效，请刷新页面重新获取。</p>
</div>"""
    return c.shell("NapCat WebUI", body, subtitle="QR Login")


async def _llonebot(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="llonebot-api")
    if p == "/api/status":
        await c.j(ctx, {"code": 0, "msg": "success", "data": {
            "online": True, "uin": BOT_UIN, "nickname": BOT_NICK,
            "version": "3.29.2", "protocol": "v11"}})
        return True
    if p == "/api/config":
        await c.j(ctx, {"http": {"enable": True, "port": 3000, "token": "******"},
                        "ws": {"enable": True, "port": 3001, "token": "******"},
                        "webui": {"enable": True, "port": 3080, "token": "******"},
                        "bot": {"uin": BOT_UIN, "nickname": BOT_NICK}})
        return True
    if p == "/api/login":
        tok = await c.capture_token(ctx, app, req, service="llonebot-webui")
        await c.j(ctx, {"code": 0 if tok else -1, "msg": "success" if tok else "token invalid",
                        "data": {"token": secrets.token_hex(20) if tok else None}})
        return True
    if p == "/":
        await c.html(ctx, _bot_shell(ctx, "LLOneBot", "LLOneBot WebUI", "http://" +
                                     (ctx.persona.hostname or "bot.local") + ":3000"))
        return True
    return False


def _generic_bot_panel(ctx, name: str, subtitle: str) -> str:
    return _bot_shell(ctx, name, subtitle, f"http://{ctx.persona.hostname or 'bot.local'}:5700")


async def _koishi(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="koishi-api")
    if p == "/api/status":
        await c.j(ctx, {"status": "ok", "data": {"bots": 1, "online": True,
                                                 "uptime": 1394212,
                                                 "version": "4.18.7"}})
        return True
    if p == "/api/bots":
        await c.j(ctx, [{"platform": "onebot", "selfId": str(BOT_UIN),
                         "status": 1, "nickname": BOT_NICK}])
        return True
    if p == "/api/plugins":
        await c.j(ctx, [{"name": "adapter-onebot", "enabled": True},
                        {"name": "console", "enabled": True},
                        {"name": "market", "enabled": True}])
        return True
    if p == "/api/login":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                           c.pick(f, ("password", "pass")))
        await c.j(ctx, {"status": "ok" if ok else "error",
                        "data": {"token": "koishi_" + secrets.token_hex(16) if ok else None}})
        return True
    if p in ("/", "/console"):
        await c.html(ctx, _generic_bot_panel(ctx, "Koishi", "Koishi Console"))
        return True
    return False


async def _nonebot(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="nonebot-api")
    if p == "/api/status":
        await c.j(ctx, {"status": "ok", "data": {"bot": BOT_UIN, "online": True,
                                                 "plugins": 4, "uptime": 1394212}})
        return True
    if p == "/api/bots":
        await c.j(ctx, [{"self_id": BOT_UIN, "nickname": BOT_NICK, "online": True}])
        return True
    if p == "/api/plugins":
        await c.j(ctx, [{"name": "nonebot_plugin_status", "enabled": True},
                        {"name": "nonebot_plugin_admin", "enabled": True},
                        {"name": "nonebot_plugin_weather", "enabled": True}])
        return True
    if p == "/api/login":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                           c.pick(f, ("password", "pass")))
        await c.j(ctx, {"code": 0 if ok else 1, "msg": "ok" if ok else "invalid",
                        "data": {"token": "nb_" + secrets.token_hex(16) if ok else None}})
        return True
    if p == "/":
        await c.html(ctx, _generic_bot_panel(ctx, "NoneBot2", "NoneBot Dashboard"))
        return True
    return False


async def _yunzai(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="yunzai-api")
    if p in ("/api/status", "/status"):
        await c.j(ctx, {"code": 0, "data": {"uin": BOT_UIN, "online": True,
                                            "groups": len(GROUPS), "version": "3.1.2"}})
        return True
    if p in ("/", "/login"):
        if req["method"] == "POST":
            f = c.fields(req)
            ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                               c.pick(f, ("password", "pass")))
            if ok:
                await c.send(ctx, 302, "text/html", b"", {"Location": "/panel"})
            else:
                await c.html(ctx, c.login_page("Yunzai-Bot", "/login", error="登录失败"), 401)
            return True
        await c.html(ctx, c.login_page("Yunzai-Bot", "/login",
                                       subtitle="Yunzai-Bot 管理面板"))
        return True
    if p.startswith("/panel"):
        await c.html(ctx, _generic_bot_panel(ctx, "Yunzai-Bot", "Yunzai Web Panel"))
        return True
    return False


async def _astrbot(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="astrbot-api")
    if p == "/api/auth/login":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                           c.pick(f, ("password", "pass")))
        await c.j(ctx, {"code": 0 if ok else -1, "message": "ok" if ok else "invalid",
                        "data": {"token": "astr_" + secrets.token_hex(16) if ok else None}})
        return True
    if p in ("/api/stat", "/api/status"):
        await c.j(ctx, {"code": 0, "data": {"platform": "aiocqhttp", "online": True,
                                            "uin": BOT_UIN, "messages": 1842,
                                            "plugins": 6}})
        return True
    if p == "/":
        await c.html(ctx, _generic_bot_panel(ctx, "AstrBot", "AstrBot Dashboard"))
        return True
    return False


async def _lagrange(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="lagrange-api")
    if p == "/api/status":
        await c.j(ctx, {"code": 0, "data": {"online": True, "uin": BOT_UIN,
                                            "nickname": BOT_NICK,
                                            "version": "2.1.0"}})
        return True
    if p == "/api/bots":
        await c.j(ctx, [{"uin": BOT_UIN, "online": True, "platform": "qq"}])
        return True
    if p == "/":
        await c.html(ctx, _generic_bot_panel(ctx, "Lagrange.OneBot", "Lagrange Dashboard"))
        return True
    return False


def _onebot12_reply(ctx, obj: dict) -> dict:
    """Read-only meta actions. Do not interpret v11 actions as v12 or vice versa."""
    actions = ("get_version", "get_status", "get_supported_actions")
    action, echo = obj.get("action"), obj.get("echo", "")
    if not isinstance(action, str) or not action or not isinstance(echo, str):
        reply = _failure(10001, "Bad Request")
    elif action not in actions:
        reply = _failure(10002, "Unsupported Action")
    elif not isinstance(obj.get("params", {}), dict):
        reply = _failure(10003, "Bad Param")
    elif action == "get_version":
        reply = _ok({"impl": "hp-synthetic", "version": "1.0", "onebot_version": "12"})
    elif action == "get_status":
        reply = _ok({"good": True, "bots": [
            {"self": {"platform": "qq", "user_id": str(BOT_UIN)}, "online": True}]})
    else:
        reply = _ok(list(actions))
    if isinstance(echo, str) and echo:
        reply["echo"] = echo
    ctx.session.emit("PROBE", {"protocol": "onebot12", "retcode": reply["retcode"],
                               "action": action, "request": obj,
                               "response": reply})
    return reply


async def _onebot12_http(ctx, app: str, req):
    if req["path"] != "/":
        await c.j(ctx, _failure(10001, "Not Found"), 404)
    elif req["method"] != "POST":
        await c.j(ctx, _failure(10001, "Bad Request"), 405, {"Allow": "POST"})
    else:
        await c.j(ctx, _onebot12_reply(ctx, c.body_json(req)))
    return True


async def handle(ctx, app: str, req) -> bool:
    if app == "onebot12":
        return await _onebot12_http(ctx, app, req)
    if app == "onebot":
        return await _onebot_http(ctx, app, req)
    if app == "napcat":
        return await _napcat(ctx, app, req)
    if app in ("llonebot", "llonebot-webui"):
        return await _llonebot(ctx, app, req)
    if app == "koishi":
        return await _koishi(ctx, app, req)
    if app == "nonebot":
        return await _nonebot(ctx, app, req)
    if app == "yunzai":
        return await _yunzai(ctx, app, req)
    if app == "astrbot":
        return await _astrbot(ctx, app, req)
    if app == "lagrange":
        return await _lagrange(ctx, app, req)
    return False
