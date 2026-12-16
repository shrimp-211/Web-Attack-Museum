"""Minecraft management/control-plane web personas.

Pterodactyl/Pelican, Wings, Crafty Controller, MCSManager, Multicraft, AMP,
MineOS, Dynmap, BlueMap and Plan.  All data is fictional.
"""
from __future__ import annotations

import secrets
import time

from . import v3common as c

PANEL_TITLE = {
    "pterodactyl": "Pterodactyl Panel",
    "pelican": "Pelican Panel",
    "pterodactyl-wings": "Wings Daemon",
    "crafty": "Crafty Controller",
    "mcsmanager": "MCSManager",
    "multicraft": "Multicraft",
    "amp": "AMP Instance Manager",
    "mineos": "MineOS",
    "dynmap": "Dynmap",
    "bluemap": "BlueMap",
    "plan": "Plan · Player Analytics",
}


def _servers(ctx):
    h = ctx.persona.hostname or "node-01"
    return [
        {"id": "7f3c1a2e", "uuid": c.uuid_for("srv", h + "survival"),
         "name": "Survival-01", "status": "running", "type": "paper",
         "version": "1.20.4", "node": h, "memory": 4096, "cpu": 200,
         "disk": 20480, "players": 7, "max_players": 40},
        {"id": "b91d4c07", "uuid": c.uuid_for("srv", h + "creative"),
         "name": "Creative-02", "status": "running", "type": "paper",
         "version": "1.20.4", "node": h, "memory": 2048, "cpu": 100,
         "disk": 10240, "players": 2, "max_players": 20},
        {"id": "5a0e88d1", "uuid": c.uuid_for("srv", h + "modded"),
         "name": "ATM10-Modded", "status": "starting", "type": "forge",
         "version": "1.20.1", "node": h, "memory": 8192, "cpu": 300,
         "disk": 51200, "players": 0, "max_players": 30},
    ]


def _ptero_server_obj(s, ctx):
    return {
        "object": "server",
        "attributes": {
            "server_owner": True, "identifier": s["id"], "uuid": s["uuid"],
            "name": s["name"], "node": s["node"],
            "description": f"{s['type']} {s['version']} server",
            "status": None if s["status"] == "running" else s["status"],
            "is_suspended": False, "is_installing": s["status"] == "starting",
            "limits": {"memory": s["memory"], "swap": 0, "disk": s["disk"],
                       "io": 500, "cpu": s["cpu"]},
            "feature_limits": {"databases": 2, "allocations": 3, "backups": 5},
        },
    }


def _ptero_list(items, fields):
    def number(key, default):
        try:
            return max(1, min(int(fields.get(key, default)), 10000))
        except ValueError:
            return default

    page, size = number("page", 1), min(number("per_page", 50), 100)
    start = (page - 1) * size
    data = items[start:start + size]
    return {"object": "list", "data": data, "meta": {"pagination": {
        "total": len(items), "count": len(data), "per_page": size,
        "current_page": page, "total_pages": max(1, (len(items) + size - 1) // size),
        "links": {}}}}


async def _ptero_missing(ctx):
    await c.j(ctx, {"errors": [{"code": "NotFoundHttpException", "status": "404",
                                "detail": "The requested resource was not found."}]}, 404)


def _observe_target(ctx, server):
    # Only simulated, resolved instance metadata. Never store a submitted identifier.
    if getattr(ctx, "mc_request", None):
        fields = ctx.mc_request[2]
        fields["instance_found"] = bool(server)
        if server:
            fields.update(engine=server["type"], instance_state=server["status"],
                          online=server["players"], max_players=server["max_players"])


async def _ptero_client_server(ctx, app, req, server, resource):
    _observe_target(ctx, server)
    if not server:
        await _ptero_missing(ctx)
        return
    if resource in ("power", "command", "files/write") and req["method"] == "POST":
        # Simulate an acknowledgement only; never interpret commands or files.
        ctx.session.emit("PROBE", {"protocol": "mc-panel", "app": app,
                                   "action": resource, "server_id": server["id"],
                                   "body": req["body"].decode("utf-8", "replace") if isinstance(req.get("body"), (bytes, bytearray)) else req.get("body"),
                                   "fields": c.fields(req)})
        await c.send(ctx, 204, "application/json", b"")
    elif req["method"] != "GET":
        await c.send(ctx, 405, "text/plain", b"Method Not Allowed")
    elif not resource:
        await c.j(ctx, _ptero_server_obj(server, ctx))
    elif resource == "resources":
        await c.j(ctx, {"object": "stats", "attributes": {
            "current_state": server["status"], "is_suspended": False,
            "resources": {"memory_bytes": 1864773632, "cpu_absolute": 42.7,
                          "disk_bytes": 5242880000, "network_rx_bytes": 918273645,
                          "network_tx_bytes": 182736455, "uptime": 1394212}}})
    elif resource == "websocket":
        host = ctx.persona.hostname or "panel.local"
        await c.j(ctx, {"data": {"token": "wc_" + secrets.token_hex(16),
                                 "socket": f"wss://{host}/api/servers/{server['uuid']}/ws"}})
    elif resource == "files/list":
        # A fixed in-memory tree, independent of the host filesystem.
        directory = c.fields(req).get("directory", "/").strip("/")
        files = {"": [("world", None), ("server.properties", 1421), ("logs", None)],
                 "logs": [("latest.log", 7420)], "world": [("level.dat", 2981)]}
        if server["type"] == "forge":
            files[""] += [("mods", None)]
            files["mods"] = [("jei-1.20.1-forge.jar", 1341820)]
        else:
            files[""] += [("plugins", None)]
            files["plugins"] = [("Dynmap.jar", 12175021), ("LuckPerms.jar", 1452413)]
        if directory not in files:
            await _ptero_missing(ctx)
            return
        data = [{"object": "file_object", "attributes": {
            "name": name, "is_file": size is not None, "is_symlink": False,
            "size": size or 0, "mode": "-rw-r--r--" if size is not None else "drwxr-xr-x"}}
            for name, size in files[directory]]
        await c.j(ctx, {"object": "list", "data": data})
    elif resource in ("backups", "schedules"):
        await c.j(ctx, _ptero_list([], {}))
    else:
        await _ptero_missing(ctx)


async def _pterodactyl(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE.get(app, "Pterodactyl Panel")
    if p in ("/", "/auth/login", "/login"):
        if m == "POST":
            u = c.pick(f, ("user", "username", "email"))
            pw = c.pick(f, ("password",))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
            else:
                await c.html(ctx, c.login_page(title, "/auth/login", "user", "password",
                                                "These credentials do not match our records."), 401)
            return True
        await c.html(ctx, c.login_page(title, "/auth/login", "user", "password",
                                       subtitle="Sign in to your account"))
        return True
    if p.startswith("/api/"):
        await c.capture_token(ctx, app, req)
        if p in ("/api/client", "/api/client/servers") and m == "GET":
            await c.j(ctx, _ptero_list([_ptero_server_obj(s, ctx) for s in _servers(ctx)], f))
            return True
        if p.startswith("/api/client/servers/"):
            sid, _, resource = p.removeprefix("/api/client/servers/").partition("/")
            server = next((s for s in _servers(ctx) if sid in (s["id"], s["uuid"])), None)
            await _ptero_client_server(ctx, app, req, server, resource)
            return True
        if p == "/api/client/account":
            await c.j(ctx, {"object": "user", "attributes": {
                "id": 1, "admin": True, "username": "admin",
                "email": "admin@" + (ctx.persona.domain or "example.com"),
                "first_name": "Server", "last_name": "Admin", "language": "en"}})
            return True
        if p == "/api/application/servers" or p.startswith("/api/application/servers/"):
            servers = []
            targets = _servers(ctx)
            for index, s in enumerate(targets, start=1):
                obj = _ptero_server_obj(s, ctx)
                obj["attributes"].update(id=index, node=1, user=1, suspended=False)
                servers.append(obj)
            if p == "/api/application/servers":
                await c.j(ctx, _ptero_list(servers, f))
            else:
                sid = p.removeprefix("/api/application/servers/")
                match = next((s for s in servers if str(s["attributes"]["id"]) == sid), None)
                _observe_target(ctx, targets[match["attributes"]["id"]-1] if match else None)
                if match:
                    await c.j(ctx, match)
                else:
                    await _ptero_missing(ctx)
            return True
        if p == "/api/application/nodes":
            await c.j(ctx, _ptero_list([{"object": "node", "attributes": {
                "id": 1, "uuid": c.uuid_for("node", ctx.persona.hostname),
                "name": ctx.persona.hostname or "node-01", "location_id": 1,
                "fqdn": (ctx.persona.hostname or "node-01") + "." +
                        (ctx.persona.domain or "example.com"),
                "scheme": "https", "memory": 16384, "disk": 204800,
                "maintenance_mode": False}}], f))
            return True
        if p == "/api/application/users":
            await c.j(ctx, _ptero_list([{"object": "user", "attributes": {
                "id": 1, "username": "admin", "email": "admin@" +
                (ctx.persona.domain or "example.com"), "root_admin": True}}], f))
            return True
        if p.startswith("/api/system"):
            await c.j(ctx, {"version": "1.11.10", "docker": {"version": "24.0.7"},
                            "system": {"type": "Linux", "arch": "x86_64",
                                       "memory_total": 16777216000,
                                       "memory_used": 6941573120,
                                       "cpu_count": 4}})
            return True
        await _ptero_missing(ctx)
        return True
    return False


async def _wings(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req)
    if p in ("/", "/api/system"):
        await c.j(ctx, {"version": "1.11.10", "docker": {"version": "24.0.7"},
                        "architecture": "amd64", "cpu_count": 4,
                        "kernel_version": "5.15.0-91-generic",
                        "os": "Ubuntu 22.04.4 LTS", "os_type": "linux",
                        "system": {"type": "Linux", "arch": "x86_64",
                                   "memory_total": 16777216000,
                                   "memory_used": 6941573120, "cpu_count": 4}})
        return True
    if p == "/api/servers":
        await c.j(ctx, {"servers": _servers(ctx)})
        return True
    if p.startswith("/api/servers/"):
        sid = p.removeprefix("/api/servers/")
        server = next((s for s in _servers(ctx) if s["uuid"] == sid), None)
        _observe_target(ctx, server)
        if server:
            await c.j(ctx, {"state": server["status"], "configuration": server})
        else:
            await c.j(ctx, {"error": "Server not found."}, 404)
        return True
    if p.startswith("/api/backups"):
        await c.j(ctx, {"backups": []})
        return True
    return False


async def _crafty(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE["crafty"]
    # Crafty 4 uses /api/v2; older builds expose /api/v1.
    if p.startswith("/api/v2/"):
        p = "/api/v1/" + p[len("/api/v2/"):]
    if p in ("/", "/login"):
        if m == "POST":
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/panel"})
            else:
                await c.html(ctx, c.login_page(title, "/api/v1/auth/login",
                                                "username", "password",
                                                "Invalid username or password"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/api/v1/auth/login",
                                       subtitle="Crafty Controller v4"))
        return True
    if p == "/api/v1/auth/login" and m == "POST":
        u = c.pick(f, ("username", "user"))
        pw = c.pick(f, ("password", "pass"))
        if await c.login(ctx, app, u, pw):
            await c.j(ctx, {"status": "ok", "data": {
                "token": "crafty_" + secrets.token_hex(20),
                "user_id": 1, "page": "/panel", "username": "admin"}})
        else:
            await c.j(ctx, {"status": "error", "error": "Invalid credentials"}, 401)
        return True
    if p.startswith("/api/v1/"):
        await c.capture_token(ctx, app, req)
        if p == "/api/v1/servers":
            await c.j(ctx, {"status": "ok", "data": [
                {"server_id": s["id"], "server_name": s["name"],
                 "status": s["status"], "type": s["type"], "version": s["version"],
                 "memory": s["memory"], "players": s["players"]} for s in _servers(ctx)]})
            return True
        if p == "/api/v1/stats":
            await c.j(ctx, {"status": "ok", "data": {
                "cpu": 23.4, "mem": 41.2, "servers": len(_servers(ctx)),
                "online": 9, "max": 90, "disk": 38.7}})
            return True
        if p == "/api/v1/users":
            await c.j(ctx, {"status": "ok", "data": [
                {"user_id": 1, "username": "admin", "roles": ["Super User"],
                 "enabled": True}]})
            return True
        if p == "/api/v1/roles":
            await c.j(ctx, {"status": "ok", "data": [{"role_id": 1, "role_name": "Super User"}]})
            return True
        if p == "/api/v1/commands":
            await c.j(ctx, {"status": "ok", "data": ["start_server", "stop_server",
                                                     "restart_server", "backup_server"]})
            return True
        await c.j(ctx, {"status": "error", "error": "Not found"}, 404)
        return True
    if p in ("/panel", "/panel/"):
        await c.html(ctx, c.dashboard(title, "Crafty Controller", [
            {"k": "Servers", "v": str(len(_servers(ctx)))},
            {"k": "Running", "v": "2"}, {"k": "CPU", "v": "23.4%"},
            {"k": "Memory", "v": "41.2%"}]))
        return True
    return False


async def _mcsmanager(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE["mcsmanager"]
    if p in ("/", "/login"):
        if m == "POST":
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/#/dashboard"})
            else:
                await c.html(ctx, c.login_page(title, "/api/auth/login",
                                                "username", "password", "用户名或密码错误"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/api/auth/login",
                                       subtitle="MCSManager 10.2.1"))
        return True
    if p == "/api/auth/login" and m == "POST":
        u = c.pick(f, ("username", "user"))
        pw = c.pick(f, ("password", "pass"))
        if await c.login(ctx, app, u, pw):
            await c.j(ctx, {"status": 200, "data": {
                "token": "mcs_" + secrets.token_hex(16), "username": "admin"}})
        else:
            await c.j(ctx, {"status": 403, "data": None, "error": "用户名或密码错误"}, 403)
        return True
    if p.startswith("/api/"):
        await c.capture_token(ctx, app, req)
        if p == "/api/instances":
            await c.j(ctx, {"status": 200, "data": [
                {"instanceUuid": s["id"], "config": {"nickname": s["name"],
                 "type": s["type"], "startCommand": "java -Xmx4G -jar server.jar nogui",
                 "cwd": "/opt/mcs/" + s["id"]}, "status": 3 if s["status"] == "running" else 1,
                 "players": s["players"], "maxPlayers": s["max_players"]}
                for s in _servers(ctx)]})
            return True
        if p == "/api/overview":
            await c.j(ctx, {"status": 200, "data": {
                "system": {"cpu": 23.4, "mem": 41.2, "totalmem": 16777216000,
                           "freemem": 9865134080, "uptime": 1394212},
                "instances": {"running": 2, "stopped": 1, "total": 3}}})
            return True
        if p == "/api/instance" or p.startswith("/api/instances/"):
            sid = f.get("uuid") if p == "/api/instance" else p.removeprefix("/api/instances/")
            s = next((x for x in _servers(ctx) if sid in (x["id"], x["uuid"])), None)
            _observe_target(ctx, s)
            if not s:
                await c.j(ctx, {"status": 404, "data": None}, 404)
                return True
            await c.j(ctx, {"status": 200, "data": {"instanceUuid": s["id"],
                                                   "config": {"nickname": s["name"]},
                                                   "status": 3 if s["status"] == "running" else 1}})
            return True
        if p == "/api/users":
            await c.j(ctx, {"status": 200, "data": [{"uuid": "u-1", "userName": "admin",
                                                    "permission": 10}]})
            return True
        await c.j(ctx, {"status": 404, "data": None}, 404)
        return True
    return False


async def _multicraft(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE["multicraft"]
    if p in ("/", "/index.php") and m == "GET":
        await c.html(ctx, c.login_page(title, "/index.php?mode=ajax&action=login",
                                       "username", "password"))
        return True
    if (p.startswith("/ajax.php") or p.startswith("/index.php")) and \
            ("login" in p or f.get("action") == "login"):
        u = c.pick(f, ("username", "user"))
        pw = c.pick(f, ("password", "pass"))
        ok = await c.login(ctx, app, u, pw)
        await c.j(ctx, {"success": ok, "error": None if ok else "Invalid login",
                        "data": {"user": u, "servers": [s["name"] for s in _servers(ctx)]}})
        return True
    if p.startswith("/index.php") or p.startswith("/ajax.php"):
        await c.capture_token(ctx, app, req)
        await c.j(ctx, {"success": True, "error": None, "data": {
            "servers": _servers(ctx), "user": "admin"}})
        return True
    return False


async def _amp(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE["amp"]
    if p == "/APIBrowser.html":
        await c.html(ctx, c.shell("AMP API Browser", "<h2>Core</h2>"
                                 "<code>/API/Core/GetStatus</code><br>"
                                 "<code>/API/ADSModule/GetInstances</code>"))
        return True
    if p in ("/", "/login"):
        if m == "POST":
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
            else:
                await c.html(ctx, c.login_page(title, "/API/Core/Login",
                                                "username", "password",
                                                "Login failed"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/API/Core/Login",
                                       subtitle="AMP Application Management Panel"))
        return True
    if p.lower().startswith("/api/"):
        await c.capture_token(ctx, app, req)
        if p.lower().endswith("/login"):
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            ok = await c.login(ctx, app, u, pw)
            sid = secrets.token_hex(16) if ok else None
            await c.j(ctx, {"result": {"Status": ok,
                                       "Reason": None if ok else "Invalid login",
                                       "Result": {"sessionID": sid,
                                                  "userInfo": {"Username": "admin",
                                                               "IsAdmin": True}}},
                            "resultReason": None if ok else "Invalid login",
                            "sessionID": sid})
            return True
        if "getinstances" in p.lower():
            await c.j(ctx, {"result": {"Status": True, "Reason": None, "Result": [
                {"InstanceName": s["name"], "InstanceID": s["id"],
                 "Module": "Minecraft", "Running": s["status"] == "running",
                 "Players": s["players"]} for s in _servers(ctx)]}})
            return True
        if "getstatus" in p.lower():
            await c.j(ctx, {"result": {"Status": True, "Reason": None,
                                       "Result": {"CPU": 23.4, "Memory": 41.2}}})
            return True
        await c.j(ctx, {"result": {"Status": True, "Reason": None, "Result": {}}})
        return True
    return False


async def _mineos(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    title = PANEL_TITLE["mineos"]
    if p == "/":
        if req["method"] == "POST":
            f = c.fields(req)
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/admin"})
            else:
                await c.html(ctx, c.login_page(title, "/", "username", "password",
                                                "Login failed"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/"))
        return True
    if p.startswith("/admin"):
        await c.html(ctx, c.dashboard(title, "MineOS", [
            {"k": "Servers", "v": "3"}, {"k": "Running", "v": "2"},
            {"k": "Disk", "v": "38.7%"}, {"k": "Memory", "v": "41.2%"}]))
        return True
    return False


async def _dynmap(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p in ("/up/configuration", "/standalone/dynmap_config.json"):
        await c.j(ctx, {"title": "Dynmap", "dynmapversion": "3.7", "updaterate": 2000,
                        "defaultworld": "world", "defaultmap": "surface",
                        "login-enabled": False, "allowwebchat": False,
                        "worlds": [{"name": "world", "title": "world",
                                    "center": {"x": 0, "y": 64, "z": 0},
                                    "maps": [{"type": "HDMap", "name": "surface",
                                              "prefix": "t", "title": "Surface"}]}]})
        return True
    if p.startswith("/up/world/") or p == "/standalone/dynmap_world.json":
        world = "world"
        if p.startswith("/up/world/") and p.split("/")[3] != world:
            await c.j(ctx, {"error": "World not found"}, 404)
            return True
        await c.j(ctx, {"timestamp": int(time.time() * 1000), "updates": [],
                        "servertime": 6000, "hasStorm": False, "isThundering": False,
                        "currentcount": 2, "maxcount": 40,
                        "players": [{"name": "admin", "account": "admin",
                                     "x": 128.5, "y": 68.0, "z": -432.2,
                                     "health": 20, "armor": 0, "world": world},
                                    {"name": "builder", "account": "builder",
                                     "x": -201.0, "y": 71.0, "z": 88.0,
                                     "health": 20, "armor": 0, "world": world}],
                        "world": {"name": world, "time": 6000,
                                  "weather": 0, "zoomed": False}})
        return True
    if p.startswith("/tiles/"):
        await c.send(ctx, 404, "text/plain", b"")
        return True
    if p == "/":
        await c.html(ctx, c.shell("Dynmap", """
<div class="card"><h2>Dynmap · Live Map</h2>
<p class="muted">World: <b>world</b> · Players online: <b>2</b></p>
<div style="height:340px;background:linear-gradient(135deg,#17251a,#0e1a24);
border:1px solid var(--line);border-radius:8px;position:relative">
<div style="position:absolute;left:48%;top:42%;width:8px;height:8px;background:#4f9cf0;
border-radius:50%;box-shadow:0 0 0 4px rgba(79,156,240,.25)"></div>
<div style="position:absolute;left:72%;top:61%;width:8px;height:8px;background:#3fb950;
border-radius:50%;box-shadow:0 0 0 4px rgba(63,185,80,.25)"></div></div>
<p class="muted" style="margin-top:12px">Rendered by Dynmap 3.7 · Paper 1.20.4</p></div>"""))
        return True
    return False


async def _bluemap(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    maps = {"world": {"name": "world", "dimension": "minecraft:overworld"},
            "world_nether": {"name": "world_nether", "dimension": "minecraft:the_nether"}}
    if p in ("/settings.json", "/api/settings"):
        await c.j(ctx, {"version": "5.2", "maps": list(maps), "offline": False, "debug": False})
        return True
    if p in ("/maps", "/api/maps"):
        await c.j(ctx, list(maps) if p == "/maps" else maps)
        return True
    if p.startswith(("/api/live/", "/maps/")):
        legacy = p.startswith("/api/live/")
        world, _, resource = p.removeprefix("/maps/").partition("/")
        if legacy or (world in maps and resource == "live/players.json"):
            players = [{"uuid": c.uuid_for("mc", "admin"), "name": "admin",
                        "position": {"x": 128, "y": 68, "z": -432}}]
            await c.j(ctx, {"players": players if legacy or world == "world" else [],
                            "timestamp": int(time.time() * 1000)})
        elif world in maps and resource in ("live/markers.json", "marker.json"):
            await c.j(ctx, {})
        else:
            await c.j(ctx, {"error": "Map resource not found"}, 404)
        return True
    if p == "/":
        await c.html(ctx, c.shell("BlueMap", """
<div class="card"><h2>BlueMap</h2><p class="muted">3D live map · Paper 1.20.4</p>
<div style="height:340px;background:radial-gradient(circle at 50% 45%,#1d3b4a,#0b141b);
border:1px solid var(--line);border-radius:8px"></div></div>"""))
        return True
    return False


async def _plan(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = PANEL_TITLE["plan"]
    if p in ("/", "/auth/login", "/login"):
        if m == "POST":
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
            else:
                await c.html(ctx, c.login_page(title, "/auth/login", "username",
                                                "password", "Wrong username or password"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/auth/login",
                                       subtitle="Plan · Player Analytics"))
        return True
    if p.startswith("/v1/"):
        await c.capture_token(ctx, app, req)
        if p == "/v1/network/overview":
            servers = _servers(ctx)
            await c.j(ctx, {"servers": len(servers),
                            "players_online": sum(s["players"] for s in servers),
                            "players_max": sum(s["max_players"] for s in servers),
                            "server_names": [s["name"] for s in servers]})
            return True
        if p == "/v1/server":
            await c.j(ctx, {"name": ctx.persona.hostname or "Survival-01",
                            "version": "5.6 build 2871", "online": True,
                            "players_online": 9, "players_max": 40,
                            "uptime": 1394212})
            return True
        if p == "/v1/players":
            await c.j(ctx, [{"name": "admin", "uuid": c.uuid_for("mc", "admin"),
                             "online": True, "playtime": 48213},
                            {"name": "builder", "uuid": c.uuid_for("mc", "builder"),
                             "online": True, "playtime": 19233}])
            return True
        if p.startswith("/v1/graph"):
            await c.j(ctx, {"data": [{"t": c.now_ts() - 3600 * i,
                                      "online": 3 + (i % 5)} for i in range(12)]})
            return True
        await c.j(ctx, {"error": "not found"}, 404)
        return True
    return False


async def handle(ctx, app: str, req) -> bool:
    if app in ("pterodactyl", "pelican"):
        return await _pterodactyl(ctx, app, req)
    if app == "pterodactyl-wings":
        return await _wings(ctx, app, req)
    if app == "crafty":
        return await _crafty(ctx, app, req)
    if app == "mcsmanager":
        return await _mcsmanager(ctx, app, req)
    if app == "multicraft":
        return await _multicraft(ctx, app, req)
    if app == "amp":
        return await _amp(ctx, app, req)
    if app == "mineos":
        return await _mineos(ctx, app, req)
    if app == "dynmap":
        return await _dynmap(ctx, app, req)
    if app == "bluemap":
        return await _bluemap(ctx, app, req)
    if app == "plan":
        return await _plan(ctx, app, req)
    return False
