"""Offline smoke tests for the v3 simulators (no server, no network egress)."""
from __future__ import annotations

import asyncio
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hp.sim.base import Ctx  # noqa: E402
from hp.sim import mc  # noqa: E402
from hp.sim import v3ai, v3mc, v3oi, v3qq  # noqa: E402


class FakeWriter:
    def __init__(self):
        self.buf = bytearray()
        self.closed = False

    def write(self, data):
        self.buf += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


class FakeSession:
    def __init__(self):
        self.events = []
        self.logins = []
        self.meta = {}
        self.source_ip = "203.0.113.9"
        self.dest_port = 0
        self.service = "test"
        self.id = "sess-1"
        self.campaign = "cmp-1"

    def emit(self, *args, **kwargs):
        self.events.append((args, kwargs))

    def login(self, username, password, *, service=None, credential_type="password",
              extra=None):
        self.logins.append((username, password, service, credential_type))
        return True

    def simulated_login(self, service, present, credential_type="password"):
        return bool(present)

    def add_bytes(self, *args, **kwargs):
        pass

    def touch(self):
        pass


class FakePersona:
    hostname = "node-01"
    domain = "example.com"
    env_type = "production"
    http_server = "nginx"
    users = [{"user": "admin"}, {"user": "builder"}]


class FakeSettings:
    limits = {}

    def get(self, key, default=None):
        return default


class FakeCore:
    def __init__(self):
        self.settings = FakeSettings()
        self._web_tokens = {}


def make_ctx(port=0):
    return Ctx(FakeCore(), FakePersona(), FakeSession(), asyncio.StreamReader(),
               FakeWriter(), port)


def req(path="/", method="GET", body=None, headers=None, query=None):
    return {"path": path, "method": method, "headers": headers or {},
            "body": body or b"", "query": query or {}, "host": "node-01"}


def response_text(ctx):
    return bytes(ctx.writer.buf).decode("utf-8", "replace")


def response_body(ctx):
    return bytes(ctx.writer.buf).split(b"\r\n\r\n", 1)[1]


def json_body(ctx):
    return json.loads(response_body(ctx))


async def call_api(module, app, path, data=None, *, method=None, headers=None,
                   query=None, status=200, ctx=None):
    if ctx is None:
        ctx = make_ctx()
    ctx.writer = FakeWriter()
    body = b"" if data is None else json.dumps(data).encode()
    hdr = {"content-type": "application/json", **(headers or {})}
    request = req(path, method or ("POST" if body else "GET"), body, hdr, query)
    assert await module.handle(ctx, app, request), (app, path)
    header, payload = bytes(ctx.writer.buf).split(b"\r\n\r\n", 1)
    assert header.startswith(f"HTTP/1.1 {status} ".encode()), (app, path, header)
    if status == 204:
        assert not payload and b"Content-Length:" not in header
    else:
        assert f"Content-Length: {len(payload)}".encode() in header.split(b"\r\n")
    return ctx


async def test_mc_apis():
    ctx = await call_api(v3mc, "pterodactyl", "/api/client",
                         query={"page": ["3"], "per_page": ["1"]})
    listing = json_body(ctx)
    assert listing["meta"]["pagination"]["total"] == 3 and len(listing["data"]) == 1
    server = listing["data"][0]["attributes"]
    base = "/api/client/servers/" + server["uuid"]
    stats = await call_api(v3mc, "pterodactyl", base + "/resources")
    assert json_body(stats)["attributes"]["current_state"] == "starting"
    files = await call_api(v3mc, "pelican", base + "/files/list")
    names = {f["attributes"]["name"] for f in json_body(files)["data"]}
    assert "mods" in names and "plugins" not in names
    await call_api(v3mc, "pelican", base + "/files/list", query={"directory": ["../"]}, status=404)
    unknown = await call_api(v3mc, "pelican", "/api/client/servers/missing/resources", status=404)
    assert json_body(unknown)["errors"][0]["status"] == "404"
    cmd = await call_api(v3mc, "pterodactyl", base + "/command", {"command": "private-value"}, status=204)
    assert not response_body(cmd)
    assert "private-value" in repr(cmd.session.events)
    assert any(e[0][1].get("action") == "command" for e in cmd.session.events)
    app_server = await call_api(v3mc, "pterodactyl", "/api/application/servers/3")
    assert json_body(app_server)["attributes"]["uuid"] == server["uuid"]
    wings = await call_api(v3mc, "pterodactyl-wings", "/api/servers/" + server["uuid"])
    assert json_body(wings)["state"] == "starting"
    await call_api(v3mc, "amp", "/APIBrowser.html")
    await call_api(v3mc, "mcsmanager", "/api/instance", query={"uuid": [server["uuid"]]})

    config = json_body(await call_api(v3mc, "dynmap", "/up/configuration"))
    assert not config["login-enabled"] and config["defaultworld"] == "world"
    world = json_body(await call_api(v3mc, "dynmap", "/up/world/world/0"))
    assert world["timestamp"] > 10**12 and world["currentcount"] == len(world["players"])
    assert world["updates"] == []
    settings = json_body(await call_api(v3mc, "bluemap", "/settings.json"))
    assert settings["maps"] == json_body(await call_api(v3mc, "bluemap", "/maps"))
    for map_id in settings["maps"]:
        for kind in ("players", "markers"):
            await call_api(v3mc, "bluemap", f"/maps/{map_id}/live/{kind}.json")
    await call_api(v3mc, "bluemap", "/maps/absent/live/players.json", status=404)
    overview = json_body(await call_api(v3mc, "plan", "/v1/network/overview"))
    assert overview["servers"] == 3 and overview["players_online"] == 9


async def test_rcon():
    ctx = make_ctx(25575)

    async def handler(reader, writer):
        c = Ctx(FakeCore(), FakePersona(), FakeSession(), reader, writer, 25575)
        await mc.rcon_handler(c)
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    def pkt(rid, typ, body=b""):
        payload = struct.pack("<ii", rid, typ) + body + b"\x00\x00"
        return struct.pack("<i", len(payload)) + payload

    writer.write(pkt(7, 3, b"secret\x00"))
    await writer.drain()
    hdr = await reader.readexactly(4)
    n = struct.unpack("<i", hdr)[0]
    auth = await reader.readexactly(n)
    rid, typ = struct.unpack("<ii", auth[:8])
    assert rid == 7 and typ == 2, (rid, typ)
    writer.write(pkt(8, 2, b"list\x00"))
    await writer.drain()
    n = struct.unpack("<i", await reader.readexactly(4))[0]
    out = await reader.readexactly(n)
    assert b"players online" in out, out
    writer.close()
    await writer.wait_closed()
    server.close()
    await server.wait_closed()


async def test_query_bedrock():
    sid = b"\x01\x02\x03\x04"
    handshake = b"\xfe\xfd\x09" + sid
    r = mc.query_handler(handshake, make_ctx(25565))
    assert r and r[0] == 9 and r[1:5] == sid
    token = r[5:-1].decode()
    stat = b"\xfe\xfd\x00" + sid + struct.pack(">I", int(token)) + b"\x00\x00\x00\x00"
    r2 = mc.query_handler(stat, make_ctx(25565))
    assert r2 and b"splitnum" in r2 and b"hostname" in r2, r2[:64]
    ping = b"\x01" + b"\x00" * 8 + mc.RAKNET_MAGIC + b"\x00" * 8
    basic = mc.query_handler(stat[:11], make_ctx(25565))
    assert basic.startswith(b"\x00" + sid) and basic.endswith(struct.pack("<H", 25565) + b"127.0.0.1\x00")
    assert r2.endswith(bytes(2))
    other = make_ctx(25565)
    other.session.source_ip = "203.0.113.10"
    assert mc.query_handler(stat, other) is None
    assert mc.query_handler(stat[:7] + b"\xff" * 4, make_ctx(25565)) is None
    assert mc.query_handler(stat + b"x", make_ctx(25565)) is None
    assert mc.bedrock_handler(b"\x01" + bytes(32), make_ctx(19132)) is None
    assert mc.bedrock_handler(b"\x05" + bytes(17), make_ctx(19132)) is None
    pong = mc.bedrock_handler(ping, make_ctx(19132))
    assert pong and pong[0] == 0x1C and mc.RAKNET_MAGIC in pong, pong[:24]


async def test_http_personas():
    # Pterodactyl login page
    ctx = make_ctx(80)
    await v3mc._pterodactyl(ctx, "pterodactyl", req("/"))
    assert "Pterodactyl" in response_text(ctx)

    # Crafty v2 login
    ctx = make_ctx(8443)
    body = json.dumps({"username": "admin", "password": "pw"}).encode()
    await v3mc._crafty(ctx, "crafty", req("/api/v2/auth/login", "POST", body,
                                         {"content-type": "application/json"}))
    assert '"status": "ok"' in response_text(ctx), response_text(ctx)[:200]

    # OneBot HTTP + echo
    ctx = make_ctx(5700)
    body = json.dumps({"action": "get_login_info", "echo": 42}).encode()
    await v3qq._onebot_http(ctx, "onebot", req("/", "POST", body,
                                               {"content-type": "application/json"}))
    out = response_text(ctx)
    assert '"user_id": 10001' in out and '"echo": 42' in out, out[:300]

    # NapCat QR
    ctx = make_ctx(6099)
    await v3qq._napcat(ctx, "napcat", req("/api/QQLogin/GetQQLoginQrcode"))
    assert "qrcode" in response_text(ctx)

    # Ollama tags
    ctx = make_ctx(11434)
    await v3ai._ollama(ctx, "ollama", req("/api/tags"))
    assert "llama3.1:8b" in response_text(ctx)

    # OpenAI model list
    ctx = make_ctx(8000)
    await v3ai._openai(ctx, "openai", req("/v1/models", headers={
        "authorization": "Bearer sk-test"}))
    assert "gpt-4o-mini" in response_text(ctx)

    # OpenAI streaming SSE
    ctx = make_ctx(8000)
    body = json.dumps({"model": "gpt-4o-mini", "stream": True,
                       "messages": [{"role": "user", "content": "hello"}]}).encode()
    await v3ai._openai(ctx, "openai", req("/v1/chat/completions", "POST", body,
                                          {"authorization": "Bearer sk-test",
                                           "content-type": "application/json"}))
    out = response_text(ctx)
    assert "chat.completion.chunk" in out and "[DONE]" in out, out[:200]

    # HUSTOJ problem page
    ctx = make_ctx(8080)
    await v3oi._hustoj(ctx, "hustoj", req("/problem.php", query={"id": ["1001"]}))
    assert "A + B Problem" in response_text(ctx)

    # DOMjudge API
    ctx = make_ctx(80)
    await v3oi._domjudge(ctx, "domjudge", req("/api/v4/contests"))
    assert "practice" in response_text(ctx)


async def main():
    await test_rcon()
    await test_query_bedrock()
    await test_http_personas()
    await test_mc_apis()
    print("all v3 smoke tests passed")


if __name__ == "__main__":
    asyncio.run(main())
