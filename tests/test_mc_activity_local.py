"""In-memory simulators and loopback-only console tests."""
import json
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_v3_local import make_ctx
from hp import bus, mc_activity as activity, web
from hp.sim import http, mc


def records(ctx):
    items = [args[1] for args, _ in ctx.session.events if args[0] == "MC_ACTIVITY"]
    assert "PRIVATE" not in repr(items)
    return items


def stream(port, data):
    ctx = make_ctx(port)
    ctx.persona.app_for = lambda _: "generic"
    ctx.persona.http_apps = []
    ctx.reader.feed_data(data)
    ctx.reader.feed_eof()
    return ctx


def handshake(intent):
    return mc._packet(0, mc._varint(mc.MC_PROTOCOL) + mc._string(b"PRIVATE.local\0FML2\0")
                      + (25565).to_bytes(2, "big") + bytes([intent]))


class Simulators(unittest.IsolatedAsyncioTestCase):
    async def test_java(self):
        ctx = stream(25565, handshake(1) + mc._packet(0) + mc._packet(1, bytes(8)))
        await mc.minecraft_handler(ctx)
        items = records(ctx)
        self.assertEqual([r["action"] for r in items], ["handshake", "status", "ping", "end"])
        self.assertEqual(items[0]["forge"], "FML2")
        self.assertEqual(items[0]["host_kind"], "域名或主机名")
        self.assertTrue(items[0]["port_match"] and items[0]["same_version"])
        self.assertEqual(items[-1]["frames"], 3)
        self.assertIn("wait_ms", items[2])

    async def test_proxy_login(self):
        ctx = stream(25577, handshake(2) + mc._packet(0, mc._string("PRIVATE") + bytes(16)))
        await mc.minecraft_handler(ctx)
        start, login, end = records(ctx)
        self.assertEqual(start["channel"], "proxy")
        self.assertFalse(start["port_match"])
        self.assertEqual(login["result"], "denied")
        self.assertTrue(login["standard_name"] and login["uuid_field"])
        self.assertEqual(end["frames"], 2)

    async def test_legacy_and_bad_frames(self):
        for payload, action, result in [(b"\xfe", "legacy", "reply"), (b"", "handshake", "incomplete"),
                                        (b"\0", "frame", "invalid"), (b"\x05\x01", "frame", "incomplete"),
                                        (handshake(1), "status", "incomplete")]:
            ctx = stream(25565, payload)
            await mc.minecraft_handler(ctx)
            self.assertIn((action, result), [(d["action"], d["result"]) for d in records(ctx)])

    async def test_rcon_summary(self):
        cmd = mc._rcon_packet(1, 2, b"say PRIVATE")
        ctx = stream(25575, cmd + mc._rcon_packet(2, 3, b"PRIVATE") + cmd)
        await mc.rcon_handler(ctx)
        blocked, auth, reply, end = records(ctx)
        self.assertEqual(blocked["result"], "denied")
        self.assertEqual(auth["result"], "allowed")
        self.assertEqual(reply["category"], "消息")
        self.assertEqual((end["commands"], end["attempts"], end["blocked"]), (2, 1, 1))

    async def test_udp(self):
        ctx = make_ctx(25565)
        sid = b"abcd"
        challenge = mc.query_handler(b"\xfe\xfd\x09" + sid, ctx)
        request = b"\xfe\xfd\0" + sid
        valid = request + int(challenge[5:-1]).to_bytes(4, "big")
        for payload in (valid, valid + bytes(4), request + bytes([255])*4, b"xx"):
            mc.query_handler(payload, ctx)
        self.assertEqual([d["action"] for d in records(ctx)], ["challenge", "basic", "full", "token", "frame"])
        ctx = make_ctx(19132)
        for payload in (b"\1"+bytes(8)+mc.RAKNET_MAGIC+bytes(8), b"\5"+mc.RAKNET_MAGIC+b"\x0b",
                        b"\7"+mc.RAKNET_MAGIC+bytes(7)+b"\x05\x78"+bytes(8), b"\5PRIVATE", b"\xfe"):
            mc.bedrock_handler(payload, ctx)
        ping, first, second, bad, game = records(ctx)
        self.assertTrue(ping["magic_ok"])
        self.assertEqual((first["version"], second["mtu"]), (11, 1400))
        self.assertEqual((bad["result"], game["action"]), ("invalid", "game"))

    async def test_apps(self):
        for port, path, app, action in [(23333, "/api/overview", "mcsmanager", "overview"),
                                        (8100, "/settings.json", "bluemap", "map_config"),
                                        (8804, "/v1/network/overview", "plan", "overview"),
                                        (8123, "/up/world/world/0", "dynmap", "world")]:
            request = f"GET {path}?q=PRIVATE HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ctx = stream(port, request.encode())
            await http.http_handler(ctx)
            item, = records(ctx)
            self.assertEqual((item["app"], item["action"], item["status"], item["params"]), (app, action, 200, 1))
        ctx = stream(23333, b"POST /api/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
        ctx.session.login = lambda *args, **kwargs: False
        await http.http_handler(ctx)
        self.assertEqual(records(ctx)[0]["result"], "denied")
        ctx = stream(11434, b"GET /api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await http.http_handler(ctx)
        self.assertFalse(records(ctx))

    async def test_keepalive(self):
        ctx = stream(8100, b"HEAD /settings.json HTTP/1.1\r\nHost: localhost\r\n\r\n"
                     b"GET /maps/world/live/markers.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await http.http_handler(ctx)
        head, markers = records(ctx)
        self.assertEqual((head["method"], head["response_bytes"]), ("HEAD", 0))
        self.assertEqual((markers["action"], markers["depth"]), ("markers", 4))
        self.assertGreater(markers["response_bytes"], 0)

    async def test_ws(self):
        ctx = stream(23333, b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                     b"Sec-WebSocket-Key: PRIVATE\r\n\r\n\x81\x87" + bytes(4) + b"PRIVATE\x81\x00")
        await http.http_handler(ctx)
        opened, msg, invalid = records(ctx)
        self.assertEqual(opened["action"], "upgrade")
        self.assertEqual((msg["action"], msg["request_bytes"]), ("text", 7))
        self.assertEqual(invalid["result"], "invalid")


class Console(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        output = bus.EventBus(path/"db", path/"journal")
        output.start()
        ts = time.time()-1
        for i, result in enumerate(["seen", "invalid", "denied", "reply", "closed", "reply"]):
            output.emit(dict(event_id=f"e{i}", ts=ts-(90000 if i == 5 else 0),
                             session_id="ses_"+str(i%2)*20, source_ip="192.0.2.1", protocol="tcp",
                             dest_port=25565, event_type="PROBE" if i==4 else "MC_ACTIVITY",
                             data=dict(action="handshake", channel="java", version=767, result=result,
                                       password="PRIVATE", app="PRIVATE", reason="PRIVATE")))
        output.stop()
        self.reader = bus.Reader(path/"db")
        self.core = SimpleNamespace(reader=self.reader, personas=[])
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.core, "local-test"))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def get(self, query="", status=200, auth=True):
        c = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("GET", "/api/minecraft?"+query, headers={"X-Token":"local-test"} if auth else {})
            response = c.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, raw[:100])
            self.assertNotIn(b"PRIVATE", raw)
            return json.loads(raw)
        finally:
            c.close()

    def test_auth_and_filters(self):
        self.get(status=401, auth=False)
        for arg in ["hours=2", "limit=101", "before=-1", "session=bogus", "ip=bad",
                    "version=-1", "app=foo", "channel=bad", "category=bad", "until=0", "port=65536", "result=bad"]:
            self.get(arg, 400)
        d = self.get("ip=192.0.2.1&port=25565&version=767&channel=java&action=handshake&result=denied")
        self.assertEqual(d["summary"]["n"], 1)
        self.assertEqual(self.get("session=ses_"+"0"*20)["summary"]["n"], 2)
        self.assertEqual(self.get("hours=168")["summary"]["n"], 5)

    def test_cursor(self):
        first = self.get("limit=2")
        self.assertEqual(first["summary"], dict(n=4, sessions=2, sources=1, replies=1, anomalies=1, denied=1))
        second = self.get(f"limit=2&before={first['next']}&until={first['until']}")
        self.assertIsNone(second["next"])
        self.assertEqual(first["summary"], second["summary"])
        self.assertEqual([d["data"]["result"] for d in first["items"]+second["items"]],
                         ["reply", "denied", "invalid", "seen"])


if __name__ == "__main__":
    unittest.main()
