"""In-memory simulators and loopback-only console tests."""
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_v3_local import make_ctx
from hp import bus, mc_activity as activity, web
from hp.session import Session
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

    async def test_java_phases_and_step_order(self):
        for prefix, phase in [(handshake(2), "登录"), (handshake(1), "状态"),
                              (handshake(1)+mc._packet(0), "延迟探测")]:
            with self.subTest(phase=phase):
                ctx = stream(25565, prefix + b"\x08\x00")
                await mc.minecraft_handler(ctx)
                events = records(ctx)
                self.assertEqual(events[-2]["phase"], phase)
                self.assertEqual(events[-1]["invalid_count"], 1)
                self.assertEqual(events[-1]["observations"], len(events)-1)
                self.assertEqual([e["step"] for e in events[:-1]], list(range(1, len(events))))
                self.assertEqual(events[-1]["last_action"], "frame")
                self.assertEqual(events[-2]["previous"], events[-3]["action"])

    async def test_java_handshake_details(self):
        ctx = stream(25565, handshake(3))
        await mc.minecraft_handler(ctx)
        item, end = records(ctx)
        self.assertEqual((item["action"], item["intent_name"], item["host_labels"]), ("transfer", "转移", 2))
        self.assertEqual(item["result"], "ignored")
        self.assertFalse(ctx.writer.buf)
        ctx = stream(25565, handshake(2)+mc._packet(0, mc._string(b"PRIVATE\xff")+bytes(17)))
        await mc.minecraft_handler(ctx)
        start, login, end = records(ctx)
        self.assertEqual(start["version_relation"], "相同")
        self.assertFalse(login["name_utf8"])
        self.assertEqual(login["login_tail"], "多于 16 字节")
        self.assertEqual(login["name_bytes"], 8)
        self.assertIn("login_wait_ms", login)
        self.assertEqual(end["denied_count"], 1)
        self.assertEqual(end["measured_out"], len(ctx.writer.buf))

    async def test_bedrock_order_and_notifications(self):
        ctx = make_ctx(19132)
        stage1 = b"\x05"+mc.RAKNET_MAGIC+b"\x0b"+bytes(32)
        stage2 = b"\x07"+mc.RAKNET_MAGIC+b"\x04"+bytes(6)+b"\x05\x78"+bytes(8)
        for packet in (stage2, stage1, stage1, stage2, b"\xfePRIVATE"):
            mc.bedrock_handler(packet, ctx)
        early, first, repeat, second, game = records(ctx)
        self.assertFalse(early["prior_seen"])
        self.assertEqual((first["padded_bytes"], first["mtu_offered"]), (32, 1400))
        self.assertEqual(repeat["streak"], 2)
        self.assertTrue(second["prior_seen"] and game["prior_seen"])
        self.assertIn("prior_ms", second)
        self.assertEqual((second["address_family"], second["mtu"]), ("IPv4", 1400))
        for packet_id, action in [(0x19, "incompatible"), (0x80, "connected"),
                                  (0xc0, "ack"), (0xa0, "nack"), (0x1c, "pong_peer")]:
            self.assertIsNone(mc.bedrock_handler(bytes([packet_id])+bytes(20), ctx))
            self.assertEqual(records(ctx)[-1]["action"], action)

    async def test_query_session_scope(self):
        a, b = make_ctx(25565), make_ctx(25565)
        prefix = b"\xfe\xfd"
        mc.query_handler(prefix+b"\x09abcd", a)
        bad = prefix+b"\x00abcd"+bytes([255])*4+bytes(4)
        for ctx in (a, b):
            mc.query_handler(bad, ctx)
            item = records(ctx)[-1]
            self.assertEqual(item["prior_seen"], ctx is a)
            self.assertTrue(item["padding_ok"])
            self.assertEqual((item["query_form"], item["result"]), ("完整", "denied"))
        mc.query_handler(bad[:-1]+b"x", b)
        self.assertFalse(records(b)[-1]["padding_ok"])

    async def test_rcon_categories(self):
        command = mc._rcon_packet(1, 2, b"/minecraft:tp @a PRIVATE")
        ctx = stream(25575, command + mc._rcon_packet(2, 2, b"save-all"))
        await mc.rcon_handler(ctx)
        first, second, end = records(ctx)
        self.assertEqual((first["category"], first["arg_count"]), ("传送", 2))
        self.assertTrue(first["leading_slash"] and first["namespaced"] and first["has_selector"])
        self.assertEqual((second["category"], second["command_index"]), ("存档管理", 2))
        self.assertEqual((end["repeats"], end["denied_count"]), (1, 2))

    async def test_real_session_finalizes_once(self):
        events = []
        sink = SimpleNamespace(emit=events.append, upsert_session=lambda _: None)
        session = Session(SimpleNamespace(bus=sink), "192.0.2.4", 1234, 19132, "udp", "bedrock",
                          SimpleNamespace(id="demo", hostname="test"))
        ctx = SimpleNamespace(session=session)
        mc.bedrock_handler(b"\xfePRIVATE", ctx)
        session.close("udp_idle")
        session.close("shutdown")
        activity.finish(session)
        self.assertEqual([e["event_type"] for e in events],
                         ["PROBE", "MC_ACTIVITY", "MC_ACTIVITY", "EXIT"])
        summary = events[-2]["data"]
        self.assertEqual(summary["end_cause"], "UDP 空闲")
        self.assertEqual(summary["measured_in"], 8)
        self.assertNotIn("PRIVATE", repr(summary))

    async def test_instance_routes_and_files(self):
        paths = [
            (80, "/api/client/servers/7f3c1a2e/files/list?directory=plugins", "directory", "插件", "paper", 200),
            (80, "/api/client/servers/5a0e88d1/files/download?file=mods/PRIVATE.jar", "download_file", "模组", "forge", 404),
            (80, "/api/client/servers/PRIVATE/backups/PRIVATE/restore", "backup_restore", None, None, 404),
            (23333, "/api/instances/5a0e88d1", "instances", None, "forge", 200),
        ]
        for port, path, action, kind, engine, status in paths:
            with self.subTest(path=path):
                ctx = stream(port, f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                await http.http_handler(ctx)
                item, = records(ctx)
                self.assertEqual((item["action"], item.get("file_kind")), (action, kind))
                self.assertEqual((item.get("engine"), item["status"]), (engine, status))
                self.assertEqual(item["instance_found"], engine is not None)
                self.assertNotIn("7f3c1a2e", repr(item))

    async def test_panel_body_limits_and_categories(self):
        for suffix, body, expected in [
            ("power", b'{"signal":"restart","junk":"PRIVATE"}', {"power":"重启"}),
            ("files/delete", b'{"files":["PRIVATE","a"],"root":"logs"}', {"file_count":2, "file_kind":"日志"}),
            ("files/write", b'{"files":["PRIVATE"],"root":"logs"}', {}),
            ("power", b'{"signal":["PRIVATE"]}', {}),
            ("power", b'{"signal":"restart"}'+b' '*16384, {}),
            ("power", b'['*1300+b']'*1300, {}),
        ]:
            ctx = make_ctx(80)
            request = dict(path="/api/client/servers/a/"+suffix, body=body, method="POST",
                           headers={"content-type":"application/json"})
            activity.web_start(ctx, "pterodactyl", request)
            activity.web_finish(ctx, 204, 0)
            item, = records(ctx)
            self.assertEqual({k: item[k] for k in ("power","file_count","file_kind") if k in item}, expected)

    async def test_maps_and_instance_actions(self):
        for app, path, action, dimension in [
            ("dynmap", "/tiles/world_nether/PRIVATE.png", "map_tile", "下界"),
            ("bluemap", "/maps/world_the_end/live/players.json", "players", "末地"),
            ("dynmap", "/up/world/PRIVATE/124", "map_update", "其他"),
            ("plan", "/v1/players/PRIVATE", "player_stats", None),
            ("mcsmanager", "/api/protected_instance/open", "server_start", None),
            ("pelican", "/api/client/servers/PRIVATE/schedules/1/execute", "schedule_run", None),
            ("pterodactyl", "/api/client/servers/PRIVATE/startup", "startup", None),
        ]:
            ctx = make_ctx(80)
            activity.web_start(ctx, app, dict(path=path, headers={}, body=b"", method="GET"))
            activity.web_finish(ctx, 404, 0)
            item, = records(ctx)
            self.assertEqual((item["action"], item.get("dimension")), (action, dimension))
            self.assertEqual(item["result"], "missing")

    async def test_ws_messages_and_close(self):
        def frame(op, payload):
            return bytes([0x80 | op, 0x80 | len(payload)])+bytes(4)+payload
        ctx = stream(23333, b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                     b"Sec-WebSocket-Key: PRIVATE\r\n\r\n"
                     + frame(1, b'{"event":"send command","args":["PRIVATE"]}')
                     + frame(1, b'{"event":"set state","args":["start"]}')
                     + frame(8, b"\x03\xe8PRIVATE"))
        await http.http_handler(ctx)
        upgrade, cmd, power, close = records(ctx)
        self.assertEqual((cmd["action"], cmd["arg_count"]), ("ws_command", 1))
        self.assertEqual(power["power"], "启动")
        self.assertEqual((close["close_code"], close["close_reason_bytes"]), (1000, 7))

    async def test_ws_incomplete(self):
        for part, phase in [(b"\x81", "帧头"), (b"\x81\xfe", "长度"), (b"\x81\x81", "掩码"),
                            (b"\x81\x82"+bytes(5), "载荷")]:
            ctx = stream(23333, b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                         b"Sec-WebSocket-Key: PRIVATE\r\n\r\n"+part)
            await http.http_handler(ctx)
            item = records(ctx)[-1]
            self.assertEqual((item["result"], item["phase"]), ("incomplete", phase))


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

    def test_extra_filters(self):
        for bad in ["focus=bad", "file_kind=bad", "intent_name=bad", "method=DROP",
                    "phase=bad", "status=99", "status=600", "engine=bad", "power=bad"]:
            self.get(bad, 400)
        self.assertEqual(self.get("focus=anomaly")["summary"]["n"], 1)
        self.assertEqual(self.get("focus=prior")["summary"]["n"], 0)
        self.assertEqual(self.get("focus=mismatch")["summary"]["n"], 0)
        conn = sqlite3.connect(self.reader.db_path)
        self.addCleanup(conn.close)
        with conn:
            data = dict(action="read_file", channel="panel", file_kind="插件", method="GET",
                        engine="paper", status=404, result="missing", streak=3, previous="PRIVATE",
                        power="PRIVATE", dimension="PRIVATE", instance_state="PRIVATE")
            conn.execute("UPDATE events SET data=? WHERE event_id='e1'", (json.dumps(data),))
        for query in [dict(focus="repeat"), dict(focus="file", file_kind="插件", engine="paper"),
                      dict(method="GET", status=404)]:
            d = self.get(urlencode(query))
            self.assertEqual(d["summary"]["n"], 1)
            self.assertEqual(d["items"][0]["data"]["action"], "read_file")
            self.assertIn("end_cause", d["labels"])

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
