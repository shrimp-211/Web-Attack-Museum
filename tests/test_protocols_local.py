"""Defensive protocol and event-context checks using only temporary local resources."""
import asyncio
import json
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dispatch_local import Core, Dispatcher, frame, frames
from test_mc_activity_local import handshake
from hp import bus, sdk
from hp.dispatcher import UDPDispatcher
from hp.session import Session
from hp.sim import mc, udp

UPGRADE = (b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
           b"Authorization: Bearer PRIVATE\r\n\r\n")


class NewProtocols(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.core = Core()
        self.dispatcher = Dispatcher(self.core)
        self.addCleanup(self.dispatcher.stop)

    async def exchange(self, port, msg):
        listener = await self.dispatcher.start_test_listener(port)
        reader, writer = await asyncio.open_connection("127.0.0.1", listener)
        try:
            writer.write(msg[:1])
            await writer.drain()
            await asyncio.sleep(.005)
            writer.write(msg[1:])
            writer.write_eof()
            reply = await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertNotEqual(self.core.last.ended, "error")
        if port != 25577:
            self.assertNotIn("PRIVATE", repr(self.core.last.events))
            self.assertNotIn("raw_stream", repr(self.core.last.events))
        return reply

    async def test_msmp(self):
        methods = ["rpc.discover", "minecraft:server/status", "minecraft:players", "minecraft:unsupported"]
        data = b"".join(frame(dict(jsonrpc="2.0", id=i, method=m)) for i, m in enumerate(methods))
        data += frame(dict(jsonrpc="2.0", method="minecraft:players"))
        data += frame(b"PRIVATE", 9)+frame(b"", 8)
        header, raw = (await self.exchange(25585, UPGRADE+data)).split(b"\r\n\r\n")
        self.assertIn(b"101 Switching", header)
        schema, status, players, denied, pong, close = frames(raw)
        self.assertEqual(len(schema["result"]["methods"]), 3)
        self.assertTrue(status["result"]["started"])
        self.assertEqual(players["result"], [])
        self.assertEqual(denied["error"]["code"], -32601)
        self.assertEqual((pong, close), ((138,b"PRIVATE"), (136,b"")))

    async def test_msmp_bounds(self):
        bad = UPGRADE.replace(b"Host:", b"Origin: https://example.invalid\r\nHost:")
        self.assertIn(b"400 Bad Request", await self.exchange(25585,bad))
        for data in (b"\x81\x00", b"\x81\xfe\xff\xff"):
            resp = await self.exchange(25585, UPGRADE+data)
            self.assertEqual(frames(resp.split(b"\r\n\r\n")[1])[0][0],136)

    async def test_classic(self):
        reply = await self.exchange(25566,b"\0\x07"+b"PRIVATE".ljust(128)+b"B")
        self.assertEqual((len(reply),reply[0]), (65,14))
        self.assertIn("'cpe': True",repr(self.core.last.events))
        self.assertEqual(await self.exchange(25566, b"\x00"), b"")

    async def test_optional_proxy_header(self):
        payload = handshake(1)+mc._packet(0)+mc._packet(1, bytes(8))
        v1 = b"PROXY TCP4 192.0.2.56 192.0.2.1 1234 25577\r\n"
        v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"+bytes(12)
        for header in (b"",v1,v2):
            reply = await self.exchange(25577, header+payload)
            self.assertIn(b"Paper", reply)
            self.assertEqual(self.core.last.source_ip, "203.0.113.9")
        self.assertEqual(await self.exchange(25577, v2[:14]+b"\xff\xff"), b"")

    async def test_queue_protocols(self):
        resp = await self.exchange(11300, b"list-tubes\r\nstats\r\nquit\r\n")
        self.assertIn(b"default\n\r\nOK ", resp)
        self.assertIn(b"current-jobs-ready", resp)
        resp = await self.exchange(4730,b"version\nstatus\n"+struct.pack(">4sII",b"\0REQ",16,7)+b"PRIVATE")
        self.assertTrue(resp.endswith(struct.pack(">4sII",b"\0RES",17,7)+b"PRIVATE"))
        self.assertEqual(await self.exchange(4730,struct.pack(">4sII",b"\0REQ",16,4096)),b"")

    async def test_udp_metadata(self):
        disp = UDPDispatcher(self.dispatcher)
        original = self.core.new_session
        def create(*args):
            s = original(*args)
            s.persona = self.core.persona
            return s
        self.core.new_session = create
        disp._send_reply = Mock(return_value=4)
        for port, data, service in [
            (4445,b"[MOTD]PRIVATE[/MOTD][AD]25565[/AD]","minecraft-lan"),
            (1700,b'\x02ab\x00'+bytes(8)+b'{"stat":{"name":"PRIVATE"}}',"semtech-udp"),
            (2055,b"\0\5\0\1"+bytes(68),"netflow"),
            (4739,b"\0\x0a\0\x18"+bytes(12)+b"\0\2\0\x08"+bytes(4),"ipfix")]:
            disp._dispatch(data,"192.0.2.1",234,"192.0.2.2",port)
            self.assertEqual(self.core.last.service,service)
            self.assertNotIn("PRIVATE", repr(self.core.last.events))
            self.assertNotIn("payload_b64", repr(self.core.last.events))
            self.assertNotIn("invalid", repr(self.core.last.events))
        disp._send_reply.assert_called_once_with("192.0.2.1",234,"192.0.2.2",1700,b"\x02ab\x01")
        for port in (4445,1700,2055,4739):
            self.assertIsNone(udp.HANDLERS[port](b"?",SimpleNamespace(session=self.core.last)))

    async def test_catalog(self):
        entries = {row["service"]: row for row in sdk.catalog(None)}
        self.assertEqual(entries["minecraft-msmp"]["ports"],[25585])
        self.assertEqual(entries["bedrock"]["ports"],[19132,19133])
        self.assertEqual(entries["gearman"]["ports"],[4730])

    async def test_session_context_and_upgrade(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            database = path/"db"
            conn = sqlite3.connect(database)
            conn.executescript(bus.SCHEMA.replace("evidence_hash TEXT,\n    context_json TEXT", "evidence_hash TEXT"))
            conn.execute("INSERT INTO events(event_id,ts) VALUES('old',1)")
            conn.commit()
            conn.close()
            writer = bus.EventBus(database,path/"journal")
            writer.start()
            self.core.bus = writer
            self.core.persona.id = "demo"
            self.core.sessions.end = lambda s,reason: s.close(reason)
            def create(ip,sport,port,proto,service,persona):
                self.core.last = Session(self.core,ip,sport,port,proto,service,persona)
                return self.core.last
            self.core.new_session = create
            req = b"GET /settings.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            try:
                self.core.router.lookup = lambda port: None
                port = await self.dispatcher.start_test_listener(8100)
                reader, out = await asyncio.open_connection("127.0.0.1",port)
                out.write(req)
                await out.drain()
                reply = await asyncio.wait_for(reader.read(),3)
                out.close()
                await out.wait_closed()
            finally:
                writer.stop()
            db = bus.Reader(database)
            self.assertIsNone(db.one("SELECT context_json FROM events WHERE event_id='old'")["context_json"])
            session = db.one("SELECT * FROM sessions")
            self.assertEqual((session["bytes_in"],session["bytes_out"]), (len(req),len(reply)))
            summary = json.loads(session["meta"])["activity"]
            self.assertEqual(summary["groups"]["HTTP 响应"],1)
            events = db.q("SELECT * FROM events WHERE seq IS NOT NULL ORDER BY seq")
            prev = None
            for e in events:
                ctx = json.loads(e["context_json"])
                self.assertEqual(ctx.get("previous_id"),prev)
                self.assertNotIn("localhost",repr(ctx))
                self.assertIn("gap_ms", ctx)
                prev = e["event_id"]
            response = next(e for e in events if e["event_type"]=="HTTP_RESULT")
            request = next(e for e in events if json.loads(e["data"]).get("detail")=="raw_request")
            self.assertEqual(response["parent_event_id"],request["event_id"])
            self.assertEqual(json.loads(response["context_json"])["status"],200)


if __name__ == "__main__":
    unittest.main()
