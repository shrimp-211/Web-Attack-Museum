"""Offline policy, Docker lifecycle, control plane and real loopback TCP tests."""
import asyncio
import copy
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from hp import backend_profiles as profiles, web
from hp.config import DEFAULTS, Paths, Settings
from hp.dispatcher import Dispatcher
from hp.dynbackends import DynamicBackends
from test_dispatch_local import Core


class BackendTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.core = Core()
        self.core.paths = Paths(tmp.name, tmp.name)
        self.core.settings = Settings(self.core.paths)
        self.core.reader = Mock()
        self.core.bus = Mock()
        self.cfg = self.core.settings["dynamic_backends"]

    def manager(self, **cfg):
        self.cfg.update(cfg)
        mgr = self.core.dynbackends = DynamicBackends(self.core)
        mgr._docker = Mock(side_effect=AssertionError("unexpected Docker call"))
        return mgr

    def test_defaults_and_isolation(self):
        template = json.loads((ROOT / "config/settings.template.json").read_text())
        self.assertEqual(template["dynamic_backends"], DEFAULTS["dynamic_backends"])
        mgr = self.manager()
        for key, (port, _) in profiles.PROFILES.items():
            self.assertFalse(mgr.enabled_for(key, port))
            self.assertNotIn(port, mgr.port_map)
        self.cfg["profiles"]["apache"]["enabled"] = True
        self.assertFalse(DEFAULTS["dynamic_backends"]["profiles"]["apache"]["enabled"])
        self.assertEqual(DEFAULTS["web"]["token"], "")
        self.assertTrue(mgr.enabled_for("http", 80))
        self.assertEqual(self.core.settings.file.stat().st_mode & 0o777, 0o600)
        self.core.settings.file.write_text("{")
        with self.assertRaises(ValueError):
            Settings(self.core.paths)
        self.assertEqual(self.core.settings.file.read_text(), "{")

    def test_conflicts_and_limits(self):
        mgr = self.manager()
        for value in (True, -1, 70000, 18081, 65531, 2222, 6333, 50001, 10101, 3001, 8099):
            with self.subTest(port=value), self.assertRaises(ValueError):
                mgr.validate_policy({"profiles": {"nats": {"enabled": True, "ports": [value]}}})
        for bad in ({"profiles": {"nats": {"image": "untrusted"}}},
                    {"profiles": {"nats": {"ports": []}}}, {"profiles": {"unknown": {}}},
                    {"profiles": {"apache": {"ports": [1234, 1234]}}},
                    {"profiles": {"nats": {"enabled": True, "ports": [6380]},
                                  "valkey": {"enabled": True}}},
                    {"connect_timeout": False}, {"buffer_bytes": 1}, {"failure_cooldown": -1}):
            with self.subTest(cfg=bad), self.assertRaises(ValueError):
                mgr.validate_policy(bad)

    def test_network_and_docker_args(self):
        mgr = self.manager(profiles={k: {"enabled": True} for k in profiles.PROFILES})
        mgr._inspect = Mock(return_value=None)
        mgr._ip = Mock(return_value="192.0.2.1")
        mgr._ready = Mock(return_value=True)
        mgr._docker = Mock(return_value=SimpleNamespace(returncode=0, stdout='[{"Internal":true}]'))
        for name, (port, spec) in profiles.PROFILES.items():
            self.assertEqual(mgr.mapped_service(port), name)
            self.assertFalse(mgr.enabled_for(name, 12345))
            self.assertEqual(mgr.ensure(name)["port"], spec["container_port"])
            args = mgr._docker.call_args.args[0]
            self.assertEqual(args[0], "run")
            for token in ("--read-only", "no-new-privileges", "hp-profile-" + name, spec["image"]):
                self.assertIn(token, args)
            self.assertTrue(set(args).isdisjoint({"-p", "-v", "--privileged"}))
        mgr._docker.return_value.stdout = '[{"Internal":false}]'
        self.assertIsNone(mgr.ensure("nats"))
        calls = mgr._docker.call_count
        self.assertIsNone(mgr.ensure("nats"))
        self.assertEqual(mgr._docker.call_count, calls)

    def test_container_inspection_rejects_ambiguous_metadata(self):
        for output in ('[]', '[{"Internal":true}]', '[{"Config":{},"NetworkSettings":{},"State":{}}]',
                       '[{"Config":{},"NetworkSettings":{"Networks":1},"State":{"Running":true}}]'):
            with self.subTest(output=output):
                mgr = self.manager(profiles={"nats": {"enabled": True}})
                mgr._docker = Mock(return_value=SimpleNamespace(returncode=0, stdout=output))
                self.assertIsNone(mgr.ensure("nats"))
                mgr._docker.assert_called_once_with(["container", "inspect", "hp-dyn-nats"], timeout=10)
                self.assertFalse(mgr.starting)
                self.assertIn("nats", mgr.retry_at)

    def test_limits_and_eviction(self):
        mgr = self.manager(max_running=1, max_connections_per_service=1)
        self.assertTrue(mgr._reserve("redis"))
        self.assertFalse(mgr._reserve("mqtt"))
        mgr.reserved.clear()
        mgr.running["http"] = {"port": 80}
        self.assertFalse(mgr._reserve("redis"))  # pinned
        mgr.running.clear()
        mgr.running["redis"] = {"port": 6379}
        self.assertTrue(mgr.acquire("redis"))
        self.assertFalse(mgr.acquire("redis"))
        self.assertFalse(mgr.stop("redis"))
        self.assertFalse(mgr._reserve("mqtt"))
        mgr.release("redis")
        mgr._docker = Mock(return_value=SimpleNamespace(returncode=0))
        self.assertTrue(mgr._reserve("mqtt"))
        self.assertNotIn("redis", mgr.running)
        self.assertEqual(mgr.stops_total, 1)
        mgr.pinned.add("http")
        self.assertEqual(mgr.stats()["pinned"], 1)

    def test_api(self):
        mgr = self.manager()
        secret = self.core.settings.web_token
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.core, secret))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def req(status, body=None, auth=True):
            conn = http.client.HTTPConnection(*server.server_address, timeout=4)
            headers = {"Content-Type": "application/json"}
            if auth:
                headers["X-Token"] = secret
            try:
                conn.request("POST" if body else "GET", "/api/backends/policy",
                             json.dumps(body) if body else None, headers)
                response = conn.getresponse()
                raw = response.read()
                self.assertEqual(response.status, status, raw[:150])
                self.assertNotIn(secret.encode(), raw)
                self.assertNotIn(b"auth_log", raw)
                return json.loads(raw)
            finally:
                conn.close()

        req(401, auth=False)
        before = req(200)
        payload = {"revision": before["revision"], "config": copy.deepcopy(before["config"])}
        req(401, payload, False)
        payload["config"]["auto_pull"] = True
        req(400, payload)
        del payload["config"]["auto_pull"]
        payload["config"]["profiles"]["caddy"] = {"enabled": True, "ports": [18082]}
        req(400, payload)
        payload["config"]["profiles"]["caddy"]["ports"] = [19280, 19281]
        with patch.object(self.core.settings, "save", side_effect=OSError("disk full")):
            req(500, payload)
        self.assertEqual(req(200), before)
        self.assertTrue(req(200, payload)["pending"])
        req(409, payload)
        self.assertFalse(mgr.mapped_service(19280))
        mgr._docker.assert_not_called()
        self.core.settings = Settings(self.core.paths)
        self.assertEqual(self.core.settings.web_token, secret)
        self.core.dynbackends = DynamicBackends(self.core)
        self.assertEqual(self.core.dynbackends.mapped_service(19281), "caddy")
        self.assertFalse(req(200)["pending"])
        self.core.bus.audit.assert_called_once()

    def test_proxy(self):
        asyncio.run(self.exchange())

    async def exchange(self):
        mgr = self.manager(profiles={"nats": {"enabled": True},
                                     "caddy": {"enabled": True, "ports": [19280]}})
        dispatcher = Dispatcher(self.core)
        self.core.persona.service_name = lambda port: "unknown"
        self.core.router.detect = lambda *_: None
        self.core.router.lookup = Mock(side_effect=AssertionError("cached route used"))
        payload = b"opaque request with no known protocol" * 5000

        async def serve(reader, writer):
            if mode == "greeting":
                writer.write(b"INFO {}\r\n")
            else:
                data = await reader.read()
                writer.write(b"ack:" + data)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async with await asyncio.start_server(serve, "127.0.0.1", 0) as backend:
            port = backend.sockets[0].getsockname()[1]
            mgr.ensure = Mock(return_value={"host": "127.0.0.1", "port": port})
            try:
                for mode, dest in (("greeting", 4222), ("request", 19280)):
                    local = await dispatcher.start_test_listener(dest)
                    reader, writer = await asyncio.open_connection("127.0.0.1", local)
                    if mode == "request":
                        writer.write(payload)
                        await writer.drain()
                        writer.write_eof()
                    reply = await asyncio.wait_for(reader.read(), 2)
                    writer.close()
                    await writer.wait_closed()
                    self.assertEqual(reply, b"INFO {}\r\n" if mode == "greeting" else b"ack:" + payload)
                    self.assertEqual(self.core.last.ended, "real-backend")
                    self.assertFalse(mgr.connections)
                self.core.router.lookup.assert_not_called()
            finally:
                dispatcher.stop()


if __name__ == "__main__":
    unittest.main()
