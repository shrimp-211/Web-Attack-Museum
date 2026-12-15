"""Run isolated HTTP discovery endpoints: python scripts/readonly_backends.py --base-port 18400."""
import argparse
import json
import sys
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp.sim import v3ai, v3mc, v3oi


def profiles():
    ctx = SimpleNamespace(persona=SimpleNamespace(hostname="game-01"))
    servers = v3mc._servers(ctx)
    panel = {"/api/client": {"object": "list", "data": [v3mc._ptero_server_obj(s, ctx) for s in servers]}}
    version = {"app_name": "OneBot", "app_version": "1.0", "protocol_version": "v11"}
    onebot = {"/get_status": {"status": "ok", "retcode": 0, "data": {"online": True, "good": True}},
              "/get_version_info": {"status": "ok", "retcode": 0, "data": version}}
    problems = [{"id": str(p[0]), "name": p[1], "label": chr(65 + i), "time_limit": p[2]}
                for i, p in enumerate(v3oi.PROBLEMS)]
    routes = {
        "pterodactyl": panel, "pelican": panel,
        "ollama": {"/api/tags": v3ai._ollama_tags()},
        "vllm": {"/v1/models": v3ai._openai_models()},
        "llamacpp": {"/health": {"status": "ok"}},
        "sglang": {"/get_model_info": {"model_path": "demo/model", "is_generation": True}},
        "litellm": {"/health/liveliness": "I'm alive!"},
        "open-webui": {"/health": {"status": True}, "/api/version": {"version": "0.5.7"}},
        "librechat": {"/health": "OK"}, "langflow": {"/health_check": {"status": "ok"}},
        "flowise": {"/api/v1/ping": "pong"},
        "domjudge": {"/api/v4/contests": [{"id": "practice", "name": "Practice Session"}],
                     "/api/v4/contests/practice/problems": problems},
        "judge0": {"/statuses": [{"id": i, "description": d} for i, d in enumerate(
            ["In Queue", "Processing", "Accepted", "Wrong Answer"], 1)],
                   "/languages": [{"id": 71, "name": "Python (3.8.1)"}]},
    }
    for name in ("NapCat", "LLOneBot", "Lagrange.OneBot"):
        routes[name.lower()] = {**onebot, "/get_version_info": {**onebot["/get_version_info"],
                                "data": {**version, "app_name": name}}}
    return routes


class ReadOnlyHandler(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *args):
        pass

    def respond(self, status, payload, route=None):
        plain = isinstance(payload, str)
        body = (payload if plain else json.dumps(payload, ensure_ascii=False)).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/plain" if plain else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if status == 405:
            self.send_header("Allow", "GET, HEAD")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        print(json.dumps({"time": self.log_date_time_string(), "service": self.server.profile,
                          "route": route, "status": status}), flush=True)

    def do_GET(self):
        route = self.path.partition("?")[0]
        if route in self.server.routes:
            self.respond(200, self.server.routes[route], route)
        else:
            self.respond(404, {"error": "not found"})

    do_HEAD = do_GET

    def send_error(self, code, message=None, explain=None):
        if code == 501:
            code = 405
        self.respond(code, {"error": "request rejected"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-port", type=int, default=18400)
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    services = profiles()
    if not 1 <= args.base_port <= 65536 - len(services):
        parser.error("base port leaves insufficient ports for all services")
    with ExitStack() as stack:
        servers = []
        for port, (name, routes) in enumerate(services.items(), args.base_port):
            if args.list:
                print(name, port, *routes)
                continue
            server = stack.enter_context(HTTPServer(("127.0.0.1", port), ReadOnlyHandler))
            server.profile, server.routes = name, routes
            servers.append(server)
        if servers:
            for server in servers:
                Thread(target=server.serve_forever, daemon=True).start()
            print(f"Listening on 127.0.0.1:{args.base_port}-{args.base_port + len(servers) - 1}", flush=True)
            try:
                Event().wait()
            except KeyboardInterrupt:
                pass
            finally:
                for server in servers:
                    server.shutdown()


if __name__ == "__main__":
    main()
