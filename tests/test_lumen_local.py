"""Offline functional test for the Lumen personal project."""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "real-services" / "personal"
sys.path.insert(0, str(APP_DIR))

tmp = Path(tempfile.mkdtemp(prefix="lumen-test-"))
os.environ["LUMEN_DATA"] = str(tmp)
for key in ("LUMEN_DB", "LUMEN_UPLOADS", "LUMEN_LOG_DIR", "LUMEN_LOG_BACKUPS", "LUMEN_LOG_MAX_BYTES"):
    os.environ.pop(key, None)
os.environ["LUMEN_ADMIN_PASSWORD"] = "Test-Admin-Pass-2026"
os.environ["LUMEN_SECRET"] = "test-secret-not-for-production"

import app as lumen  # noqa: E402

lumen.app.config["TESTING"] = True


@lumen.app.get("/__test_boom")
def _boom_for_logging_test():
    raise RuntimeError("Test-Boom-Marker")


def csrf(client):
    with client.session_transaction() as sess:
        return sess.get("csrf", "")


def main():
    client = lumen.app.test_client()

    # Landing + login page render.
    r = client.get("/")
    assert r.status_code == 200 and "Lumen" in r.get_data(as_text=True)
    r = client.get("/login")
    assert r.status_code == 200 and "登录" in r.get_data(as_text=True)
    token = csrf(client)
    assert token

    # CSRF must be enforced.
    r = client.post("/login", data={"username": "linyu", "password": "x"})
    assert r.status_code == 400, r.status_code

    assert client.post("/login", data={"_csrf": "错误"}).status_code == 400
    r = client.post("/login", data={"_csrf": token, "username": "linyu",
                                    "password": "wrong-password-marker"})
    assert r.status_code == 401
    failed_id = r.headers["X-Request-Id"]

    # Register a normal user.
    r = client.post("/register", data={
        "_csrf": token, "username": "tester", "email": "tester@example.com",
        "password": "A-long-test-password"}, follow_redirects=False)
    assert r.status_code == 302, (r.status_code, r.get_data(as_text=True)[:200])

    # Login as the seeded owner.
    client.get("/login")
    token = csrf(client)
    r = client.post("/login", data={
        "_csrf": token, "username": "linyu",
        "password": "Test-Admin-Pass-2026"}, follow_redirects=False)
    assert r.status_code == 302, (r.status_code, r.get_data(as_text=True)[:300])

    for path in ("/dashboard", "/notes", "/files", "/settings", "/admin",
                 "/healthz", "/metrics"):
        r = client.get(path)
        assert r.status_code == 200, (path, r.status_code)
    assert "lumen_up 1" in client.get("/metrics").get_data(as_text=True)

    # Create a note.
    client.get("/notes/new")
    token = csrf(client)
    r = client.post("/notes/new", data={
        "_csrf": token, "title": "Test note", "body": "hello world",
        "public": "1"}, follow_redirects=False)
    assert r.status_code == 302, (r.status_code, r.get_data(as_text=True)[:300])
    assert client.get(r.location).status_code == 200
    with lumen.app.app_context():
        share = lumen.db().execute("SELECT share_token FROM notes WHERE title='Test note'").fetchone()[0]
    assert client.get("/share/" + share).status_code == 200
    r = client.get("/notes")
    assert "Test note" in r.get_data(as_text=True)

    # Upload a file.
    r = client.post("/files/upload", data={
        "_csrf": csrf(client),
        "file": (io.BytesIO(b"hello upload"), "hello.txt")},
        content_type="multipart/form-data", follow_redirects=False)
    assert r.status_code == 302, (r.status_code, r.get_data(as_text=True)[:300])
    r = client.get("/files")
    assert "hello.txt" in r.get_data(as_text=True)

    # Create an API token and call the API.
    r = client.post("/settings", data={"_csrf": csrf(client), "action": "token",
                                       "name": "test"}, follow_redirects=True)
    text = r.get_data(as_text=True)
    m = re.search(r"(lm_[A-Za-z0-9_-]{20,})", text)
    assert m, text[-800:]
    api_token = m.group(1)
    assert client.post("/files/upload", data={"_csrf": csrf(client),
                       "file": (io.BytesIO(b"discard"), "blocked.exe")}).status_code == 302
    api = lumen.app.test_client(use_cookies=False)
    r = api.get("/api/me", headers={"Authorization": "Bearer " + api_token})
    assert r.status_code == 200 and r.get_json()["username"] == "linyu", r.get_data(as_text=True)
    r = api.post("/api/notes", headers={"Authorization": "Bearer " + api_token},
                    json={"title": "API note", "body": "created via api"})
    assert r.status_code == 201, r.get_data(as_text=True)

    # Unauthenticated API is rejected (fresh client, no session cookie).
    anon = lumen.app.test_client()
    r = anon.get("/api/me")
    assert r.status_code == 401, r.status_code
    boom = lumen.app.test_client()
    lumen.app.config["TESTING"] = False
    r = boom.get("/__test_boom")
    assert r.status_code == 500 and b"Test-Boom-Marker" not in r.data
    lumen.app.config["TESTING"] = True

    assert anon.get("/api/notes").status_code == 401
    for value in ("Bearer ", "Bearer invalid-token-marker", "Bearer"):
        assert client.get("/api/me", headers={"Authorization": value}).status_code == 401
    assert api.post("/api/notes", headers={"Authorization": "Bearer " + api_token},
                    json=[1]).status_code == 400
    anon.get("/login")
    lumen.RATE["login:127.0.0.1"] = [lumen.time.time()] * 8
    assert anon.post("/login", data={"_csrf": csrf(anon)}).status_code == 429
    assert client.get("/notes?q=probe-secret-123").status_code == 200
    assert client.get("/unmatched/path-marker").status_code == 404
    assert "lumen_log_errors_total 0" in client.get("/metrics").get_data(as_text=True)

    # Structured logs retain full requests plus access/security/audit events.
    log_file = tmp / "logs" / "lumen.jsonl"
    records = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    events = {r["event"] for r in records}
    assert {"http.request", "http.raw_request", "login.failed", "csrf.denied", "login.succeeded",
            "api.unauthorized", "note.create"} <= events, events
    acc = [r for r in records if r["event"] == "http.request"]
    assert all(r["kind"] == "access" and r["request_id"] and r["route"] for r in acc)
    assert any(r["route"] == "/notes/<int:note_id>" for r in acc)
    raw_log = log_file.read_text(encoding="utf-8")
    raw_events = [r for r in records if r.get("kind") == "raw"]
    assert raw_events
    for marker in ("A-long-test-password", "Test-Admin-Pass-2026", "wrong-password-marker",
                   "Test-Boom-Marker", "invalid-token-marker", "probe-secret-123",
                   "path-marker", "Test note", "hello+world", "hello.txt", "blocked.exe",
                   "created via api", share, api_token, "tester@example.com"):
        assert marker in raw_log, marker
    register_raw = next(r for r in raw_events if r["raw_request"]["raw_target"] == "/register")
    assert register_raw["raw_request"]["body_bytes"] > 0
    assert register_raw["raw_request"]["content_type"].startswith("application/x-www-form-urlencoded")
    upload_raw = [r for r in raw_events if r["raw_request"]["raw_target"] == "/files/upload"]
    assert len(upload_raw) == 2 and any("hello upload" in r["raw_request"]["body_text"]
                                        for r in upload_raw)
    assert any(r["raw_request"]["path"] == "/api/me" for r in raw_events)
    assert any(any(k.lower() == "authorization" and api_token in v
                   for k, v in r["raw_request"]["headers"]) for r in raw_events)
    sec = [r for r in records if r["event"] == "http.request" and r["status"] == 401]
    assert any(r["route"] == "/api/me" for r in sec)
    assert {"audit", "security", "access", "raw"} <= {
        r["kind"] for r in records if r["request_id"] == failed_id}
    assert {"upload.rejected", "login.rate_limited", "token.create", "request.exception"} <= events
    assert any(r["event"] == "request.exception" and r.get("error_class") == "RuntimeError" for r in records)
    assert any(r["route"] == "/__test_boom" and r["status"] == 500 for r in acc)
    assert any(r["route"] == "/share/<token>" for r in acc)
    assert any(r["route"] == "/api/notes" and r["auth_method"] == "api_token" for r in acc)
    with lumen.app.app_context():
        details = str([row[0] for row in lumen.db().execute("SELECT detail FROM audit")])
    assert failed_id in details
    for marker in ("Test note", "hello.txt", "tester@example.com"):
        assert marker in details, marker
    metrics = client.get("/metrics").get_data(as_text=True)
    assert "lumen_http_requests_total " in metrics and "lumen_security_events_total " in metrics

    sink = next(h for h in lumen._log.handlers if isinstance(h, lumen._LogFile))
    sink.maxBytes = 512
    for _ in range(6):
        assert anon.get("/healthz").status_code == 200
    files = sorted(p.name for p in log_file.parent.iterdir())
    assert files[0] == "lumen.jsonl" and len(files) >= 3, files
    assert all(n.startswith("lumen.jsonl") for n in files), files
    for name in files:
        assert all(json.loads(line)["service"] == "lumen"
                   for line in (log_file.parent / name).read_text().splitlines())
    print("lumen full-retention, functional and archive tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        for handler in lumen._log.handlers:
            handler.close()
        shutil.rmtree(tmp)
