"""Lumen — a small, realistic personal knowledge-base / file workspace.

Security posture is deliberately ordinary-good rather than intentionally
vulnerable: PBKDF2 password hashes, CSRF on every state-changing form,
parameterized SQL, upload allow-list + random storage names, per-IP rate
limits, HttpOnly/SameSite cookies and a strict CSP.  It is meant to look and
behave like a real self-hosted personal app, not like a challenge.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
from logging.handlers import BaseRotatingHandler
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import zipfile
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

from flask import (Flask, abort, flash, g, got_request_exception, jsonify,
                   redirect, render_template, request, send_from_directory, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

APP_VERSION = "1.4.2"
DATA_DIR = Path(os.environ.get("LUMEN_DATA", "/data"))
DB_PATH = Path(os.environ.get("LUMEN_DB", str(DATA_DIR / "lumen.db")))
UPLOAD_DIR = Path(os.environ.get("LUMEN_UPLOADS", str(DATA_DIR / "uploads")))
ALLOWED_EXT = {".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".zip", ".csv"}
MAX_UPLOAD = 8 * 1024 * 1024

class LumenApp(Flask):
    def log_exception(self, exc_info):
        # The structured signal handler records class, message and traceback in
        # the JSONL log; avoid a second raw traceback on unrotated stderr.
        pass


app = LumenApp(__name__, template_folder="templates", static_folder="static")
app.config.update(
    SECRET_KEY=os.environ.get("LUMEN_SECRET") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=MAX_UPLOAD,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("LUMEN_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    TEMPLATES_AUTO_RELOAD=False,
)

RATE: dict[str, list[float]] = {}
_RATE_LOCK = threading.Lock()

# Full-retention structured logs: one JSON object per line, persisted under
# /data/logs and mirrored to stdout for container logs. Passwords, tokens,
# raw query strings, headers and request bodies are all retained.
LOG_DIR = Path(os.environ.get("LUMEN_LOG_DIR", str(DATA_DIR / "logs")))
LOG_MAX_BYTES = int(os.environ.get("LUMEN_LOG_MAX_BYTES", str(10 * 1024 * 1024)))
_METRICS_LOCK = threading.Lock()
_METRICS = {"requests": 0, "errors": 0, "security": 0, "log_errors": 0}


def _metric(key: str, delta: int = 1):
    with _METRICS_LOCK:
        _METRICS[key] += delta


class _LogFile(BaseRotatingHandler):
    """Size-split JSONL writer that archives every segment and deletes nothing."""

    def __init__(self, filename, maxBytes=10 * 1024 * 1024):
        super().__init__(filename, mode="a", encoding="utf-8", delay=False)
        self.maxBytes = maxBytes
        self.terminator = "\n"

    def _open(self, *args, **kwargs):
        stream = super()._open(*args, **kwargs)
        try:
            os.chmod(self.baseFilename, 0o600)
        except OSError:
            pass
        return stream

    def shouldRollover(self, record):
        if self.stream is None:
            self.stream = self._open()
        msg = (self.format(record) + self.terminator).encode("utf-8")
        if self.stream.tell() + len(msg) >= self.maxBytes:
            return 1
        return 0

    def doRollover(self):
        if self.stream:
            self.stream.close()
            self.stream = None
        base = self.baseFilename
        if os.path.exists(base) and os.path.getsize(base) > 0:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            archive = f"{base}.{stamp}"
            n = 1
            while os.path.exists(archive):
                archive = f"{base}.{stamp}.{n}"
                n += 1
            os.replace(base, archive)
            try:
                os.chmod(archive, 0o600)
            except OSError:
                pass
        self.stream = self._open()

    def handleError(self, record):
        # Never emit a logging traceback with the original record or recurse.
        _metric("log_errors")


if LOG_MAX_BYTES <= 0:
    raise ValueError("LUMEN_LOG_MAX_BYTES must be positive")
_log = logging.getLogger("lumen.structured")
_log.setLevel(logging.INFO)
_log.propagate = False
if not _log.handlers:
    _log.addHandler(logging.StreamHandler(sys.stdout))
    try:
        LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        _log.addHandler(_LogFile(str(LOG_DIR / "lumen.jsonl"), maxBytes=LOG_MAX_BYTES))
    except OSError:
        _metric("log_errors")
        _log.warning(json.dumps({"service": "lumen", "kind": "operational",
                                 "event": "log.file_unavailable",
                                 "ts": datetime.now(timezone.utc).isoformat()}))


def _emit_log(kind: str, event: str, **fields):
    rec = {"service": "lumen", "ts": _now(), "kind": kind, "event": event}
    for k, v in fields.items():
        rec[k] = v
    try:
        _log.info(json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str))
    except Exception:
        _metric("log_errors")


def _security(event: str, **fields):
    _metric("security")
    _emit_log("security", event, request_id=getattr(g, "request_id", None),
              route=(request.url_rule.rule
                     if getattr(request, "url_rule", None) is not None else "unmatched"),
              client_ip=request.remote_addr or "", **fields)


def _start_request():
    g.request_id = secrets.token_hex(12)
    g._req_started = time.monotonic()
    _metric("requests")


@app.before_request
def _log_request_start():
    _start_request()
    try:
        raw_body = request.get_data(cache=True)
    except Exception:
        raw_body = b""
    g._raw_request = {
        "method": request.method,
        "raw_target": request.path + ("?" + request.query_string.decode("latin-1")
                                      if request.query_string else ""),
        "path": request.path,
        "query_string": request.query_string.decode("latin-1"),
        "headers": list(request.headers.items()),
        "body_bytes": len(raw_body),
        "body_b64": base64.b64encode(raw_body).decode("ascii"),
        "body_text": raw_body.decode("utf-8", "replace"),
        "content_type": request.content_type or "",
        "content_length": request.content_length,
    }


@app.after_request
def _log_request_done(resp):
    elapsed = int((time.monotonic() - getattr(g, "_req_started", time.monotonic())) * 1000)
    if resp.status_code >= 500:
        _metric("errors")
    rule = getattr(request, "url_rule", None)
    route = rule.rule if rule is not None else "unmatched"
    _emit_log(
        "access", "http.request",
        request_id=getattr(g, "request_id", None),
        client_ip=request.remote_addr or "",
        method=request.method if request.method in (
            "GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH") else "OTHER",
        route=route,
        status=resp.status_code,
        latency_ms=elapsed,
        response_bytes=resp.content_length,
        user_id=g.user["id"] if getattr(g, "user", None) else None,
        auth_method=("api_token" if getattr(g, "api_token", False)
                     else "session" if getattr(g, "user", None) else None),
    )
    _emit_log(
        "raw", "http.raw_request",
        request_id=getattr(g, "request_id", None),
        client_ip=request.remote_addr or "",
        route=route, status=resp.status_code,
        user_id=g.user["id"] if getattr(g, "user", None) else None,
        auth_method=("api_token" if getattr(g, "api_token", False)
                     else "session" if getattr(g, "user", None) else None),
        raw_request=getattr(g, "_raw_request", None),
        response_headers=list(resp.headers.items()),
        response_bytes=resp.content_length,
        response_mimetype=resp.mimetype,
    )
    resp.headers["X-Request-Id"] = getattr(g, "request_id", "")
    return resp


def _log_exception(_sender, exception, **_extra):
    _security("request.exception", error_class=type(exception).__name__,
              error=str(exception), traceback=traceback.format_exc())


got_request_exception.connect(_log_exception, app)



def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rate(key: str, limit: int, window: float) -> bool:
    now = time.time()
    with _RATE_LOCK:
        bucket = [t for t in RATE.get(key, []) if now - t < window]
        if len(bucket) >= limit:
            RATE[key] = bucket
            return False
        bucket.append(now)
        RATE[key] = bucket
        if len(RATE) > 8192:
            active = {k: v for k, v in RATE.items() if v and now - v[-1] < 3600}
            RATE.clear()
            RATE.update(active)
        return True


def db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(str(DB_PATH), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  email TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 0,
  share_token TEXT UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  orig_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  size INTEGER NOT NULL,
  mime TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user_id INTEGER,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  ip TEXT NOT NULL
);
"""


def audit(action: str, detail: str = "", user_id: int | None = None,
          object_id: int | None = None):
    uid = user_id if user_id is not None else (
        g.user["id"] if getattr(g, "user", None) else None)
    full_detail = str(detail or "")
    if object_id is not None:
        full_detail += (" " if full_detail else "") + f"object={object_id:d}"
    full_detail += f" request={g.request_id}"
    try:
        db().execute("INSERT INTO audit(ts,user_id,action,detail,ip) VALUES(?,?,?,?,?)",
                     (_now(), uid, action, full_detail, request.remote_addr or ""))
        db().commit()
    except sqlite3.Error:
        _metric("log_errors")
        _emit_log("operational", "audit.write_failed", request_id=g.request_id)
    _emit_log("audit", action, user_id=uid, object_id=object_id, detail=full_detail,
              client_ip=request.remote_addr or "", request_id=g.request_id)


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    if conn.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] == 0:
        _seed(conn)
    conn.close()


def _seed(conn: sqlite3.Connection):
    admin_pw = os.environ.get("LUMEN_ADMIN_PASSWORD", "")
    if not admin_pw:
        admin_pw = secrets.token_urlsafe(18)
        try:
            (DATA_DIR / "admin-password.txt").write_text(admin_pw + "\n", encoding="utf-8")
            os.chmod(DATA_DIR / "admin-password.txt", 0o600)
        except OSError:
            pass
    now = _now()
    users = [
        ("linyu", "linyu@lumen.local", admin_pw, "owner"),
        ("chenwei", "chenwei@lumen.local", secrets.token_urlsafe(18), "editor"),
        ("audit", "audit@lumen.local", secrets.token_urlsafe(18), "viewer"),
    ]
    ids = {}
    for name, email, pw, role in users:
        cur = conn.execute(
            "INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
            (name, email, generate_password_hash(pw, method="pbkdf2:sha256:600000"),
             role, "2026-09-18T08:12:00Z"))
        ids[name] = cur.lastrowid
    notes = [
        (ids["linyu"], "家庭服务器迁移计划", """## 目标
把老 NUC 上的服务迁到新的小主机，保持数据完整。

## 步骤
1. 备份 `/srv` 与数据库；
2. 在新机器上恢复、校验校验和；
3. 切换 DNS，观察 48 小时；
4. 旧机器保留一周后再下线。

## 待办
- [x] 采购硬盘
- [ ] 迁移照片库
- [ ] 更新监控告警联系人
""", 0),
        (ids["linyu"], "读书笔记：系统之美", """系统由要素、连接和目标组成。改变要素往往最不奏效，
改变连接或目标才会改变行为。

几个常用的杠杆点：
- 信息流
- 规则
- 自组织
- 目标

下次复盘时把这三个问题写下来：边界在哪、反馈延迟多长、谁承担成本。
""", 0),
        (ids["chenwei"], "Portal 部署检查清单", """- [x] 反向代理与证书
- [x] 健康检查 `/healthz`
- [x] 日志轮转
- [ ] 备份恢复演练
- [ ] 压测 200 QPS

备注：灰度期间把 feature flag 打开到 10%。
""", 1),
        (ids["linyu"], "周末徒步路线", """从北门上山，走旧防火道，约 11 公里，爬升 650 米。
水源在 6 公里处，最后一段没有信号。带离线地图。
""", 0),
    ]
    for uid, title, body, public in notes:
        token = secrets.token_urlsafe(12) if public else None
        conn.execute(
            "INSERT INTO notes(user_id,title,body,is_public,share_token,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (uid, title, body, public, token, "2026-11-02T10:20:00Z", now))
    # A realistic-looking backup archive owned by the owner.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", "Lumen export\nGenerated 2026-11-30\n")
        z.writestr("notes/2026-11.csv", "id,title,updated\n1,家庭服务器迁移计划,2026-11-02\n")
    data = buf.getvalue()
    stored = secrets.token_hex(16) + ".zip"
    (UPLOAD_DIR / stored).write_bytes(data)
    conn.execute(
        "INSERT INTO files(user_id,orig_name,stored_name,size,mime,created_at)"
        " VALUES(?,?,?,?,?,?)",
        (ids["linyu"], "lumen-export-2026-11.zip", stored, len(data),
         "application/zip", "2026-11-30T21:04:00Z"))
    conn.execute("INSERT INTO audit(ts,user_id,action,detail,ip) VALUES(?,?,?,?,?)",
                 ("2026-12-12T23:10:00Z", ids["linyu"], "login",
                  "password login", "192.168.1.24"))
    conn.execute("INSERT INTO audit(ts,user_id,action,detail,ip) VALUES(?,?,?,?,?)",
                 ("2026-12-13T07:42:00Z", ids["chenwei"], "note.update",
                  "Portal 部署检查清单", "192.168.1.31"))
    conn.commit()


@app.before_request
def _before():
    g.user = None
    uid = session.get("uid")
    if uid:
        row = db().execute("SELECT * FROM users WHERE id=? AND disabled=0",
                           (uid,)).fetchone()
        if row:
            g.user = row
        else:
            session.clear()
    # Bearer-token API authentication.  A valid token always wins for /api/*
    # (it also suppresses CSRF, which a scripted client cannot obtain).
    auth = request.headers.get("Authorization", "")
    if auth and request.path.startswith("/api/"):
        # Explicit API credentials never fall back to an unrelated cookie.
        g.user = None
        parts = auth.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            _security("api.unauthorized")
            return jsonify({"error": "unauthorized"}), 401
        raw = parts[1]
        digest = hashlib.sha256(raw.encode()).hexdigest()
        row = db().execute(
            "SELECT u.* FROM api_tokens t JOIN users u ON u.id=t.user_id "
            "WHERE t.token_hash=? AND u.disabled=0", (digest,)).fetchone()
        if not row:
            _security("api.unauthorized")
            return jsonify({"error": "unauthorized"}), 401
        g.user = row
        g.api_token = True
        db().execute("UPDATE api_tokens SET last_used=? WHERE token_hash=?",
                     (_now(), digest))
        db().commit()
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.path.startswith("/api/") and getattr(g, "api_token", False):
            return None
        sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token", "")
        if not sent or not sent.isascii() or not hmac.compare_digest(sent, session.get("csrf", "")):
            _security("csrf.denied")
            abort(400, "CSRF token missing or invalid")


def csrf() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf
app.jinja_env.globals["app_version"] = APP_VERSION


@app.after_request
def _headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not g.user:
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper


def owner_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not g.user:
            return redirect(url_for("login", next=request.path))
        if g.user["role"] != "owner":
            abort(403)
        return fn(*a, **kw)
    return wrapper


def _safe_next(target: str) -> str:
    p = urlparse(target or "")
    if p.netloc or not p.path.startswith("/"):
        return url_for("index")
    return p.path


@app.get("/")
def index():
    if g.user:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not _rate("login:" + (request.remote_addr or "?"), 8, 60):
            _security("login.rate_limited")
            flash("尝试过于频繁，请稍后再试。", "error")
            return render_template("login.html"), 429
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        row = db().execute("SELECT * FROM users WHERE username=? COLLATE NOCASE",
                           (username,)).fetchone()
        if row and not row["disabled"] and check_password_hash(row["password_hash"], password):
            session.clear()
            session["uid"] = row["id"]
            session["csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            audit("login", "password login user=" + username, row["id"])
            _security("login.succeeded", user_id=row["id"], username=username)
            return redirect(_safe_next(request.args.get("next", "")))
        audit("login.failed", "invalid credentials user=" + username)
        _security("login.failed", username=username)
        flash("用户名或密码错误。", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not _rate("register:" + (request.remote_addr or "?"), 5, 3600):
            _security("register.rate_limited")
            flash("注册过于频繁，请稍后再试。", "error")
            return render_template("register.html"), 429
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            flash("用户名需为 3–24 位字母、数字或下划线。", "error")
            return render_template("register.html"), 400
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("请输入有效邮箱。", "error")
            return render_template("register.html"), 400
        if len(password) < 10:
            flash("密码至少 10 位。", "error")
            return render_template("register.html"), 400
        try:
            db().execute(
                "INSERT INTO users(username,email,password_hash,role,created_at)"
                " VALUES(?,?,?,?,?)",
                (username, email, generate_password_hash(password, method="pbkdf2:sha256:600000"),
                 "viewer", _now()))
            db().commit()
        except sqlite3.IntegrityError:
            flash("用户名已被占用。", "error")
            return render_template("register.html"), 409
        audit("register", "user=" + username + " email=" + email)
        flash("账号已创建，请登录。", "ok")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.post("/logout")
@login_required
def logout():
    audit("logout", "")
    session.clear()
    return redirect(url_for("index"))


@app.get("/dashboard")
@login_required
def dashboard():
    uid = g.user["id"]
    notes = db().execute("SELECT COUNT(*) n FROM notes WHERE user_id=?", (uid,)).fetchone()["n"]
    files = db().execute("SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM files WHERE user_id=?",
                         (uid,)).fetchone()
    recent = db().execute(
        "SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 8", (uid,)).fetchall()
    return render_template("dashboard.html", notes=notes, files=files, recent=recent)


@app.get("/notes")
@login_required
def notes():
    q = (request.args.get("q") or "").strip()
    if q:
        rows = db().execute(
            "SELECT * FROM notes WHERE user_id=? AND (title LIKE ? OR body LIKE ?) "
            "ORDER BY updated_at DESC", (g.user["id"], f"%{q}%", f"%{q}%")).fetchall()
    else:
        rows = db().execute("SELECT * FROM notes WHERE user_id=? ORDER BY updated_at DESC",
                            (g.user["id"],)).fetchall()
    return render_template("notes.html", notes=rows, q=q)


@app.route("/notes/new", methods=["GET", "POST"])
@login_required
def note_new():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()[:160]
        body = (request.form.get("body") or "").strip()[:20000]
        public = 1 if request.form.get("public") == "1" else 0
        if not title or not body:
            flash("标题和正文不能为空。", "error")
            return render_template("note_form.html", note=None), 400
        token = secrets.token_urlsafe(12) if public else None
        cur = db().execute(
            "INSERT INTO notes(user_id,title,body,is_public,share_token,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (g.user["id"], title, body, public, token, _now(), _now()))
        db().commit()
        audit("note.create", title, object_id=cur.lastrowid)
        return redirect(url_for("note_view", note_id=cur.lastrowid))
    return render_template("note_form.html", note=None)


@app.get("/notes/<int:note_id>")
@login_required
def note_view(note_id: int):
    row = db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        abort(404)
    if row["user_id"] != g.user["id"] and not row["is_public"]:
        abort(403)
    return render_template("note.html", note=row)


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
@login_required
def note_edit(note_id: int):
    row = db().execute("SELECT * FROM notes WHERE id=? AND user_id=?",
                       (note_id, g.user["id"])).fetchone()
    if not row:
        abort(404)
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()[:160]
        body = (request.form.get("body") or "").strip()[:20000]
        public = 1 if request.form.get("public") == "1" else 0
        token = row["share_token"]
        if public and not token:
            token = secrets.token_urlsafe(12)
        if not public:
            token = None
        db().execute("UPDATE notes SET title=?,body=?,is_public=?,share_token=?,updated_at=?"
                     " WHERE id=? AND user_id=?",
                     (title, body, public, token, _now(), note_id, g.user["id"]))
        db().commit()
        audit("note.update", title, object_id=note_id)
        return redirect(url_for("note_view", note_id=note_id))
    return render_template("note_form.html", note=row)


@app.post("/notes/<int:note_id>/delete")
@login_required
def note_delete(note_id: int):
    row = db().execute("SELECT title FROM notes WHERE id=? AND user_id=?",
                       (note_id, g.user["id"])).fetchone()
    if not row:
        abort(404)
    db().execute("DELETE FROM notes WHERE id=? AND user_id=?", (note_id, g.user["id"]))
    db().commit()
    audit("note.delete", row["title"], object_id=note_id)
    return redirect(url_for("notes"))


@app.get("/share/<token>")
def share(token: str):
    row = db().execute("SELECT * FROM notes WHERE share_token=? AND is_public=1",
                       (token,)).fetchone()
    if not row:
        abort(404)
    return render_template("share.html", note=row)


@app.get("/files")
@login_required
def files():
    rows = db().execute("SELECT * FROM files WHERE user_id=? ORDER BY created_at DESC",
                        (g.user["id"],)).fetchall()
    return render_template("files.html", files=rows)


@app.post("/files/upload")
@login_required
def upload():
    if not _rate("upload:" + str(g.user["id"]), 30, 3600):
        _security("upload.rate_limited")
        flash("上传过于频繁，请稍后再试。", "error")
        return redirect(url_for("files"))
    f = request.files.get("file")
    if not f or not f.filename:
        _security("upload.rejected", reason="missing")
        flash("请选择文件。", "error")
        return redirect(url_for("files"))
    name = secure_filename(f.filename)[:120] or "upload.bin"
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXT:
        _security("upload.rejected", reason="extension")
        flash("不支持的文件类型。", "error")
        return redirect(url_for("files"))
    data = f.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        _security("upload.rejected", reason="size")
        flash("文件超过 8 MB 限制。", "error")
        return redirect(url_for("files"))
    stored = secrets.token_hex(16) + ext
    (UPLOAD_DIR / stored).write_bytes(data)
    os.chmod(UPLOAD_DIR / stored, 0o600)
    db().execute("INSERT INTO files(user_id,orig_name,stored_name,size,mime,created_at)"
                 " VALUES(?,?,?,?,?,?)",
                 (g.user["id"], name, stored, len(data),
                  f.mimetype or "application/octet-stream", _now()))
    db().commit()
    audit("file.upload", name)
    flash("上传成功。", "ok")
    return redirect(url_for("files"))


@app.get("/files/<int:file_id>/download")
@login_required
def download(file_id: int):
    row = db().execute("SELECT * FROM files WHERE id=? AND user_id=?",
                       (file_id, g.user["id"])).fetchone()
    if not row:
        abort(404)
    audit("file.download", row["orig_name"], object_id=file_id)
    return send_from_directory(str(UPLOAD_DIR), row["stored_name"],
                               as_attachment=True, download_name=row["orig_name"])


@app.post("/files/<int:file_id>/delete")
@login_required
def file_delete(file_id: int):
    row = db().execute("SELECT * FROM files WHERE id=? AND user_id=?",
                       (file_id, g.user["id"])).fetchone()
    if not row:
        abort(404)
    try:
        (UPLOAD_DIR / row["stored_name"]).unlink(missing_ok=True)
    except OSError:
        pass
    db().execute("DELETE FROM files WHERE id=? AND user_id=?", (file_id, g.user["id"]))
    db().commit()
    audit("file.delete", row["orig_name"], object_id=file_id)
    return redirect(url_for("files"))


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "profile":
            email = (request.form.get("email") or "").strip()
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                flash("邮箱格式不正确。", "error")
                return redirect(url_for("settings"))
            db().execute("UPDATE users SET email=? WHERE id=?", (email, g.user["id"]))
            db().commit()
            audit("profile.update", "email=" + email)
            flash("资料已更新。", "ok")
        elif action == "password":
            current = request.form.get("current") or ""
            new = request.form.get("new") or ""
            if not check_password_hash(g.user["password_hash"], current):
                flash("当前密码不正确。", "error")
            elif len(new) < 10:
                flash("新密码至少 10 位。", "error")
            else:
                db().execute("UPDATE users SET password_hash=? WHERE id=?",
                             (generate_password_hash(new, method="pbkdf2:sha256:600000"),
                              g.user["id"]))
                db().commit()
                audit("password.change", "")
                flash("密码已更新。", "ok")
        elif action == "token":
            name = (request.form.get("name") or "default").strip()[:40]
            raw = "lm_" + secrets.token_urlsafe(32)
            db().execute("INSERT INTO api_tokens(user_id,name,token_hash,created_at)"
                         " VALUES(?,?,?,?)",
                         (g.user["id"], name, hashlib.sha256(raw.encode()).hexdigest(), _now()))
            db().commit()
            audit("token.create", name)
            flash("新 API Token（只显示一次）：" + raw, "token")
        return redirect(url_for("settings"))
    tokens = db().execute("SELECT * FROM api_tokens WHERE user_id=? ORDER BY id DESC",
                          (g.user["id"],)).fetchall()
    return render_template("settings.html", tokens=tokens)


@app.post("/tokens/<int:token_id>/delete")
@login_required
def token_delete(token_id: int):
    db().execute("DELETE FROM api_tokens WHERE id=? AND user_id=?",
                 (token_id, g.user["id"]))
    db().commit()
    audit("token.delete", str(token_id), object_id=token_id)
    return redirect(url_for("settings"))


@app.get("/admin")
@owner_required
def admin():
    users = db().execute("SELECT * FROM users ORDER BY id").fetchall()
    logs = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 80").fetchall()
    return render_template("admin.html", users=users, logs=logs)


@app.post("/admin/users/<int:user_id>/toggle")
@owner_required
def admin_toggle(user_id: int):
    if user_id == g.user["id"]:
        flash("不能停用当前账号。", "error")
        return redirect(url_for("admin"))
    row = db().execute("SELECT username,disabled FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        abort(404)
    db().execute("UPDATE users SET disabled=? WHERE id=?",
                 (0 if row["disabled"] else 1, user_id))
    db().commit()
    audit("admin.user_toggle", f"{row['username']} -> {0 if row['disabled'] else 1}", object_id=user_id)
    return redirect(url_for("admin"))


@app.get("/healthz")
def healthz():
    try:
        db().execute("SELECT 1").fetchone()
        ok = True
    except Exception:
        ok = False
    return jsonify({"status": "ok" if ok else "degraded", "db": ok,
                    "version": APP_VERSION, "uptime": int(time.time() % 100000)}), \
        (200 if ok else 503)


@app.get("/metrics")
def metrics():
    try:
        users = db().execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        notes_n = db().execute("SELECT COUNT(*) n FROM notes").fetchone()["n"]
        files_n = db().execute("SELECT COUNT(*) n FROM files").fetchone()["n"]
    except Exception:
        users = notes_n = files_n = 0
    body = ("# HELP lumen_users Registered users\n# TYPE lumen_users gauge\n"
            f"lumen_users {users}\n"
            "# HELP lumen_notes Notes\n# TYPE lumen_notes gauge\n"
            f"lumen_notes {notes_n}\n"
            "# HELP lumen_files Files\n# TYPE lumen_files gauge\n"
            f"lumen_files {files_n}\n"
            "# HELP lumen_up Process is running\n# TYPE lumen_up gauge\nlumen_up 1\n"
            "# HELP lumen_http_requests_total HTTP requests handled\n"
            "# TYPE lumen_http_requests_total counter\n"
            f"lumen_http_requests_total {_METRICS.get('requests', 0)}\n"
            "# HELP lumen_http_errors_total HTTP 5xx responses\n"
            "# TYPE lumen_http_errors_total counter\n"
            f"lumen_http_errors_total {_METRICS.get('errors', 0)}\n"
            "# HELP lumen_security_events_total Security events logged\n"
            "# TYPE lumen_security_events_total counter\n"
            f"lumen_security_events_total {_METRICS.get('security', 0)}\n"
            "# TYPE lumen_log_errors_total counter\n"
            f"lumen_log_errors_total {_METRICS['log_errors']}\n")
    return body, 200, {"Content-Type": "text/plain; version=0.0.4"}


@app.get("/api/me")
def api_me():
    if not g.user:
        _security("api.unauthorized")
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"id": g.user["id"], "username": g.user["username"],
                    "email": g.user["email"], "role": g.user["role"]})


@app.route("/api/notes", methods=["GET", "POST"])
def api_notes():
    if not g.user:
        _security("api.unauthorized")
        return jsonify({"error": "unauthorized"}), 401
    if request.method == "POST":
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "expected a JSON object"}), 400
        title = str(body.get("title") or "").strip()[:160]
        text = str(body.get("body") or "").strip()[:20000]
        public = 1 if body.get("public") else 0
        if not title or not text:
            return jsonify({"error": "title and body are required"}), 400
        token = secrets.token_urlsafe(12) if public else None
        cur = db().execute(
            "INSERT INTO notes(user_id,title,body,is_public,share_token,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (g.user["id"], title, text, public, token, _now(), _now()))
        db().commit()
        audit("api.note.create", title, object_id=cur.lastrowid)
        return jsonify({"id": cur.lastrowid, "title": title}), 201
    rows = db().execute(
        "SELECT id,title,is_public,created_at,updated_at FROM notes "
        "WHERE user_id=? ORDER BY updated_at DESC", (g.user["id"],)).fetchall()
    return jsonify({"notes": [dict(r) for r in rows]})


@app.errorhandler(400)
def bad_request(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "bad request"}), 400
    return render_template("error.html", code=400, message="请求无效"), 400


@app.errorhandler(403)
def forbidden(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "forbidden"}), 403
    return render_template("error.html", code=403, message="没有权限"), 403


@app.errorhandler(404)
def not_found(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "not found"}), 404
    return render_template("error.html", code=404, message="页面不存在"), 404


@app.errorhandler(413)
def too_large(_e):
    if request.endpoint == "upload":
        _security("upload.rejected", reason="size")
    return render_template("error.html", code=413, message="文件过大"), 413


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
