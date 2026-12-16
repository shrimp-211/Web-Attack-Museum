"""Shared helpers for the v3 web personas (MC panels, QQ bots, LLM, OJ)."""
from __future__ import annotations

import hashlib
import html as _html
import json
import time
from urllib.parse import parse_qs


async def send(ctx, status: int, ctype: str, body, headers: dict | None = None):
    from .http import _send
    await _send(ctx, status, ctype, body, headers or {})


async def j(ctx, obj, status: int = 200, headers: dict | None = None):
    await send(ctx, status, "application/json",
               json.dumps(obj, ensure_ascii=False), headers)


async def text(ctx, body: str, status: int = 200, headers: dict | None = None):
    await send(ctx, status, "text/plain; charset=utf-8", body, headers)


async def html(ctx, body: str, status: int = 200, headers: dict | None = None):
    await send(ctx, status, "text/html; charset=utf-8", body, headers)


def body_json(req) -> dict:
    try:
        obj = json.loads(req.get("body", b"").decode("utf-8", "replace") or "{}")
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def fields(req) -> dict:
    """Flatten JSON, form body and query parameters into one lower-case dict."""
    out = {}
    for k, v in (req.get("query") or {}).items():
        if v:
            out[str(k).lower()] = v[0]
    ctype = req.get("headers", {}).get("content-type", "")
    body = req.get("body", b"") or b""
    if "application/json" in ctype:
        for k, v in body_json(req).items():
            if isinstance(v, str):
                out[str(k).lower()] = v
            elif isinstance(v, dict):
                for k2, v2 in v.items():
                    if isinstance(v2, str):
                        out[str(k2).lower()] = v2
    else:
        try:
            parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=512)
            for k, v in parsed.items():
                if v:
                    out[k.lower()] = v[0]
        except Exception:
            pass
    return out


def pick(d: dict, names: tuple, default: str = "") -> str:
    for n in names:
        v = d.get(n)
        if isinstance(v, str) and v:
            return v
    return default


def token_from_request(req) -> str:
    auth = req.get("headers", {}).get("authorization", "")
    parts = auth.split(None, 1)
    if parts and parts[0].lower() in ("bearer", "token"):
        return parts[1].strip() if len(parts) == 2 else ""
    for h in ("x-api-key", "api-key", "x-auth-token", "x-access-token",
              "x-onebot-token", "x-self-token", "x-litellm-api-key",
              "x-n8n-api-key", "x-session-api-key"):
        v = req.get("headers", {}).get(h, "")
        if v:
            return v.strip()
    f = fields(req)
    return pick(f, ("access_token", "api_key", "apikey", "token", "key",
                    "auth_token", "secret", "webui_token"))


async def capture_token(ctx, app: str, req, *, service: str | None = None) -> str:
    """Persist the submitted token (encrypted) and keep its full value in the event."""
    tok = token_from_request(req)
    if not tok:
        return ""
    svc = service or (app + "-api")
    ctx.session.login("api_key", tok, service=svc, credential_type="token")
    ctx.session.emit("PROBE", {"protocol": "api-key", "app": app,
                               "service": svc, "token": tok,
                               "token_len": len(tok)}, service=svc)
    return tok


async def login(ctx, app: str, username: str, password: str,
                credential_type: str = "password") -> bool:
    # Full retention: the credential store encrypts the submitted password and
    # the AUTH event retains the username/credential reference.
    ok = ctx.session.login(username, password, service=app, credential_type=credential_type)
    if getattr(ctx, "mc_request", None):
        ctx.mc_request[2]["authenticated"] = bool(ok)
    return ok


def uuid_for(app: str, name: str) -> str:
    h = hashlib.md5((app + ":" + name).encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def now_ts() -> int:
    return int(time.time())


def esc(s: str) -> str:
    return _html.escape(str(s or ""), quote=True)


CSS = """
:root{--bg:#0f1419;--panel:#171e26;--line:#26313d;--text:#d7e0ea;--muted:#8796a8;
--accent:#4f9cf0;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,
"Noto Sans SC",sans-serif}header{background:var(--panel);border-bottom:1px solid var(--line);
padding:14px 22px;display:flex;align-items:center;gap:14px}header .logo{font-weight:700;
letter-spacing:.4px}header .tag{color:var(--muted);font-size:12px;border:1px solid var(--line);
padding:2px 8px;border-radius:20px}main{max-width:1060px;margin:26px auto;padding:0 18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px;
margin-bottom:16px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
gap:14px}.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px}
.stat .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.stat .v{font-size:22px;font-weight:600;margin-top:4px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
input,select,textarea{background:#0c1116;border:1px solid var(--line);border-radius:7px;
color:var(--text);padding:10px 12px;width:100%;margin:6px 0 12px;font:inherit}
button,.btn{background:var(--accent);color:#fff;border:0;border-radius:7px;padding:10px 16px;
font:inherit;font-weight:600;cursor:pointer}.btn-ghost{background:transparent;color:var(--text);
border:1px solid var(--line)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 10px;
border-bottom:1px solid var(--line)}th{color:var(--muted);font-size:12px;font-weight:600;
text-transform:uppercase;letter-spacing:.5px}.muted{color:var(--muted)}
.badge{display:inline-block;padding:2px 8px;border-radius:20px;font-size:12px;
background:#1b2a3a;color:#9ecbff}.badge.ok{background:#12351f;color:#7ee787}
.badge.warn{background:#3a2d12;color:#e3b341}.badge.bad{background:#3d1518;color:#ff7b72}
pre{background:#0c1116;border:1px solid var(--line);border-radius:8px;padding:12px;
overflow:auto;color:#c9d1d9}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.login{max-width:380px;margin:9vh auto}.login .card{padding:26px}.login h1{margin:0 0 4px;
font-size:20px}.error{background:#3d1518;color:#ff7b72;border:1px solid #6e1b20;
border-radius:7px;padding:9px 12px;margin-bottom:12px}.footer{color:var(--muted);
font-size:12px;text-align:center;margin:26px 0}
"""


def shell(title: str, body: str, nav: str = "", subtitle: str = "") -> str:
    tag = f'<span class="tag">{esc(subtitle)}</span>' if subtitle else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>{CSS}</style></head><body>
<header><span class="logo">{esc(title)}</span>{tag}{nav}</header>
<main>{body}</main><div class="footer">Protected by nginx · {esc(title)}</div>
</body></html>"""


def login_page(title: str, action: str, user_field: str = "username",
               pass_field: str = "password", error: str = "",
               extra: str = "", subtitle: str = "Sign in to continue") -> str:
    err = f'<div class="error">{esc(error)}</div>' if error else ""
    body = f"""<div class="login"><div class="card"><h1>{esc(title)}</h1>
<p class="muted">{esc(subtitle)}</p>{err}
<form method="post" action="{esc(action)}">
<label>Username<input name="{esc(user_field)}" autocomplete="username" required></label>
<label>Password<input name="{esc(pass_field)}" type="password" autocomplete="current-password" required></label>
{extra}<button type="submit" style="width:100%">Sign in</button></form>
<p class="muted" style="margin-top:14px;font-size:12px">Trouble signing in? Contact your administrator.</p>
</div></div>"""
    return shell(title, body, subtitle="Login")


def dashboard(title: str, subtitle: str, cards: list[dict], extra: str = "") -> str:
    blocks = "".join(
        f'<div class="stat"><div class="k">{esc(c.get("k", ""))}</div>'
        f'<div class="v">{esc(c.get("v", ""))}</div></div>' for c in cards)
    body = f'<div class="card"><h2 style="margin:0 0 4px">{esc(subtitle)}</h2>' \
           f'<p class="muted" style="margin:0">System overview</p></div>' \
           f'<div class="grid">{blocks}</div>{extra}'
    return shell(title, body, subtitle=subtitle)


def status_badge(state: str) -> str:
    s = (state or "").lower()
    cls = "ok" if s in ("running", "online", "ok", "healthy", "up") else \
          "warn" if s in ("starting", "idle", "pending") else "bad"
    return f'<span class="badge {cls}">{esc(state)}</span>'


def json_error(msg: str, status: int = 401, code: str = "unauthorized") -> dict:
    return {"error": {"code": code, "message": msg}, "status": status}
