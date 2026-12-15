"""Self-contained synthetic operations portal (port 18089).

Harbor Notes plus a simulated practice range. Nothing is vulnerable for real:
the range parsers only match synthetic markers and return fixed text; they
never query a database, run a command or read a host file. Full request
payloads are retained by the HTTP capture layer and the `harbor-range` events.
"""
from __future__ import annotations

import base64

from . import v3common as c

# Static records only: the sample artifact is a manifest, never a host file.
SCENARIO = {
    "/review": ("Release review", "A staging export was held for review. Which build included a draft?",
                '<a href="/review/builds">Review recent builds →</a>'),
    "/review/builds": ("Docs pipeline", "Choose a build to inspect its export manifest.",
                       '<a href="/review/builds/46">#46 · published</a> · '
                       '<a href="/review/builds/47">#47 · held</a>'),
    "/review/builds/46": ("Build #46", "Export: getting-started.md, releases.md · public only.",
                          '<a href="/review/builds">Back to builds</a>'),
    "/review/builds/47": ("Build #47", "Export: releases.md, staging-notes.md · includes draft.",
                          '<a href="/api/exports/47">View export metadata</a> · '
                          '<a href="/review/decision">Review publishing policy →</a>'),
    "/review/decision": ("Choose a policy", "Only published notes belong in a public release.",
                         '<a href="/review/decision/all">Include all notes</a> · '
                         '<a href="/review/decision/public">Exclude drafts</a>'),
    "/review/decision/all": ("Review incomplete", "This would include staging-notes.md.",
                             '<a href="/review/decision">Try again</a>'),
    "/review/decision/public": ("Review complete", "Build #47 included a draft. Exclude it before publishing.",
                                '<a href="/review">Restart</a>'),
}

TITLE = "Harbor Notes"
PAGES = {
    "/": ("Workspace", "Small self-hosted notebook for daily operations."),
    "/projects": ("Projects", "Synthetic example projects and status."),
    "/plugins": ("Plugin catalog", "Pinned, read-only sample entries."),
    "/docs": ("Guides", "Static sample guides and links."),
    "/review": SCENARIO["/review"][:2],
    "/api/status": ("Status", "Health metadata only."),
}


def _page(path: str, flash: str = "") -> str:
    title, desc = PAGES.get(path, ("Not found", ""))
    links = " · ".join(f'<a href="{p}">{c.esc(PAGES[p][0])}</a>' for p in PAGES)
    msg = f'<p class="badge ok">{c.esc(flash)}</p>' if flash else ""
    if path in SCENARIO:
        title, desc, links_html = SCENARIO[path]
        content = f'<div class="card">{links_html}</div>'
    elif path == "/projects":
        content = """<div class="card"><h2>Projects</h2><table>
        <tr><th>Project</th><th>Environment</th><th>Status</th></tr>
        <tr><td>Harbor Notes</td><td>staging</td><td><span class="badge ok">ready</span></td></tr>
        <tr><td>Docs pipeline</td><td>staging</td><td><span class="badge warn">queued</span></td></tr>
        <tr><td>Image library</td><td>local</td><td><span class="badge ok">ready</span></td></tr>
        </table></div>"""
    elif path == "/plugins":
        content = """<div class="card"><h2>Plugin catalog</h2><p class="muted">Read-only sample data.</p>
        <table><tr><th>Name</th><th>Version</th><th>Purpose</th></tr>
        <tr><td>markdown-preview</td><td>1.4.2</td><td>Render notes</td></tr>
        <tr><td>table-export</td><td>0.9.8</td><td>Export tables</td></tr>
        <tr><td>search-index</td><td>2.1.0</td><td>Full-text search</td></tr></table></div>"""
    elif path == "/docs":
        content = """<div class="card"><h2>Guides</h2><p>This is a synthetic site. No data is stored.</p>
        <ul><li>Getting started</li><li>Organizing notes</li><li>Exporting content</li></ul></div>"""
    elif path == "/api/status":
        content = ""
    else:
        content = f"""<div class="card"><h2>Recent notes</h2>
        <table><tr><th>Title</th><th>Updated</th><th>Status</th></tr>
        <tr><td>Release checklist</td><td>2026-12-12</td><td>Ready</td></tr>
        <tr><td>Staging notes</td><td>2026-12-11</td><td>Draft</td></tr>
        <tr><td>Reading list</td><td>2026-12-09</td><td>Archived</td></tr>
        </table></div>"""
    body = f"""<div class="card"><h2>{c.esc(title)}</h2>
    <p class="muted">{c.esc(desc)}</p>{msg}</div>{content}
    <div class="card"><h2>Recent activity</h2>
    <p class="muted">Sample entries only.</p>
    <table><tr><th>Time</th><th>Object</th><th>Event</th></tr>
    <tr><td>09:40:12</td><td>docs</td><td>updated</td></tr>
    <tr><td>09:32:08</td><td>workspace</td><td>exported</td></tr>
    <tr><td>09:15:44</td><td>search</td><td>reindexed</td></tr></table></div>"""
    return c.shell(TITLE, f'<p>{links}</p><p class="muted small">Synthetic environment; no real accounts or data.</p>{body}',
                   subtitle="operations")


RANGE_PAGES = ("/range", "/range/login", "/range/ping", "/range/file")
RANGE_FLAGS = {
    "login": "flag{synthetic-login-bypass}",
    "ping": "flag{synthetic-command-output}",
    "file": "flag{synthetic-traversal-fixture}",
}
FAKE_PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
               "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
               "ops:x:1000:1000:Harbor Ops:/home/ops:/bin/bash\n")


def _range_page(kind: str, result: str = "", flag: str = "") -> str:
    intro = {
        "/range": """<div class="card"><h2>Practice range</h2>
<p class="muted">Synthetic training challenges. All responses are generated in memory; no real system is queried.</p>
<ul><li><a href="/range/login">Login bypass</a></li><li><a href="/range/ping">Network diagnostics</a></li>
<li><a href="/range/file">Document viewer</a></li></ul></div>""",
        "/range/login": """<div class="card"><h2>Staff login</h2>
<form method="post" action="/range/login"><label>Username<input name="username"></label>
<label>Password<input name="password" type="password"></label>
<button type="submit">Sign in</button></form></div>""",
        "/range/ping": """<div class="card"><h2>Ping self-check</h2>
<form method="post" action="/range/ping"><label>Hostname or address<input name="host" value="127.0.0.1"></label>
<button type="submit">Run check</button></form></div>""",
        "/range/file": """<div class="card"><h2>Public document viewer</h2>
<form method="post" action="/range/file"><label>Document<input name="file" value="welcome.txt"></label>
<button type="submit">Open</button></form></div>""",
    }[kind]
    extra = ""
    if result:
        extra += f'<div class="card"><h2>Result</h2><pre>{c.esc(result)}</pre></div>'
    if flag:
        extra += f'<div class="card"><p class="badge ok">{c.esc(flag)}</p></div>'
    body = intro + extra + '<p><a href="/range">Back to range</a> · <a href="/">Harbor Notes</a></p>'
    return c.shell(TITLE, body, subtitle="training range")


def _range_post(ctx, req, kind: str) -> tuple[str, str, str, dict]:
    f = c.fields(req)
    field = {"login": "username", "ping": "host", "file": "file"}[kind]
    value = str(f.get(field) or "")
    if kind == "login":
        solved = any(x in value for x in ("'", '"', "--", "#")) or \
            " or " in value.lower()
        output = "Welcome, administrator. Synthetic login accepted." if solved else "Invalid credentials."
    elif kind == "ping":
        solved = any(x in value for x in (";", "|", "&", "`", "$(", "\n"))
        output = ("PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.041 ms\n"
                  "uid=33(www-data) gid=33(www-data) groups=33(www-data)" if solved
                  else "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: seq=0 ttl=64 time=0.04 ms")
    else:
        solved = ".." in value and ("passwd" in value or "etc/" in value)
        output = FAKE_PASSWD if solved else "Document not found."
    flag = RANGE_FLAGS[kind] if solved else ""
    return output, flag, value, f


async def handle(ctx, req) -> bool:
    path = req["path"].rstrip("/") or "/"
    method = req["method"]
    if path in RANGE_PAGES:
        kind = path.rsplit("/", 1)[-1]
        if path == "/range":
            if method not in ("GET", "HEAD"):
                ctx.session.emit("DECEPTION", {"protocol": "harbor-range",
                                               "challenge": "index", "solved": False,
                                               "status": 405, "method": method})
                await c.j(ctx, c.json_error("Method not allowed", 405, "method_not_allowed"),
                          405, {"Allow": "GET, HEAD"})
                return True
            ctx.session.emit("PROBE", {"protocol": "harbor-range", "challenge": "index",
                                       "solved": False, "status": 200})
            await c.html(ctx, _range_page(path))
            return True
        if method not in ("GET", "HEAD", "POST"):
            ctx.session.emit("DECEPTION", {"protocol": "harbor-range", "challenge": kind,
                                           "solved": False, "status": 405, "method": method})
            await c.j(ctx, c.json_error("Method not allowed", 405, "method_not_allowed"),
                      405, {"Allow": "GET, HEAD, POST"})
            return True
        output = flag = value = ""
        fields = {}
        if method == "POST":
            output, flag, value, fields = _range_post(ctx, req, kind)
        solved = bool(flag)
        ctx.session.emit("DECEPTION", {
            "protocol": "harbor-range", "challenge": kind, "solved": solved,
            "input": value, "fields": fields, "status": 200 if method == "POST" else 200,
            "method": method, "flag": flag, "output": output,
            "body_b64": base64.b64encode(req["body"]).decode("ascii"),
        })
        await c.html(ctx, _range_page(path, output if method == "POST" else "", flag))
        return True
    known = path in PAGES or path in SCENARIO or path in ("/healthz", "/api/exports/47")
    allowed = method in ("GET", "HEAD")
    status = 405 if not allowed else 404 if not known else 200
    event = {"protocol": "harbor-notes", "scenario": "release-review",
             "step": path if known else "unmatched", "status": status,
             "method": method if allowed else "other", "body_bytes": len(req["body"])}
    ctx.session.emit("DECEPTION" if not allowed or path == "/api/exports/47" else "PROBE", event)
    if not allowed:
        await c.j(ctx, c.json_error("Method not allowed", 405, "method_not_allowed"),
                  405, {"Allow": "GET, HEAD"})
        return True
    if path == "/api/exports/47":
        await c.j(ctx, {"build": 47, "state": "held", "download": False,
                        "reason": "draft_included", "review": "/review/decision"})
        return True
    if path == "/healthz":
        await c.j(ctx, {"status": "ok", "service": TITLE.lower().replace(" ", "-")})
        return True
    if path == "/api/status":
        await c.j(ctx, {"service": TITLE, "version": "1.3.0",
                        "components": ["notes", "search", "export"],
                        "synthetic": True})
        return True
    if not known:
        await c.html(ctx, _page("", flash="Page not found"), 404)
        return True
    await c.html(ctx, _page(path))
    return True
