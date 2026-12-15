"""Informatics Olympiad / online judge personas.

HUSTOJ, QingdaoU OnlineJudge, DOMjudge, HydroOJ, UOJ/SYZOJ/Vijos/LibreOJ
style pages, DMOJ and Judge0.  Problems and submissions are fictional.
"""
from __future__ import annotations

import hashlib
import json
import time

from . import v3common as c

PROBLEMS = [
    (1001, "A + B Problem", 1.0, 84213, 61204, "输入两个整数 a,b，输出它们的和。"),
    (1002, "区间求和", 2.0, 39211, 20118, "给定长度为 n 的序列和 m 次询问，求区间和。"),
    (1003, "最短路径", 2.0, 28104, 9021, "给定带权无向图，求 1 到 n 的最短路。"),
    (1004, "树的重心", 3.0, 17220, 6012, "求树的重心编号，若有两个输出较小的。"),
    (1005, "字符串哈希", 1.5, 22108, 14220, "判断两个字符串是否循环同构。"),
    (1006, "动态规划入门", 2.5, 30112, 11003, "01 背包，求最大价值。"),
]
LANGS = ["C++14", "C++17", "C", "Java 17", "Python 3.11", "Rust 1.75", "Go 1.21"]


def _problem(pid: int):
    return next((p for p in PROBLEMS if p[0] == pid), PROBLEMS[0])


def _oj_nav(app: str) -> str:
    return ('<nav style="margin-left:auto;display:flex;gap:14px;font-size:13px">'
            '<a href="/">首页</a><a href="/problems">题库</a>'
            '<a href="/status">评测</a><a href="/contest">比赛</a>'
            '<a href="/ranklist">排名</a><a href="/login">登录</a></nav>')


def _oj_home(ctx, app: str, title: str, subtitle: str) -> str:
    rows = "".join(
        f'<tr><td><a href="/problem/{p[0]}">{p[0]}</a></td>'
        f'<td><a href="/problem/{p[0]}">{c.esc(p[1])}</a></td>'
        f'<td>{p[2]:.1f}s</td><td>{p[4]}/{p[3]}</td>'
        f'<td><span class="badge ok">通过率 {int(p[4] * 100 / max(1, p[3]))}%</span></td></tr>'
        for p in PROBLEMS)
    body = f"""<div class="card"><h2 style="margin:0 0 4px">{c.esc(title)}</h2>
<p class="muted" style="margin:0">{c.esc(subtitle)} · 在线评测系统</p></div>
<div class="grid"><div class="stat"><div class="k">题目</div><div class="v">{len(PROBLEMS)}</div></div>
<div class="stat"><div class="k">注册用户</div><div class="v">3,842</div></div>
<div class="stat"><div class="k">今日提交</div><div class="v">1,207</div></div>
<div class="stat"><div class="k">评测机</div><div class="v"><span class="badge ok">online</span></div></div></div>
<div class="card" style="margin-top:16px"><h3 style="margin-top:0">题目列表</h3>
<table><tr><th>#</th><th>题目</th><th>时间限制</th><th>通过/提交</th><th>难度</th></tr>{rows}</table></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle="Online Judge")


def _problem_page(ctx, app: str, title: str, pid: int) -> str:
    p = _problem(pid)
    body = f"""<div class="card"><h2 style="margin:0 0 6px">{p[0]} · {c.esc(p[1])}</h2>
<p class="muted">时间限制 {p[2]:.1f}s · 内存限制 256 MB · 通过 {p[4]} / 提交 {p[3]}</p>
<h3>题目描述</h3><p>{c.esc(p[5])}</p>
<h3>输入格式</h3><p>第一行包含若干整数，含义见题目描述。</p>
<h3>输出格式</h3><p>输出一个整数，表示答案。</p>
<h3>样例输入</h3><pre>1 2</pre><h3>样例输出</h3><pre>3</pre>
<p><a class="btn" href="/submit?pid={p[0]}">提交代码</a></p></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle=f"Problem {p[0]}")


def _submit_page(ctx, app: str, title: str, pid: int, msg: str = "") -> str:
    opts = "".join(f'<option value="{i}">{c.esc(x)}</option>'
                   for i, x in enumerate(LANGS, 1))
    note = f'<div class="error">{c.esc(msg)}</div>' if msg else ""
    body = f"""<div class="card"><h2 style="margin:0 0 4px">提交代码 · {pid}</h2>
<p class="muted">选择语言并粘贴源代码。</p>{note}
<form method="post" action="/submit"><input type="hidden" name="pid" value="{pid}">
<label>语言<select name="language">{opts}</select></label>
<label>源代码<textarea name="source" rows="14" spellcheck="false"
placeholder="// your code here"></textarea></label>
<button type="submit">提交</button></form></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle="Submit")


def _status_page(ctx, app: str, title: str) -> str:
    rows = [
        (84213, "A + B Problem", "C++17", "Accepted", 15, 1024, "2026-12-13 09:14:22"),
        (84212, "最短路径", "Python 3.11", "Time Limit Exceeded", 2001, 8192, "2026-12-13 09:12:01"),
        (84211, "区间求和", "C++17", "Wrong Answer", 31, 2048, "2026-12-13 09:10:44"),
        (84210, "树的重心", "Java 17", "Accepted", 412, 32768, "2026-12-13 09:05:13"),
        (84209, "字符串哈希", "Rust 1.75", "Compile Error", 0, 0, "2026-12-13 09:01:57"),
    ]
    trs = "".join(
        f'<tr><td>{r[0]}</td><td>{c.esc(r[1])}</td><td>{c.esc(r[2])}</td>'
        f'<td><span class="badge {"ok" if r[3] == "Accepted" else "bad"}">{r[3]}</span></td>'
        f'<td>{r[4]} ms</td><td>{r[5]} KB</td><td>{r[6]}</td></tr>' for r in rows)
    body = f"""<div class="card"><h2 style="margin:0 0 4px">评测状态</h2>
<p class="muted">最近提交</p>
<table><tr><th>Run ID</th><th>题目</th><th>语言</th><th>结果</th><th>时间</th>
<th>内存</th><th>提交时间</th></tr>{trs}</table></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle="Status")


def _contest_page(ctx, app: str, title: str) -> str:
    body = """<div class="card"><h2 style="margin:0 0 4px">比赛列表</h2>
<table><tr><th>比赛</th><th>开始</th><th>时长</th><th>状态</th></tr>
<tr><td>2026 冬季校内赛（提高组）</td><td>2026-12-20 09:00</td><td>4h</td>
<td><span class="badge warn">未开始</span></td></tr>
<tr><td>NOIP 模拟赛 #12</td><td>2026-12-13 08:30</td><td>3h</td>
<td><span class="badge ok">进行中</span></td></tr>
<tr><td>算法入门练习赛</td><td>2026-12-06 14:00</td><td>2h</td>
<td><span class="badge">已结束</span></td></tr></table></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle="Contests")


def _rank_page(ctx, app: str, title: str) -> str:
    rows = "".join(
        f"<tr><td>{i}</td><td>{u}</td><td>{s}</td><td>{a}</td></tr>"
        for i, (u, s, a) in enumerate([
            ("linyu", 3821, 42), ("chenwei", 3610, 40), ("oi_zhang", 3442, 39),
            ("wang_ning", 3201, 36), ("zhao_qi", 2988, 34)], 1))
    body = f"""<div class="card"><h2 style="margin:0 0 4px">排行榜</h2>
<table><tr><th>#</th><th>用户</th><th>分数</th><th>通过题数</th></tr>{rows}</table></div>"""
    return c.shell(title, body, nav=_oj_nav(app), subtitle="Ranklist")


async def _hustoj(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = "HUSTOJ"
    if p in ("/", "/index.php"):
        await c.html(ctx, _oj_home(ctx, app, title, "HUSTOJ Online Judge"))
        return True
    if p in ("/login.php", "/login"):
        if m == "POST":
            u = c.pick(f, ("user_id", "username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if await c.login(ctx, app, u, pw):
                await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
            else:
                await c.html(ctx, c.login_page(title, "/login.php", "user_id", "password",
                                                "用户名或密码错误"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/login.php", "user_id", "password",
                                       subtitle="HUSTOJ · 用户登录"))
        return True
    if p in ("/register.php", "/register"):
        if m == "POST":
            u = c.pick(f, ("user_id", "username", "user"))
            pw = c.pick(f, ("password", "pass"))
            if u and pw:
                await c.login(ctx, app + "-register", u, pw)
                await c.html(ctx, c.shell(title, '<div class="card"><h2>注册成功</h2>'
                                                    '<p class="muted">请返回首页登录。</p></div>'))
            else:
                await c.html(ctx, c.login_page(title, "/register.php", "user_id", "password",
                                                "请填写完整信息"), 400)
            return True
        await c.html(ctx, c.login_page(title, "/register.php", "user_id", "password",
                                       subtitle="注册新用户"))
        return True
    if p.startswith("/problem"):
        try:
            pid = int(f.get("id") or p.rsplit("/", 1)[-1] or 1001)
        except ValueError:
            pid = 1001
        await c.html(ctx, _problem_page(ctx, app, title, pid))
        return True
    if p.startswith("/submit"):
        if m == "POST":
            pid = f.get("pid") or "1001"
            lang = f.get("language") or "C++17"
            src = str(f.get("source") or "")
            ctx.session.emit("PROBE", {"protocol": "oj-submit", "app": app,
                                       "pid": pid, "language": lang,
                                       "source": src[:4000]})
            await c.html(ctx, c.shell(title, f"""<div class="card"><h2>提交成功</h2>
<p>Run ID: <code>{int(time.time()) % 1000000}</code> · 题目 {c.esc(pid)} · {c.esc(lang)}</p>
<p class="muted">评测机正在评测，请稍后刷新状态页。</p>
<p><a class="btn" href="/status">查看评测状态</a></p></div>"""))
            return True
        pid = f.get("pid") or "1001"
        await c.html(ctx, _submit_page(ctx, app, title, int(pid) if str(pid).isdigit() else 1001))
        return True
    if p in ("/status", "/status.php"):
        await c.html(ctx, _status_page(ctx, app, title))
        return True
    if p in ("/contest", "/contest.php"):
        await c.html(ctx, _contest_page(ctx, app, title))
        return True
    if p in ("/ranklist", "/ranklist.php"):
        await c.html(ctx, _rank_page(ctx, app, title))
        return True
    if p.startswith("/admin"):
        await c.html(ctx, c.login_page(title, "/login.php", "user_id", "password",
                                       subtitle="管理员登录"))
        return True
    if p in ("/problems", "/problem_list"):
        await c.html(ctx, _oj_home(ctx, app, title, "HUSTOJ Online Judge"))
        return True
    return False


async def _qingdaou(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = "OnlineJudge"
    if p in ("/api/judge_server_heartbeat/", "/api/judge_server_heartbeat") and m == "POST":
        svc = str(f.get("service_url") or "")
        ctx.session.emit("PROBE", {"protocol": "oj-heartbeat", "app": app,
                                   "service_url": svc[:500],
                                   "note": "recorded; no outbound request"})
        await c.j(ctx, {"error": None, "data": "ok"})
        return True
    if p == "/api/login" and m == "POST":
        u = c.pick(f, ("username", "user"))
        pw = c.pick(f, ("password", "pass"))
        ok = await c.login(ctx, app, u, pw)
        if ok:
            await c.j(ctx, {"error": None, "data": {
                "token": "eyJ" + hashlib.sha256((u + pw).encode()).hexdigest()[:50],
                "user": {"id": 1, "username": u or "admin", "admin": True}}})
        else:
            await c.j(ctx, {"error": "用户名或密码错误", "data": None}, 401)
        return True
    if p == "/api/problems":
        await c.j(ctx, {"error": None, "data": {"results": [
            {"id": pid, "title": t, "difficulty": "Low" if d < 2 else "Mid",
             "accepted_count": ac, "submitted_count": sub}
            for pid, t, d, sub, ac, _desc in PROBLEMS], "total": len(PROBLEMS)}})
        return True
    if p.startswith("/api/problem/"):
        pid = int(p.rsplit("/", 1)[-1]) if p.rsplit("/", 1)[-1].isdigit() else 1001
        pr = _problem(pid)
        await c.j(ctx, {"error": None, "data": {
            "id": pr[0], "title": pr[1], "description": pr[5],
            "time_limit": int(pr[2] * 1000), "memory_limit": 256,
            "samples": [{"input": "1 2", "output": "3"}]}})
        return True
    if p == "/api/submissions" and m == "POST":
        pid = str(f.get("problem_id") or f.get("pid") or "1001")
        src = str(f.get("code") or f.get("source") or "")
        ctx.session.emit("PROBE", {"protocol": "oj-submit", "app": app,
                                   "pid": pid, "source": src[:4000]})
        await c.j(ctx, {"error": None, "data": {"submission_id": int(time.time()) % 1000000,
                                               "result": 6}})
        return True
    if p == "/api/submissions":
        await c.j(ctx, {"error": None, "data": {"results": [
            {"id": 84213, "problem": 1001, "result": 0, "username": "linyu",
             "create_time": "2026-12-13T09:14:22"},
            {"id": 84212, "problem": 1003, "result": 4, "username": "chenwei",
             "create_time": "2026-12-13T09:12:01"}]}})
        return True
    if p == "/api/contests":
        await c.j(ctx, {"error": None, "data": {"results": [
            {"id": 1, "title": "2026 冬季校内赛", "status": 1,
             "start_time": "2026-12-20T09:00:00"}]}})
        return True
    if p == "/api/users":
        await c.j(ctx, {"error": None, "data": {"results": [
            {"id": 1, "username": "linyu", "admin": True},
            {"id": 2, "username": "chenwei", "admin": False}]}})
        return True
    if p == "/api/announcements":
        await c.j(ctx, {"error": None, "data": {"results": [
            {"id": 1, "title": "评测机维护通知", "content": "本周日凌晨 2:00-4:00 维护。"}]}})
        return True
    if p in ("/", "/login"):
        if m == "POST":
            ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                               c.pick(f, ("password", "pass")))
            if ok:
                await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
            else:
                await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                                "用户名或密码错误"), 401)
            return True
        await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                       subtitle="OnlineJudge · 登录"))
        return True
    if p == "/problems":
        await c.html(ctx, _oj_home(ctx, app, title, "OnlineJudge"))
        return True
    return False


async def _domjudge(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    f = c.fields(req)
    title = "DOMjudge"
    if p.startswith("/api/v4"):
        auth = req["headers"].get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                import base64
                u, pw = base64.b64decode(auth.split(None, 1)[1]).decode().split(":", 1)
                await c.login(ctx, app, u, pw)
            except Exception:
                pass
        await c.capture_token(ctx, app, req, service="domjudge-api")
        if p.endswith("/submissions") and m == "POST":
            ctx.session.emit("PROBE", {"protocol": "oj-submit", "app": app,
                                       "body": req.get("body", b"").decode(
                                           "utf-8", "replace"),
                                       "body_preview": req.get("body", b"").decode(
                                           "utf-8", "replace")})
            await c.j(ctx, [{"id": "s-" + hashlib.sha256(
                req.get("body", b"")).hexdigest()[:12], "submission_id": "s-new"}])
            return True
        if p == "/api/v4/contests":
            await c.j(ctx, [{"id": "practice", "name": "Practice Session",
                             "start_time": "2026-12-13T08:00:00+08:00",
                             "duration": "4:00:00", "scoreboard_type": "pass-fail"}])
            return True
        if p == "/api/v4/contests/practice/problems":
            await c.j(ctx, [{"id": f"p{i}", "label": chr(65 + i), "name": pr[1],
                             "time_limit": pr[2], "color": "#4f9cf0",
                             "statement": pr[5]} for i, pr in enumerate(PROBLEMS[:4])])
            return True
        if p == "/api/v4/contests/practice/teams":
            await c.j(ctx, [{"id": f"team{i}", "name": n, "affiliation": "Honeypot University"}
                            for i, n in enumerate(["linyu", "chenwei", "oi_zhang"], 1)])
            return True
        if p == "/api/v4/contests/practice/submissions":
            await c.j(ctx, [{"id": "s1", "team_id": "team1", "problem_id": "p0",
                             "language_id": "cpp", "time": "2026-12-13T09:14:22+08:00",
                             "contest_time": "1:14:22"}])
            return True
        if p == "/api/v4/contests/practice/scoreboard":
            await c.j(ctx, {"event_id": "hp2", "time": "2026-12-13T09:30:00+08:00",
                            "contest_time": "1:30:00", "state": {"started": "2026-12-13T08:00:00+08:00"},
                            "rows": [{"rank": 1, "team_id": "team1", "score": {"num_solved": 3, "total_time": 214}},
                                     {"rank": 2, "team_id": "team2", "score": {"num_solved": 2, "total_time": 180}}]})
            return True
        if p == "/api/v4/languages":
            await c.j(ctx, [{"id": "cpp", "name": "C++ 17"}, {"id": "py3", "name": "Python 3"}])
            return True
        if p == "/api/v4/judgement-types":
            await c.j(ctx, [{"id": "AC", "name": "correct"}, {"id": "WA", "name": "wrong answer"},
                            {"id": "TLE", "name": "time limit exceeded"}])
            return True
        if p == "/api/v4/users":
            await c.j(ctx, [{"id": "admin", "username": "admin", "name": "Administrator",
                             "roles": ["admin"]}])
            return True
        await c.j(ctx, [])
        return True
    if p in ("/login", "/"):
        if p == "/login" and m == "POST":
            u = c.pick(f, ("username", "user"))
            pw = c.pick(f, ("password", "pass"))
            ok = await c.login(ctx, app, u, pw)
            if ok:
                await c.send(ctx, 302, "text/html", b"", {"Location": "/public"})
            else:
                await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                                "Invalid credentials"), 401)
            return True
        if p == "/":
            await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                           subtitle="DOMjudge · Programming Contest"))
            return True
        await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                       subtitle="DOMjudge · Programming Contest"))
        return True
    if p == "/public":
        await c.html(ctx, _rank_page(ctx, app, title))
        return True
    return False


async def _hydro(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    title = "HydroOJ"
    if p in ("/login", "/") and req["method"] == "POST":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "uname", "user")),
                           c.pick(f, ("password", "pass")))
        if ok:
            await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
        else:
            await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                            "用户名或密码错误"), 401)
        return True
    if p in ("/", "/login"):
        await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                       subtitle="HydroOJ · 在线评测"))
        return True
    if p == "/p" or p.startswith("/p/"):
        pid = p.rsplit("/", 1)[-1] if p != "/p" else "1001"
        pr = _problem(int(pid) if pid.isdigit() else 1001)
        await c.html(ctx, _problem_page(ctx, app, title, pr[0]))
        return True
    if p.startswith("/d/"):
        await c.html(ctx, _oj_home(ctx, app, title, "HydroOJ"))
        return True
    if p == "/ranking":
        await c.html(ctx, _rank_page(ctx, app, title))
        return True
    return False


async def _generic_oj(ctx, app, req, title: str):
    p = req["path"].rstrip("/") or "/"
    if p in ("/", "/login") and req["method"] == "POST":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "user", "uname")),
                           c.pick(f, ("password", "pass")))
        if ok:
            await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
        else:
            await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                            "Invalid username or password"), 401)
        return True
    if p in ("/", "/login"):
        await c.html(ctx, c.login_page(title, "/login", "username", "password",
                                       subtitle=title))
        return True
    if p.startswith("/problem"):
        pid = p.rsplit("/", 1)[-1]
        pr = _problem(int(pid) if pid.isdigit() else 1001)
        await c.html(ctx, _problem_page(ctx, app, title, pr[0]))
        return True
    if p in ("/problems", "/problem"):
        await c.html(ctx, _oj_home(ctx, app, title, "Online Judge"))
        return True
    if p in ("/status", "/submissions"):
        await c.html(ctx, _status_page(ctx, app, title))
        return True
    if p in ("/contest", "/contests"):
        await c.html(ctx, _contest_page(ctx, app, title))
        return True
    if p in ("/ranklist", "/ranking"):
        await c.html(ctx, _rank_page(ctx, app, title))
        return True
    return False


async def _judge0(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    body = c.body_json(req)
    await c.capture_token(ctx, app, req, service="judge0-api")
    if p in ("/", "/about"):
        await c.j(ctx, {"version": "1.13.1", "maintainer": "Judge0",
                        "homepage": "https://judge0.com"})
        return True
    if p == "/languages":
        await c.j(ctx, [{"id": 54, "name": "C++ (GCC 9.2.0)"},
                        {"id": 71, "name": "Python (3.8.1)"},
                        {"id": 62, "name": "Java (OpenJDK 13.0.1)"},
                        {"id": 73, "name": "Rust (1.40.0)"}])
        return True
    if p == "/submissions" and m == "POST":
        src = str(body.get("source_code") or "")
        ctx.session.emit("PROBE", {"protocol": "oj-submit", "app": app,
                                   "language_id": body.get("language_id"),
                                   "source": src[:4000]})
        await c.j(ctx, {"token": hashlib.sha256(src.encode()).hexdigest()[:32]})
        return True
    if p.startswith("/submissions/"):
        await c.j(ctx, {"token": p.rsplit("/", 1)[-1], "status": {"id": 3, "description": "Accepted"},
                        "stdout": "3\n", "stderr": None, "compile_output": None,
                        "time": "0.015", "memory": 1024})
        return True
    if p == "/system_info":
        await c.j(ctx, {"version": "1.13.1", "cpu": "Intel Xeon Platinum 8260",
                        "memory": 16777216000})
        return True
    return False


async def handle(ctx, app: str, req) -> bool:
    if app == "hustoj":
        return await _hustoj(ctx, app, req)
    if app in ("qingdaou", "qingdao-oj"):
        return await _qingdaou(ctx, app, req)
    if app == "domjudge":
        return await _domjudge(ctx, app, req)
    if app in ("hydrooj", "hydro"):
        return await _hydro(ctx, app, req)
    if app in ("uoj", "syzoj", "vijos", "libreoj", "dmoj"):
        return await _generic_oj(ctx, app, req, {"uoj": "UOJ", "syzoj": "SYZOJ",
                                                 "vijos": "Vijos", "libreoj": "LibreOJ",
                                                 "dmoj": "DMOJ"}[app])
    if app == "judge0":
        return await _judge0(ctx, app, req)
    return False
