"""Local web console (bound to 127.0.0.1; access through an SSH tunnel)."""
from __future__ import annotations

import base64
import hashlib
import heapq
import json
import logging
import re
import secrets
import shutil
import sqlite3
import threading
import time
import zipfile
from collections import deque
from http.server import BaseHTTPRequestHandler

from .guard_log import note
from .bus import ReadBudgetExceeded
from .guards import BoundedHTTPServer as ThreadingHTTPServer, busy
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .util import canonical, ct_equal, now, sha256_hex

log = logging.getLogger("hp.web")


LOGIN_HTML = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="referrer" content="same-origin">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>登录 · 蜜罐控制台</title>
<style>
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:clamp(20px,5vw,32px);width:min(400px,calc(100% - 32px));box-sizing:border-box}
label{display:block;font-size:13px;margin:0 0 6px} :focus-visible{outline:2px solid #58a6ff;outline-offset:2px}
h1{font-size:18px;margin:0 0 6px} .sub{color:#8b949e;font-size:12px;margin-bottom:20px}
input{width:100%;padding:10px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;box-sizing:border-box}
button{margin-top:14px;width:100%;padding:10px;background:#238636;border:0;border-radius:6px;color:#fff;font-size:14px;cursor:pointer}
.err{color:#f85149;font-size:13px;margin-top:10px}
</style></head><body><div class="box">
<h1>蜜罐管理控制台</h1><p class="sub">仅限授权人员通过管理隧道访问</p>
<form method="post" action="/login">
<label for="console-token">控制台令牌</label>
<input id="console-token" type="password" name="token" autocomplete="current-password" required autofocus>
<button type="submit">登录</button>
__ERROR__
</form></div></body></html>"""


APP_HTML = r"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Honeypot Console</title>
<style>
:root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;
--green:#3fb950;--red:#f85149;--blue:#58a6ff;--yellow:#d29922;--purple:#bc8cff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px}
header{min-height:54px;display:flex;align-items:center;gap:18px;padding:12px 22px;border-bottom:1px solid var(--border);background:#010409;position:sticky;top:0;z-index:5}
header h1{font-size:16px;margin:0;font-weight:600}
header .host{color:var(--muted);font-size:12px}
header .spacer{flex:1}
.pill{font-size:12px;padding:3px 9px;border-radius:20px;background:#21262d;border:1px solid var(--border)}
.pill.on{color:var(--green);border-color:#23863644}
nav{display:flex;gap:4px;padding:10px 22px;border-bottom:1px solid var(--border);background:var(--panel);position:sticky;top:54px;z-index:4;overflow-x:auto;scroll-padding:16px}
nav button{flex:none;background:transparent;border:1px solid transparent;color:var(--muted);padding:7px 14px;border-radius:6px;cursor:pointer;font-size:13px}
nav button:hover{color:var(--text);background:#21262d}
nav button.active{color:var(--text);background:#21262d;border-color:var(--border)}
main{padding:20px 22px 60px;max-width:1500px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px}
.card .label{color:var(--muted);font-size:12px}
.card .value{font-size:26px;font-weight:600;margin-top:4px}
.card .value.red{color:var(--red)} .card .value.green{color:var(--green)}
.card .value.blue{color:var(--blue)} .card .value.purple{color:var(--purple)}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:18px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;margin-bottom:16px}
.panel h2{font-size:14px;margin:0 0 12px;font-weight:600;color:var(--text)}
.panel h2 .sub{color:var(--muted);font-weight:400;font-size:12px;margin-left:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);font-weight:500;text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:6px 8px;border-bottom:1px solid #21262d;vertical-align:top;word-break:break-all}
tr.click{cursor:pointer} tr.click:hover td{background:#1c2128}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;border:1px solid var(--border);background:#21262d;margin:1px 2px}
.tag.green{color:var(--green)} .tag.red{color:var(--red)} .tag.blue{color:var(--blue)}
.tag.yellow{color:var(--yellow)} .tag.purple{color:var(--purple)}
.muted{color:var(--muted)} .small{font-size:12px}
.filters{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.filters input,.filters select{background:#0d1117;border:1px solid var(--border);color:var(--text);padding:7px 9px;border-radius:6px;font-size:13px}
.filters button{background:#21262d;color:var(--text);border:1px solid var(--border);padding:7px 12px;border-radius:6px;cursor:pointer}
.empty{color:var(--muted);padding:18px;text-align:center}
.list{max-height:420px;overflow:auto}
.bar{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:12px}
.bar .name{width:110px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bar .track{flex:1;height:8px;background:#21262d;border-radius:4px;overflow:hidden}
.bar .fill{height:100%;background:var(--blue)}
.bar .num{width:54px;text-align:right;color:var(--muted)}
canvas{width:100%;height:120px;display:block}
.modal{position:fixed;inset:0;background:#010409cc;display:none;align-items:flex-start;justify-content:center;padding:40px 16px;z-index:20;overflow:auto}
.modal.open{display:flex}
.modal .inner{background:var(--panel);border:1px solid var(--border);border-radius:10px;max-width:1100px;width:100%;padding:18px 22px}
.modal h2{margin:0 0 4px;font-size:16px}
.close{float:right;background:#21262d;border:1px solid var(--border);color:var(--text);border-radius:6px;padding:5px 10px;cursor:pointer}
pre{background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:10px;white-space:pre-wrap;word-break:break-all;font-size:12px}
a{color:var(--blue);text-decoration:none}
.btn{background:#21262d;border:1px solid var(--border);color:var(--text);padding:7px 12px;border-radius:6px;cursor:pointer;font-size:13px}
#dyn-profiles input:not([type=checkbox]){background:var(--bg);border:1px solid var(--border);color:var(--text);padding:6px 9px;border-radius:5px}
#dyn-profiles label{white-space:nowrap}
#dyn-tuning{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(265px,100%),1fr));gap:10px 22px}
#dyn-tuning label{display:flex;align-items:center;justify-content:space-between}
#dyn-form input[type=checkbox]{accent-color:var(--green)}
#dyn-status{align-self:center}
#dyn-profiles .mono{white-space:nowrap}
@media(max-width:760px){
  #dyn-profiles{max-height:none}
  #dyn-profiles table,#dyn-profiles tbody{display:block}
  #dyn-profiles thead{display:none}
  #dyn-profiles tr{display:grid;grid-template-columns:minmax(0,1fr) 105px;gap:8px 14px;padding:12px 0;border-bottom:1px solid var(--border)}
  #dyn-profiles td{padding:0;border:0}
  #dyn-profiles .mono{grid-row:1;grid-column:1/-1;justify-self:end;color:var(--muted);pointer-events:none}
  #dyn-profiles td:first-child{grid-row:1;grid-column:1/-1;justify-self:start}
  #dyn-profiles td:nth-child(3)::before,#dyn-profiles td:nth-child(4)::before{display:block;color:var(--muted);font-size:12px;margin-bottom:4px}
  #dyn-profiles td:nth-child(3)::before{content:"入口端口"}
  #dyn-profiles td:nth-child(4)::before{content:"空闲回收（秒）"}
  #dyn-profiles input:not([type=checkbox]){width:100%;box-sizing:border-box}
}
#dyn-save:disabled{opacity:.55;cursor:wait}
.btn.primary{background:#238636;border-color:#2ea043;color:#fff}
.section-note{color:var(--muted);font-size:12px;margin:-6px 0 12px}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.panel{min-width:0;overflow-x:auto} .grid>.panel{margin-bottom:0}
.page-heading{margin:0 0 16px;font-size:21px} .card .value{font-variant-numeric:tabular-nums}
#chart{max-height:160px;overflow:auto} #chart meter{width:100%;min-width:50px} #chart td:last-child{text-align:right}
#mc-form input[type=number]{width:108px}
#mc-form>*{min-width:0;max-width:100%}
#mc-feed article{display:grid;grid-template-columns:180px 190px 1fr;gap:8px 20px;padding:15px 0;border-top:1px solid var(--border);line-height:1.8;font-size:13px}
#mc-feed article>div{overflow-wrap:anywhere}
#mc-feed button{color:var(--blue);background:none;border:none;padding:0;cursor:pointer}
#guard-live{padding:12px 14px;margin-bottom:14px;border:1px solid var(--border);border-left:3px solid var(--yellow);border-radius:6px;background:var(--bg)}
#guard-live>div{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
#guard-live summary{cursor:pointer;margin-top:6px}
#guard-live ul{list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:8px;padding:0;margin:10px 0 0}
#guard-live li{background:var(--panel);padding:8px;border-radius:5px}
.guard-line{white-space:normal;overflow-wrap:anywhere;line-height:1.7}
.guard-line strong{color:var(--text)} .guard-line time{display:block;color:var(--muted)}
#mc-feed button:hover{text-decoration:underline}
#mc-feed .mc-pair{display:inline-block;margin-right:15px}
#mc-pager{justify-content:center;align-items:center}
#mc-form details{flex-basis:100%}
#mc-form summary,#mc-feed summary{cursor:pointer;color:var(--blue);width:fit-content;font-size:12px}
#mc-extra{display:grid;grid-template-columns:repeat(auto-fit,minmax(154px,1fr));gap:8px;margin-top:10px}
#mc-extra select,#mc-form #mc-extra input{width:100%;min-width:0}
#mc-feed .mc-notice,#mc-feed .mc-notice .muted{color:var(--yellow)}
#mc-feed details{margin-top:4px}
#mc-form select:has(option:checked:not([value=""])){border-color:var(--blue)}
@media(max-width:560px){#mc-extra{grid-template-columns:repeat(2,minmax(0,1fr))}}
#mc-pager button:disabled{cursor:default;opacity:.45}
@media(max-width:850px){#mc-feed article{grid-template-columns:1fr 1fr}#mc-feed article>div:last-child{grid-column:1/-1}}
@media(max-width:560px){#mc-form>*{flex:1 1 44%}#mc-feed article{grid-template-columns:1fr}#mc-feed article>div:first-child{display:flex;flex-wrap:wrap;gap:0 12px}}
#tab-real .filters{align-items:center} #tab-real .page-heading{margin:0 auto 0 0}
#tab-real .list{max-height:clamp(270px,36vh,480px)} #tab-real th{position:sticky;top:0;background:var(--panel);z-index:1}
#tab-real td{word-break:normal;overflow-wrap:anywhere;vertical-align:middle} #tab-real .tag,#tab-real time{white-space:nowrap}
#tab-real .summary{line-height:1.8;margin:0 0 8px} #tab-real [role=alert]:not(:empty){margin:8px 0;color:var(--red)}
#tab-real button:disabled{opacity:.6;cursor:wait} #tab-real .state::before{content:'○ ';color:var(--muted)}
#tab-real .state.up::before{content:'● ';color:var(--green)} #tab-real .state{white-space:nowrap}
@media(max-width:680px){header{padding:8px 12px;gap:8px;height:54px}header h1{font-size:15px}header .host{display:none}nav{padding:5px 10px}nav button{min-height:40px}main{padding:16px 10px 40px}.cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.card,.panel{padding:12px}.filters input,.filters select{max-width:100%}}
</style></head><body>
<header>
  <h1>蜜罐管理控制台</h1><span class="host" id="hostinfo"></span>
  <span class="spacer"></span>
  <span class="pill on" id="sesspill">活跃会话 —</span>
  <span class="pill" id="timepill" title="总览数据更新时间">—</span>
  <button class="btn" type="button" onclick="api('/api/logout',{method:'POST',body:'{}'}).then(()=>location.replace('/'))">退出</button>
</header>
<nav aria-label="控制台页面">
  <button data-tab="overview" class="active">总览</button>
  <button data-tab="sessions">会话</button>
  <button data-tab="minecraft">Minecraft</button>
  <button data-tab="events">事件</button>
  <button data-tab="creds">凭据</button>
  <button data-tab="decoys">诱饵</button>
  <button data-tab="analysis">分析</button>
  <button data-tab="graph">图谱</button>
  <button data-tab="samples">样本</button>
  <button data-tab="personas">Persona</button>
  <button data-tab="simulators">模拟器</button>
  <button data-tab="ports">端口目录</button>
  <button data-tab="real">真实服务与运维</button>
  <button data-tab="monitor">监控</button>
  <button data-tab="ai">AI 分析</button>
  <button data-tab="integrity">完整性</button>
  <button data-tab="settings">设置</button>
  <button data-tab="evidence">取证</button>
</nav>
<main>
  <section id="tab-overview">
    <h2 class="page-heading">运行总览</h2>
    <div class="cards" id="cards"></div>
    <div class="grid">
      <div class="panel"><h2>过去 24 小时的事件 <span class="sub">仅列出有记录的小时</span></h2><div id="chart">正在读取…</div></div>
      <div class="panel"><h2>服务端口 TOP</h2><div id="topports" class="list"></div></div>
    </div>
    <div class="grid">
      <div class="panel"><h2>来源 IP TOP</h2><div id="topsources" class="list"></div></div>
      <div class="panel"><h2>事件类型</h2><div id="bytype" class="list"></div></div>
    </div>
    <div class="panel"><h2>最新事件</h2><div class="list" style="max-height:520px"><table id="recent"></table></div></div>
  </section>

  <section id="tab-minecraft" style="display:none">
    <h2 class="page-heading">Minecraft 活动</h2>
    <div class="cards" id="mc-cards"></div>
    <form id="mc-form" class="filters">
      <select name="hours" aria-label="时间范围">
        <option value="1">最近 1 小时</option><option value="24" selected>最近 24 小时</option>
        <option value="168">最近 7 天</option><option value="720">最近 30 天</option>
      </select>
      <select name="focus" aria-label="快捷筛选"><option value="">全部活动</option></select>
      <select name="channel" aria-label="通道"><option value="">全部通道</option></select>
      <select name="app" aria-label="应用"><option value="">全部应用</option></select>
      <select name="action" aria-label="动作"><option value="">全部动作</option></select>
      <select name="result" aria-label="结果"><option value="">全部结果</option></select>
      <select name="category" aria-label="命令分类"><option value="">全部命令分类</option></select>
      <input name="ip" aria-label="来源 IP" placeholder="来源 IP" maxlength="45">
      <input name="port" aria-label="目标端口" placeholder="目标端口" type="number" min="1" max="65535">
      <input name="version" aria-label="协议号" placeholder="协议号" type="number" min="0" max="4294967295">
      <input name="session" aria-label="会话 ID" placeholder="会话 ID" maxlength="24">
      <details id="mc-more">
        <summary>更多筛选<span id="mc-extra-count"></span></summary>
        <div id="mc-extra">
          <select name="engine" aria-label="模拟服务端"><option value="">模拟服务端</option></select>
          <select name="intent_name" aria-label="握手意图"><option value="">握手意图</option></select>
          <select name="forge" aria-label="模组标记"><option value="">模组标记</option></select>
          <select name="packet_family" aria-label="基岩版包类别"><option value="">基岩版包类别</option></select>
          <select name="dimension" aria-label="地图维度"><option value="">地图维度</option></select>
          <select name="file_kind" aria-label="文件类别"><option value="">文件类别</option></select>
          <select name="power" aria-label="电源动作"><option value="">电源动作</option></select>
          <select name="method" aria-label="HTTP 方法"><option value="">HTTP 方法</option></select>
          <input type="number" name="status" placeholder="HTTP 响应码" aria-label="HTTP 响应码" min="100" max="599">
          <select name="phase" aria-label="处理阶段"><option value="">处理阶段</option></select>
          <select name="reason" aria-label="结果原因"><option value="">结果原因</option></select>
          <select name="end_cause" aria-label="结束原因"><option value="">结束原因</option></select>
        </div>
      </details>
      <button class="btn primary" type="submit">查询 / 刷新</button>
      <button type="button" id="mc-reset">重置</button>
    </form>
    <div class="panel">
      <h2>活动时间线 <span class="sub">按时间倒序 · 点击会话查看该时段内的完整活动摘要</span></h2>
      <p class="muted small">一次连接可能产生多条记录。异常包括格式错误、交互未完成和处理错误，记录数不代表攻击次数。</p>
      <div id="mc-feed"></div>
    </div>
    <div class="filters" id="mc-pager">
      <button id="mc-prev" disabled>上一页</button><span id="mc-status" class="small muted" role="status"></span>
      <button id="mc-next" disabled>下一页</button>
    </div>
  </section>

  <section id="tab-sessions" style="display:none">
    <div class="panel">
      <h2>会话列表 <span class="sub">点击行查看时间线</span></h2>
      <div class="filters"><input id="sess-ip" placeholder="来源 IP 过滤"><button onclick="loadSessions()">刷新</button></div>
      <div id="sessions"></div>
    </div>
  </section>

  <section id="tab-events" style="display:none">
    <div class="panel">
      <h2>统一事件</h2>
      <div class="filters">
        <input id="ev-ip" placeholder="来源 IP">
        <input id="ev-service" aria-label="服务" placeholder="服务名">
        <input id="ev-port" aria-label="目标端口" placeholder="端口" type="number" min="1" max="65535">
        <input id="ev-phase" aria-label="阶段" placeholder="阶段">
        <select id="ev-protocol" aria-label="协议"><option value="">全部协议</option><option>tcp</option><option>udp</option><option>system</option></select>
        <select id="ev-origin" aria-label="来源"><option value="">全部来源</option><option>SIMULATED</option><option>REAL</option><option>INFERRED</option><option>SYSTEM</option></select>
        <select id="ev-type"><option value="">全部类型</option>
          <option value="GUARD">防护摘要</option>
          <option>MC_ACTIVITY</option><option>HTTP_RESULT</option><option>ACCESS</option><option>IMPACT</option>
          <option>EXFILTRATION</option><option>DOWNLOAD</option><option>NETWORK</option><option>RECON</option>
          <option>CONNECT</option><option>PROBE</option><option>AUTH</option><option>FILE</option>
          <option>EXEC</option><option>DECEPTION</option><option>UPLOAD</option><option>EXIT</option><option>ERROR</option>
        </select>
        <button onclick="loadEvents()">查询</button>
      </div>
      <div id="guard-live" aria-live="polite" hidden></div>
      <div id="events"></div>
    </div>
  </section>

  <section id="tab-creds" style="display:none">
    <div class="panel">
      <h2>凭据中心 <span class="sub">默认脱敏，查看明文会写入审计日志</span></h2>
      <div id="creds"></div>
    </div>
  </section>

  <section id="tab-decoys" style="display:none">
    <div class="panel"><h2>诱饵与蜜标</h2>
      <div class="filters"><button class="btn" onclick="rotateDecoys()">轮换全部诱饵（新 lure_id）</button></div>
      <div id="decoys"></div></div>
    <div class="panel"><h2>触发记录</h2><div id="triggers"></div></div>
  </section>

  <section id="tab-analysis" style="display:none">
    <div class="panel"><h2>分析发现 <span class="sub">规则引擎 / ATT&CK</span></h2>
      <div class="filters"><button onclick="runAnalyze()">立即分析</button></div>
      <div id="findings"></div></div>
    <div class="panel"><h2>攻击活动（Campaign 候选）</h2><div id="campaigns"></div></div>
    <div class="panel"><h2>跨实例关联候选 <span class="sub">按客户端指纹，不把相同 IP 视为同一攻击者</span></h2>
      <div id="crossinstance"></div></div>
  </section>

  <section id="tab-graph" style="display:none">
    <div class="panel">
      <h2>攻击图谱与行为差异</h2>
      <div class="filters"><input id="graph-campaign" placeholder="campaign_id（留空取最活跃）" style="width:360px">
        <button onclick="loadGraph()">生成</button></div>
      <div id="graph-summary" class="small"></div>
      <div id="graph-svg" style="overflow:auto;margin-top:10px"></div>
      <h2 style="margin-top:18px">行为差异</h2><div id="diff"></div>
      <h2 style="margin-top:18px">进程树</h2><div id="process"></div>
    </div>
  </section>

  <section id="tab-samples" style="display:none">
    <div class="panel"><h2>上传样本与密码本分析 <span class="sub">不执行，仅静态分析</span></h2>
      <div class="filters"><button onclick="loadSamples()">刷新</button></div><div id="samples"></div></div>
  </section>

  <section id="tab-personas" style="display:none">
    <div class="panel"><h2>Persona 与虚拟网络拓扑</h2><div id="personas"></div></div>
  </section>

  <section id="tab-simulators" style="display:none">
    <div class="panel"><h2>模拟器目录与完整度评级</h2><div id="simulators"></div></div>
  </section>

  <section id="tab-ports" style="display:none">
    <div class="panel"><h2>全端口服务目录</h2>
      <p class="section-note">1–65535 全端口映射：优先使用 nmap/IANA 常用服务与默认开源软件；
        无注册服务的端口按 IANA 区间诚实标记。热门请求端口与对应后端常驻策略见下方。</p>
      <div class="filters">
        <input id="port-search" placeholder="端口号 / 服务名 / 软件名，例如 22、nginx、redis" style="width:360px">
        <button class="btn primary" onclick="loadPorts()">查询</button>
      </div>
      <div id="port-summary" class="small muted"></div>
      <div id="hotports"></div>
      <h2>目录查询结果</h2><div id="port-results"></div>
      <h2>冷门开源软件目录（按需部署候选）</h2>
      <div class="filters">
        <input id="soft-search" placeholder="软件名 / 镜像 / 端口 / 服务，例如 Caddy、Forgejo、502" style="width:360px">
        <label class="small"><input type="checkbox" id="soft-verified" checked> 仅看已验证镜像</label>
        <button class="btn" onclick="loadSoftware()">搜索软件</button>
      </div>
      <div id="soft-summary" class="small muted"></div>
      <div id="soft-results"></div>
      <h2>未部署真实后端的端口与候选项目</h2>
      <div class="filters"><button class="btn primary" onclick="loadUndeployed()">分析未部署端口</button></div>
      <div id="undeployed-summary" class="small muted"></div>
      <div id="undeployed-results"></div>
    </div>
  </section>

  <section id="tab-real" style="display:none">
    <div class="filters">
      <h2 class="page-heading">真实服务与运维</h2>
      <span class="small muted" id="real-status" role="status"></span>
      <label class="small"><input type="checkbox" id="real-auto" checked> 每 15 秒刷新</label>
      <button type="button" id="real-refresh">立即刷新</button>
    </div>
    <div class="panel">
      <h2>动态后端 <span class="sub">管理器记录 · 只读</span></h2>
      <p class="section-note">运行状态与内部端点来自后端管理器，不代表实际可达性。漏洞实验室与 Lumen 单独标记，不提供访问链接。</p>
      <div id="backend-summary" class="summary"></div>
      <div class="filters">
        <input type="search" id="backend-search" aria-label="搜索服务、镜像或端口" placeholder="搜索服务、镜像或端口">
        <select id="backend-filter" aria-label="筛选动态后端">
          <option value="all">全部后端</option><option value="running">运行中</option>
          <option value="disabled">已禁用</option><option value="cooldown">冷却中</option>
          <option value="stopped">未运行</option><option value="pinned">常驻</option>
          <option value="lab">漏洞实验室</option><option value="lumen">Lumen</option>
        </select>
        <span class="small muted" id="backend-count"></span>
      </div>
      <div id="backends-error" role="alert"></div><div id="backends" class="list"></div>
    </div>
    <div class="grid">
      <div class="panel"><h2>运行中的容器 <span class="sub">Docker 快照</span></h2>
        <p class="section-note">Gitea（65532）与 Grafana（65533）可从此处打开；探测与认证结果见“监控”页。</p>
        <div id="container-summary" class="summary small"></div>
        <div id="real-error" role="alert"></div><div id="real" class="list"></div>
      </div>
      <div class="panel"><h2>操作审计 <span class="sub">最近 20 条</span></h2>
        <p class="section-note">仅显示本地时间与操作名称，不显示操作人或详情。</p>
        <div id="audit-error" role="alert"></div><div id="audit" class="list"></div>
      </div>
    </div>
  </section>

  <section id="tab-monitor" style="display:none">
    <div class="panel"><h2>全量监控</h2>
      <p class="section-note">Prometheus + Alertmanager + node-exporter + 容器/蜜罐指标。Grafana 仪表盘：<a id="grafana-link" target="_blank">打开</a></p>
      <div id="monitor"></div>
      <h2 style="margin-top:18px">动态协议路由（临时端口映射）</h2>
      <div id="routing"></div></div>
  </section>

  <section id="tab-ai" style="display:none">
    <div class="panel"><h2>AI / 自动化攻击分析</h2>
      <p class="section-note">默认离线规则摘要；在 ai.env 配置 OPENAI_API_KEY 后可用任意 OpenAI 兼容模型（/chat/completions）生成带证据引用的分析。模型不接触主机控制。</p>
      <div class="filters"><input id="ai-campaign" placeholder="campaign_id" style="width:360px">
        <button class="btn primary" onclick="genAI()">生成分析</button>
        <button class="btn" onclick="loadAI()">加载最近</button></div>
      <div id="ai"></div>
      <h2 style="margin-top:22px">未知端口 LLM 自动响应记录</h2>
      <div id="llmunknown"></div></div>
  </section>

  <section id="tab-integrity" style="display:none">
    <div class="panel"><h2>证据完整性</h2><div id="integrity"></div></div>
  </section>

  <section id="tab-settings" style="display:none">
    <div class="panel">
      <h2>动态后端策略 <span class="sub">保存后重启 hp-core 生效</span></h2>
      <p class="section-note">仅在隔离环境中启用。请提前准备镜像。每项可填写多个 TCP 端口，用逗号分隔。专用模拟器与管理端口受到保护。</p>
      <form id="dyn-form" onsubmit="saveBackendPolicy(event)">
        <div class="list" id="dyn-profiles"></div>
        <div class="filters" id="dyn-tuning" style="margin-top:16px"></div>
        <div class="filters">
          <button id="dyn-save" class="btn primary" disabled>保存后端配置</button>
          <button type="button" class="btn" onclick="loadBackendPolicy()">重新读取</button>
          <span id="dyn-status" role="status" class="small muted"></span>
        </div>
      </form>
    </div>
    <div class="panel">
      <h2>LLM / OpenAI 兼容配置</h2>
      <p class="section-note">保存到 <code>/opt/honeypot/config/ai.env</code>（0600），运行时立即生效；API Key 不会回显。兼容 OpenAI、DeepSeek、Qwen、vLLM、Azure OpenAI。</p>
      <div class="filters">
        <input id="llm-base" placeholder="Base URL，例如 https://api.openai.com/v1" style="width:380px">
        <input id="llm-key" type="password" placeholder="API Key" style="width:260px">
      </div>
      <div class="filters">
        <input id="llm-model" list="llm-models" placeholder="模型，例如 gpt-4o-mini" style="width:260px">
        <datalist id="llm-models"></datalist>
        <button class="btn" onclick="fetchLLMModels()">获取模型列表</button>
        <label class="small"><input type="checkbox" id="llm-json" checked> JSON mode</label>
        <label class="small"><input type="checkbox" id="llm-server-first"> 无首包也生成 banner</label>
        <select id="llm-auth">
          <option value="Authorization">Authorization: Bearer</option>
          <option value="api-key">api-key (Azure)</option>
        </select>
        <button class="btn primary" onclick="saveLLMConfig()">保存配置</button>
      </div>
      <div id="llm-config-status" class="small muted"></div>
    </div>
    <div class="panel">
      <h2>模拟登录策略</h2>
      <p class="section-note">每次登录尝试独立按概率判定成功；失败时返回对应协议的真实认证错误（SSH 拒绝、FTP 530、SMTP 535、MySQL 1045 等）。诱饵/蜜标凭据默认始终成功，以便追踪凭据复用。</p>
      <div class="filters">
        <label class="small">成功率 <input id="auth-prob" type="number" min="0" max="100" step="1" style="width:80px"> %</label>
        <label class="small"><input type="checkbox" id="auth-honeytoken" checked> 诱饵凭据始终成功</label>
        <label class="small"><input type="checkbox" id="auth-single-password" checked> 同一 IP + 服务仅允许一个密码</label>
        <button class="btn primary" onclick="saveAuthPolicy()">保存策略</button>
      </div>
      <div class="filters">
        <input id="auth-per-service" placeholder='按服务覆盖，JSON 示例：{"ssh":0.5,"http":0.3}' style="width:480px">
      </div>
      <div id="auth-status" class="small muted"></div>
    </div>
  </section>

  <section id="tab-evidence" style="display:none">
    <div class="panel">
      <h2>证据包</h2>
      <p class="section-note">生成包含事件、发现、凭据（脱敏）、诱饵、会话与哈希清单的 ZIP。PCAP 原始文件保留在服务器 pcap 目录。</p>
      <div class="filters">
        <input id="rep-campaign" placeholder="可选 campaign_id，留空导出最近 7 天">
        <button class="btn primary" onclick="makeReport()">生成证据包</button>
        <button class="btn" onclick="loadReports()">刷新列表</button>
      </div>
      <div id="reports"></div>
    </div>
    <div class="panel"><h2>系统状态</h2><div id="status"></div></div>
  </section>
</main>

<div class="modal" id="modal" onclick="if(event.target===this)closeModal()">
  <div class="inner"><button class="close" onclick="closeModal()">关闭</button><div id="modalbody"></div></div>
</div>

<script>
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = ts => ts ? new Date(ts*1000).toLocaleString() : '-';
let currentTab = 'overview';

async function api(path, opts){
  const r = await fetch(path, Object.assign({headers:{'Content-Type':'application/json'}}, opts||{}));
  if(r.status === 401){ location.href='/'; throw new Error('unauthorized'); }
  if(!r.ok) throw new Error('HTTP '+r.status);
  return await r.json();
}
function kv(o){ return Object.entries(o).map(([k,v])=>`<span class="tag">${esc(k)}: ${esc(typeof v==='object'?JSON.stringify(v):v)}</span>`).join(' '); }

function setTab(t){
  if(currentTab==='real'&&t!=='real') cancelReal();
  currentTab = t;
  document.querySelectorAll('nav button').forEach(b=>{
    b.classList.toggle('active', b.dataset.tab===t);
    if(b.dataset.tab===t) b.setAttribute('aria-current','page'); else b.removeAttribute('aria-current');
  });
  ['overview','sessions','minecraft','events','creds','decoys','analysis','graph','samples',
   'personas','simulators','ports','real','monitor','ai','integrity','settings','evidence'].forEach(x=>{
    const el=$('#tab-'+x); if(el) el.style.display = x===t ? '' : 'none';
  });
  if(t==='overview') loadOverview();
  if(t==='sessions') loadSessions();
  if(t==='minecraft') loadMinecraft();
  if(t==='events') loadEvents();
  if(t==='creds') loadCreds();
  if(t==='decoys') loadDecoys();
  if(t==='analysis') loadAnalysis();
  if(t==='graph') loadGraph();
  if(t==='samples') loadSamples();
  if(t==='personas') loadPersonas();
  if(t==='simulators') loadSimulators();
  if(t==='ports') { loadPorts(); loadSoftware(); }
  if(t==='real') loadReal();
  if(t==='monitor') loadMonitor();
  if(t==='ai') loadAI();
  if(t==='integrity') loadIntegrity();
  if(t==='settings') loadSettings();
  if(t==='evidence') { loadReports(); loadStatus(); }
}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>setTab(b.dataset.tab));

async function loadOverview(){
  const d = await api('/api/overview');
  $('#hostinfo').textContent = d.host + ' · ' + d.persona_count + ' personas';
  $('#sesspill').textContent = '活跃会话 ' + (d.sessions_active??0);
  $('#timepill').textContent = new Date().toLocaleTimeString();
  const c = [
    ['会话总数','sessions_total',''], ['进行中','sessions_active','green'],
    ['24h 会话','sessions_24h','blue'], ['事件总数','events_total',''],
    ['24h 事件','events_24h','blue'], ['捕获凭据','creds_total','red'],
    ['诱饵触发','triggers_total','purple'], ['分析发现','findings_total','yellow'],
    ['上传文件','uploads_total','red'], ['命令执行','commands_total',''],
  ];
  $('#cards').innerHTML = c.map(([l,k,cls])=>`<div class="card"><div class="label">${l}</div><div class="value ${cls}">${d[k]??0}</div></div>`).join('');
  renderBars('#topports', d.top_ports.map(x=>({name: ':'+x.dest_port, n:x.n, extra:x.srcs+' src'})));
  renderBars('#topsources', d.top_sources.map(x=>({name:x.source_ip, n:x.n, extra:x.ports+' ports'})));
  renderBars('#bytype', d.by_type.map(x=>({name:x.event_type, n:x.n})));
  $('#recent').innerHTML = '<tr><th>时间</th><th>来源</th><th>端口</th><th>服务</th><th>类型</th><th>Persona</th><th>数据</th></tr>' +
    d.recent.map(e=>`<tr><td class="mono">${fmt(e.ts)}</td><td class="mono">${esc(e.source_ip)}</td><td>${e.dest_port}</td>
      <td>${esc(e.service_id)}</td><td><span class="tag">${esc(e.event_type)}</span></td><td>${esc(e.persona_id)}</td>
      <td class="small mono">${esc((e.data||'').slice(0,220))}</td></tr>`).join('');
  try {
    const {series} = await api('/api/series?hours=24');
    drawChart(series);
  } catch {
    $('#chart').textContent = '小时统计读取失败，将在下次刷新时重试。';
  }
}
function renderBars(sel, rows){
  const max = Math.max(1, ...rows.map(r=>r.n));
  $(sel).innerHTML = rows.length ? rows.map(r=>`<div class="bar"><div class="name" title="${esc(r.name)}">${esc(r.name)}</div>
    <div class="track"><div class="fill" style="width:${Math.max(2,(r.n/max)*100)}%"></div></div>
    <div class="num">${r.n}${r.extra?' · '+esc(r.extra):''}</div></div>`).join('') : '<div class="empty">暂无数据</div>';
}
function drawChart(series){
  const chart = $('#chart');
  if(!series.length){ chart.textContent = '过去 24 小时暂无事件'; return; }
  const max = Math.max(1,...series.map(x=>x.n));
  chart.innerHTML = '<table aria-label="每小时事件数"><thead><tr><th>小时（本地时间）</th><th>相对峰值</th><th>事件数</th></tr></thead><tbody>' +
    [...series].reverse().map(({bucket,n})=>{
      const hour = new Date(bucket*1000).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
      return `<tr><td>${esc(hour)}</td><td><meter min="0" max="${max}" value="${Number(n)}" aria-label="${esc(hour)} 事件数" title="${Number(n)} / ${max}"></meter></td><td>${Number(n)}</td></tr>`;
    }).join('') + '</tbody></table>';
}

const mcForm = $('#mc-form');
let mcPage = {cursors:[''], next:null}, mcLoad = 0;
function mcRow(item, labels){
  const {action, channel, result, step, previous, gap_ms, streak, ...details} = item.data;
  const color = ['invalid','error','denied'].includes(result) ? 'red' :
    result==='incomplete' ? 'yellow' : ['reply','allowed'].includes(result) ? 'green' : '';
  const priority = ['reason','app','method','status','file_kind','power','dimension','phase',
                    'intent_name','engine','instance_found','category','version','prior_seen','last_action','observations','active_ms'];
  const states = {running:'运行中',starting:'启动中',stopped:'已停止'};
  if(details.instance_state) details.instance_state=states[details.instance_state];
  if(details.engine) details.engine=labels.engine[details.engine];
  const entries = Object.entries(details);
  const fields = entries.sort(([a],[b])=>Number(priority.includes(b))-Number(priority.includes(a))).map(([k,v])=>{
    const text = k==='last_action' ? labels.action[v] : typeof v==='boolean' ? (v?'是':'否') : v;
    const warn = ['prior_seen','same_version','port_match','magic_ok','padding_ok','instance_found'].includes(k) && v===false;
    return `<span class="mc-pair${warn?' mc-notice':''}"><span class="muted">${esc(labels.fields[k])}</span> ${esc(text)}</span>`;
  });
  const extra = fields.length > 6 ? `<details><summary>另有 ${fields.length-6} 项详情</summary>${fields.slice(6).join('')}</details>` : '';
  const from = previous ? `<div class="muted small">上一步 ${esc(labels.action[previous])} · +${esc(gap_ms)} ms</div>` : '';
  const repeated = streak ? `<span class="tag yellow">连续 ${esc(streak)} 次</span>` : '';
  return `<article>
    <div><div class="small muted">${esc(fmt(item.ts))}</div><div class="mono">${esc(item.source_ip)} → ${esc(item.dest_port)}</div>
    <button type="button" class="mono" data-session="${esc(item.session_id)}">${esc(item.session_id)}</button></div>
    <div><span class="tag blue">${esc(labels.channel[channel])}</span>
      <span class="tag ${color}">${esc(labels.result[result])}</span>${repeated}
      <div><b>${step?'#'+esc(step)+' · ':''}${esc(labels.action[action])}</b></div>${from}</div>
    <div class="small">${fields.slice(0,6).join('')}${extra}</div></article>`;
}
async function loadMinecraft(direction=0){
  const load = ++mcLoad;
  const activeExtra = [...$('#mc-extra').querySelectorAll('select,input')].filter(el=>el.value).length;
  $('#mc-extra-count').textContent = activeExtra ? ' · 已选 '+activeExtra+' 项' : '';
  const params = direction ? new URLSearchParams(mcPage.params) : new URLSearchParams(new FormData(mcForm));
  const cursors = direction ? [...mcPage.cursors] : [''];
  if(direction>0) cursors.push(mcPage.next);
  if(direction<0) cursors.pop();
  if(direction) params.set('until',mcPage.until);
  params.set('before',cursors[cursors.length-1]);
  $('#mc-prev').disabled = $('#mc-next').disabled = true;
  $('#mc-status').textContent='正在查询…';
  try {
    const d = await api('/api/minecraft?'+params);
    if(load!==mcLoad) return;
    for(const select of mcForm.querySelectorAll('select:not([name=hours])')){
      if(select.options.length===1){
        const options = Object.entries(d.labels[select.name]);
        if(select.name==='action') options.sort((a,b)=>a[1].localeCompare(b[1],'zh-CN'));
        for(const [value,label] of options) select.add(new Option(label,value));
      }
    }
    const stats = [['n','活动记录','blue'],['sessions','会话',''],['sources','来源 IP','purple'],
                   ['replies','已响应','green'],['anomalies','异常 / 未完成','red'],['denied','拒绝','']];
    $('#mc-cards').innerHTML = stats.map(([k,label,color])=>
      `<div class="card"><div class="label">${label}</div><div class="value ${color}">${esc(d.summary[k].toLocaleString())}</div></div>`).join('');
    $('#mc-feed').innerHTML=d.items.map(item=>mcRow(item,d.labels)).join('')||
      '<div class="empty">该时段内没有匹配的 MC 活动。仅显示升级后产生的记录。</div>';
    mcPage={params,until:d.until,cursors,next:d.next};
    $('#mc-status').textContent='第 '+cursors.length+' 页 · 截至 '+fmt(d.until/1000);
    $('#mc-prev').disabled = cursors.length===1;
    $('#mc-next').disabled = !d.next;
  } catch(e) {
    if(load!==mcLoad) return;
    $('#mc-cards').replaceChildren();
    $('#mc-feed').textContent = e.message==='HTTP 400' ? '请检查筛选条件、响应码或会话 ID。' : '查询未完成，请缩短时间范围或稍后重试。';
    $('#mc-status').textContent='查询失败';
  }
}
mcForm.onsubmit=e=>{e.preventDefault(); loadMinecraft();};
mcForm.elements.namedItem('focus').onchange=()=>mcForm.requestSubmit();
mcForm.oninput=()=>{
  $('#mc-prev').disabled = $('#mc-next').disabled = true;
  $('#mc-status').textContent='筛选条件已修改，请查询';
};
$('#mc-reset').onclick=()=>{mcForm.reset(); loadMinecraft();};
$('#mc-next').onclick=()=>loadMinecraft(1);
$('#mc-prev').onclick=()=>loadMinecraft(-1);
$('#mc-feed').onclick=e=>{
  const b=e.target.closest('button[data-session]');
  if(!b) return;
  mcForm.reset();
  mcForm.elements.namedItem('hours').value=mcPage.params.get('hours');
  mcForm.elements.namedItem('session').value=b.dataset.session;
  loadMinecraft();
  mcForm.scrollIntoView({block:'nearest'});
};

async function loadSessions(){
  const ip = $('#sess-ip').value.trim();
  const d = await api('/api/sessions?limit=300&ip='+encodeURIComponent(ip));
  $('#sessions').innerHTML = `<table><tr><th>开始</th><th>来源</th><th>端口</th><th>服务</th><th>Persona</th>
    <th>状态</th><th>事件</th><th>认证✓/✗</th><th>命令</th><th>Session</th></tr>` +
    d.sessions.map(s=>`<tr class="click" data-key="${esc(s.session_id)}" onclick="openSession(this.dataset.key)">
      <td class="mono">${fmt(s.started)}</td><td class="mono">${esc(s.source_ip)}</td><td>${s.dest_port}</td>
      <td>${esc(s.service_id)}</td><td>${esc(s.persona_id)}</td><td><span class="tag ${s.status==='active'?'green':''}">${esc(s.status)}</span></td>
      <td>${s.event_count}</td><td>${s.auth_ok}/${s.auth_fail}</td><td>${s.cmd_count}</td>
      <td class="mono small">${esc(s.session_id)}</td></tr>`).join('') + '</table>' || '<div class="empty">无会话</div>';
}

function objOf(v){
  try{const o=JSON.parse(v);return o && typeof o==='object'?o:{};}catch{return {};}
}
const evValues = {success:'成功',failed:'失败',error:'错误',reply:'响应',invalid:'格式异常',denied:'拒绝',
  ignored:'未响应',seen:'收到',allowed:'模拟通过',closed:'结束',incomplete:'未完成',missing:'未找到'};
function guardLine(d){
  const port=d.port?' · '+d.port:'';
  const types=Object.entries(d.types||{}).map(([k,v])=>esc(k)+' × '+esc(v)).join(' · ');
  return `<div class="guard-line"><strong>${esc(d.label)}</strong>
    <span class="tag yellow">${esc(d.count)} ${esc(d.unit)}</span>
    <span class="muted">${esc(d.protocol)}${esc(port)}</span>
    <time>${esc(fmt(d.first_ts))}${d.first_ts!==d.last_ts?' 至 '+esc(fmt(d.last_ts)):''}</time>${types?`<div class="small">${types}</div>`:''}</div>`;
}
function eventDetail(e){
  const x=objOf(e.context_json);
  const labels=[x.group||e.event_type,evValues[x.outcome],x.method,x.status,x.tls?'TLS':null,
    x.direction==='client'?'客户端':x.direction==='server'?'服务端':null,
    x.elapsed_ms!=null?'起始 +'+x.elapsed_ms+' ms':null,x.gap_ms!=null?'间隔 '+x.gap_ms+' ms':null,
    x.in_delta?'收 '+x.in_delta+' B':null,x.out_delta?'发 '+x.out_delta+' B':null,
    x.handler_ms!=null?'处理 '+x.handler_ms+' ms':null];
  const meta={事件:e.event_id,上一事件:x.previous_id,关联事件:e.parent_event_id,来源:e.origin,
    阶段:e.phase,置信度:e.confidence,哈希:e.evidence_hash,记录字段数:x.fields};
  const guard=e.event_type==='GUARD'?guardLine(objOf(e.data)):'';
  return `${guard}<div>${labels.filter(Boolean).map(v=>`<span class="tag">${esc(v)}</span>`).join('')}</div>
    <details><summary>记录详情${e.truncated?'（只显示开头）':''}</summary>
    <div class="small mono">${kv(Object.fromEntries(Object.entries(meta).filter(([,v])=>v!=null)))}</div>
    <pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(e.data)}</pre></details>`;
}
let sessionView=0;
async function openSession(id,after=0){
  const view=++sessionView;
  const d=await api('/api/session?id='+encodeURIComponent(id)+'&after='+encodeURIComponent(after));
  if(view!==sessionView) return;
  const s=d.session;
  if(!s){ $('#modalbody').textContent='未找到会话'; $('#modal').classList.add('open'); return; }
  const a=objOf(s.meta).activity||{};
  const labels={来源:s.source_ip,源端口:s.source_port,目标端口:s.dest_port,协议:s.protocol,服务:s.service_id,
    环境:s.persona_id,关联组:s.campaign_id,状态:s.status,客户端:s.client_fp,开始:fmt(s.started),结束:fmt(s.ended),
    接收字节:s.bytes_in,发送字节:s.bytes_out,认证通过:s.auth_ok,认证失败:s.auth_fail,命令:s.cmd_count,
    '持续 ms':a.duration_ms,'首收 ms':a.first_in_ms,'首发 ms':a.first_out_ms,'最长间隔 ms':a.max_gap_ms,
    读取次数:a.reads,写出次数:a.writes,结束原因:a.end_reason};
  const counts=Object.entries(a.outcomes||{}).map(([k,v])=>[evValues[k]||k,v]);
  $('#modalbody').innerHTML=`<h2>会话 ${esc(s.session_id)}</h2>
    <div class="small">${kv(Object.fromEntries(Object.entries(labels).filter(([,v])=>v!=null && v!=='')))}</div>
    <div style="margin:8px 0">${kv(a.groups||{})} ${kv(Object.fromEntries(counts))}</div>
    <h2>事件时间线</h2><div class="list" style="max-height:55vh;overflow-wrap:anywhere">${d.events.map(e=>`
      <div style="padding:8px 0;border-bottom:1px solid #21262d">
        <span class="mono muted">#${esc(e.seq)} · ${esc(fmt(e.ts))}</span>
        <span class="tag">${esc(e.event_type)}</span><span class="tag">${esc(e.service_id)}</span>
        ${eventDetail(e)}
      </div>`).join('') || '<div class="empty">无事件</div>'}</div>
    ${after?'<button class="btn" id="evt-first">回到开头</button>':''}
    ${d.next?'<button class="btn" id="evt-more">下一页</button>':''}`;
  if(after) $('#evt-first').onclick=()=>openSession(id);
  if(d.next) $('#evt-more').onclick=()=>openSession(id,d.next);
  $('#modal').classList.add('open');
}
function closeModal(){ ++sessionView; $('#modal').classList.remove('open'); }

let eventView=0;
async function loadGuardLog(view){
  const el=$('#guard-live');
  try{
    const d=await api('/api/guards');
    if(view!==eventView) return;
    el.hidden=!d.pending && $('#ev-type').value!=='GUARD';
    const open=el.querySelector('details')?.open;
    el.innerHTML=`<div><strong>防护摘要</strong><span class="tag ${d.pending?'yellow':'green'}">${d.pending?'等待写入':'暂无待写入记录'}</span>
      <span class="small muted">全局汇总 · 通常每 ${esc(d.interval)} 秒写入 · 下表仅显示已保存的事件</span></div>
      ${d.rows.length?`<details ${open?'open':''}><summary class="small">查看待写入的 ${d.rows.length} 组记录</summary>
        <ul>${d.rows.map(row=>`<li>${guardLine(row)}</li>`).join('')}</ul></details>`:''}`;
  }catch{
    if(view===eventView){el.hidden=false;el.textContent='暂时无法获取待写入的防护摘要。'}
  }
}
async function loadEvents(){
  const view=++eventView;
  loadGuardLog(view);
  const params=new URLSearchParams({limit:400});
  for(const key of ['ip','type','service','origin','protocol','port','phase']){
    const v=$('#ev-'+key).value.trim();
    if(v) params.set(key,v);
  }
  try{
    const d=await api('/api/events?'+params);
    if(view!==eventView) return;
    $('#events').innerHTML=`<table><tr><th>时间</th><th>来源</th><th>端口</th><th>服务</th><th>类型</th><th>会话</th><th>活动</th></tr>` +
      d.events.map(e=>`<tr><td class="mono">${esc(fmt(e.ts))}</td><td class="mono">${esc(e.source_ip||'—')}</td><td>${esc(e.dest_port??'—')} / ${esc(e.protocol)}</td>
        <td>${esc(e.service_id)}</td><td><span class="tag">${esc(e.event_type)}</span><br>${esc(e.origin)} · ${esc(e.phase)}</td>
        <td>${e.session_id?`<button class="btn" data-sid="${esc(e.session_id)}">${esc(e.session_id.slice(0,12))}</button>`:'—'}</td>
        <td class="small">${eventDetail(e)}</td></tr>`).join('') + '</table>';
  }catch{ if(view===eventView) $('#events').textContent='查询未完成，请检查筛选条件。'; }
}
$('#events').onclick=e=>{
  const b=e.target.closest('button[data-sid]');
  if(b) openSession(b.dataset.sid);
};

async function loadCreds(){
  const d = await api('/api/credentials?limit=300');
  $('#creds').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>服务</th><th>用户名</th><th>密码</th>
    <th>类型</th><th>指纹</th><th>来源诱饵</th><th></th></tr>` +
    d.credentials.map(c=>`<tr><td class="mono">${fmt(c.capture_ts)}</td><td class="mono">${esc(c.source_ip)}</td>
      <td>${esc(c.service_id)}</td><td class="mono">${esc(c.username)}</td>
      <td class="mono"><span id="pw-${esc(c.credential_id)}">${esc(c.masked)}</span></td>
      <td><span class="tag ${c.synthetic?'purple':''}">${esc(c.credential_type)}${c.synthetic?' · synthetic':''}</span></td>
      <td class="mono small">${esc(c.password_fingerprint)}</td><td class="small">${esc(c.source_lure||'')}</td>
      <td><button class="btn" data-key="${esc(c.credential_id)}" onclick="revealCred(this.dataset.key)">查看</button></td></tr>`).join('') + '</table>';
}
async function revealCred(id){
  if(!confirm('查看明文会记录审计日志。继续？')) return;
  const d = await api('/api/credential/reveal', {method:'POST', body: JSON.stringify({id})});
  const el = document.getElementById('pw-'+id);
  if(el) el.textContent = d.password;
}

async function loadDecoys(){
  const d = await api('/api/decoys');
  $('#decoys').innerHTML = `<table><tr><th>Persona</th><th>路径</th><th>类型</th><th>凭据</th><th>触发次数</th></tr>` +
    d.decoys.map(x=>`<tr><td>${esc(x.persona_id)}</td><td class="mono">${esc(x.path)}</td>
      <td><span class="tag yellow">${esc(x.kind)}</span></td><td class="small">${esc(x.description)}</td>
      <td>${x.trigger_count}</td></tr>`).join('') + '</table>';
  $('#triggers').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>诱饵</th><th>动作</th><th>Session</th></tr>` +
    d.triggers.map(t=>`<tr><td class="mono">${fmt(t.ts)}</td><td class="mono">${esc(t.source_ip)}</td>
      <td class="mono small">${esc(t.lure_id)}</td><td><span class="tag red">${esc(t.action)}</span></td>
      <td class="mono small">${esc((t.session_id||'').slice(0,12))}</td></tr>`).join('') + '</table>';
}

async function rotateDecoys(){
  if(!confirm('为全部 Persona 生成新一代诱饵 lure_id？旧记录仍保留用于取证。')) return;
  try {
    const d=await api('/api/decoys/rotate',{method:'POST',body:'{}'});
    alert('已轮换 '+d.count+' 个诱饵');
    loadDecoys();
  } catch(e){ alert('轮换失败: '+e.message); }
}

async function loadAnalysis(){
  const d = await api('/api/findings');
  $('#findings').innerHTML = d.findings.length ? d.findings.map(f=>{
    const cls = f.severity==='critical'?'red':f.severity==='high'?'yellow':f.severity==='medium'?'blue':'';
    return `<div style="padding:10px 0;border-bottom:1px solid #21262d">
      <span class="tag ${cls}">${esc(f.severity)}</span> <b>${esc(f.rule)}</b>
      <span class="tag purple">${esc(f.attack_id)}</span>
      <span class="mono muted small">${fmt(f.created)} · ${esc(f.source_ip)} · ${esc(f.campaign_id||'')}</span>
      <div class="small" style="margin-top:4px">${esc(f.detail)}</div>
      <div class="mono small muted">${esc((f.evidence||'').slice(0,300))}</div></div>`;
  }).join('') : '<div class="empty">暂无发现，等待分析器运行或点击「立即分析」</div>';
  const c = await api('/api/campaigns');
  $('#campaigns').innerHTML = `<table><tr><th>Campaign</th><th>来源</th><th>会话</th><th>端口</th><th>服务</th><th>首次</th><th>最近</th></tr>` +
    c.campaigns.map(x=>`<tr><td class="mono small">${esc(x.campaign_id)}</td><td class="mono">${esc(x.source_ip)}</td>
      <td>${x.sessions}</td><td>${x.ports}</td><td>${x.services}</td><td class="mono">${fmt(x.first_ts)}</td>
      <td class="mono">${fmt(x.last_ts)}</td></tr>`).join('') + '</table>';
  try {
    const ci = await api('/api/cross-instance');
    $('#crossinstance').innerHTML = ci.candidates && ci.candidates.length ?
      `<p class="muted small">instance=${esc(ci.instance_id)}</p><table><tr><th>客户端指纹</th><th>Campaign</th><th>来源</th><th>置信度</th></tr>` +
      ci.candidates.map(x=>`<tr><td class="mono small">${esc(x.client_fp).slice(0,40)}</td>
        <td class="mono small">${x.campaigns.map(c=>esc(c.campaign_id)).join('<br>')}</td>
        <td class="mono small">${esc((x.sources||[]).join(', '))}</td><td>${esc(x.confidence)}</td></tr>`).join('')+'</table>'
      : '<div class="empty">暂无跨 Campaign 指纹重合</div>';
  } catch(e) { $('#crossinstance').textContent = e.message; }
}
async function runAnalyze(){ await api('/api/analyze', {method:'POST', body:'{}'}); setTimeout(loadAnalysis, 800); }

async function loadReports(){
  const d = await api('/api/reports');
  $('#reports').innerHTML = d.reports.length ? `<table><tr><th>文件</th><th>大小</th><th>时间</th><th></th></tr>` +
    d.reports.map(r=>`<tr><td class="mono">${esc(r.name)}</td><td>${(r.size/1024).toFixed(1)} KB</td>
      <td class="mono">${fmt(r.mtime)}</td><td><a href="/api/download?name=${encodeURIComponent(r.name)}">下载</a></td></tr>`).join('') + '</table>'
    : '<div class="empty">暂无证据包</div>';
}
async function makeReport(){
  const campaign = $('#rep-campaign').value.trim();
  try {
    const d = await api('/api/report', {method:'POST', body: JSON.stringify({campaign})});
    alert('已生成 '+d.name);
    loadReports();
  } catch(e) {
    alert(e.message==='HTTP 413'?'报告过大，请选择单个活动组后重试。':'暂时无法生成报告，请检查系统状态。');
  }
}
async function loadStatus(){
  const d = await api('/api/status');
  const reason=d.disk_low?'剩余磁盘空间不足':d.admission_paused?'队列或写入压力过高':'';
  const mib=n=>(Number(n)/1048576).toFixed(1);
  $('#status').innerHTML = `<p role="status"><span class="tag ${reason?'red':'green'}">${reason?'暂停接入':'正常接入'}</span> ${reason}</p>
    <p>写入队列 ${d.bus_queue} / ${d.bus_queue_capacity} 条 · 估算 ${mib(d.bus_queue_bytes)} / ${mib(d.bus_bytes_capacity)} MiB</p>
    <p>丢弃 ${d.events_dropped} · 写入失败 ${d.writer_failures} · UDP 限流 ${d.udp_throttled} · 防护摘要待写入计数 ${d.guard_pending}</p>
    <details><summary>完整状态</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>`;
}

async function loadGraph(){
  let cid = $('#graph-campaign').value.trim();
  if(!cid){
    try { const c = await api('/api/campaigns'); cid = (c.campaigns[0]||{}).campaign_id || ''; } catch(e){}
  }
  if(!cid){ $('#graph-summary').textContent = '暂无 campaign'; return; }
  const d = await api('/api/graph?campaign='+encodeURIComponent(cid));
  const s = d.summary || {};
  $('#graph-summary').innerHTML = `campaign <b>${esc(cid)}</b> · ${s.sessions||0} 会话 · ${s.events||0} 事件 · ${(d.nodes||[]).length} 节点 · ${(d.edges||[]).length} 边 · ATT&CK ${esc((s.attacks||[]).join(', ')||'无')}`;
  drawGraph(d);
  try {
    const df = await api('/api/diff?campaign='+encodeURIComponent(cid));
    const block = (title, v) => `<p><b>${title}</b> 新增: ${esc((v.added||[]).join(', ')||'无')}<br>消失: ${esc((v.removed||[]).join(', ')||'无')}</p>`;
    $('#diff').innerHTML = block('服务', df.services||{}) + block('文件', df.files||{}) +
      block('命令', df.commands||{}) + block('ATT&CK', df.attacks||{});
  } catch(e){ $('#diff').textContent = e.message; }
  const sess = (d.nodes||[]).find(n=>n.type==='session');
  if(sess){
    try {
      const p = await api('/api/process?session='+encodeURIComponent(sess.id.replace('session:','')));
      const rows=(p.nodes||[]).map(n=>`<tr><td>${n.pid}</td><td>${n.ppid}</td><td>${esc(n.name)}</td><td class="mono small">${esc(n.cmd||'')}</td><td>${esc(n.attack_id||'')}</td></tr>`).join('');
      $('#process').innerHTML=`<table><tr><th>PID</th><th>PPID</th><th>进程</th><th>命令</th><th>ATT&CK</th></tr>${rows}</table>`;
    } catch(e){ $('#process').textContent = e.message; }
  }
}
function drawGraph(d){
  const order=['campaign','source','session','service','persona_host','credential','file','decoy','upload','command','attack','finding'];
  const colors={campaign:'#bc8cff',source:'#f85149',session:'#58a6ff',service:'#3fb950',
    persona_host:'#d29922',credential:'#ff7b72',file:'#79c0ff',decoy:'#ffa657',upload:'#56d364',
    command:'#a5d6ff',attack:'#ff7b72',finding:'#e3b341'};
  const W=1100,H=580,colW=W/order.length;
  const nodes=(d.nodes||[]).slice(0,160);
  const byType={}; nodes.forEach(n=>{(byType[n.type]=byType[n.type]||[]).push(n)});
  const pos={};
  order.forEach((t,ci)=>{const arr=byType[t]||[]; arr.forEach((n,i)=>{
    pos[n.id]={x:Math.round(colW*ci+colW/2), y:Math.round(35+(H-70)*(i+1)/(arr.length+1))};
  })});
  let svg=`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="background:#0d1117;border:1px solid #30363d;border-radius:8px">`;
  (d.edges||[]).forEach(e=>{
    const a=pos[e.source], b=pos[e.target];
    if(a&&b){ svg+=`<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#30363d" stroke-width="1"/>`; }
  });
  nodes.forEach(n=>{
    const p=pos[n.id]; if(!p) return;
    const c=colors[n.type]||'#8b949e';
    svg+=`<circle cx="${p.x}" cy="${p.y}" r="5" fill="${c}"/>`;
    svg+=`<text x="${p.x+7}" y="${p.y+4}" fill="#c9d1d9" font-size="9" font-family="sans-serif">${esc(String(n.label).slice(0,26))}</text>`;
  });
  order.forEach((t,ci)=>{
    if((byType[t]||[]).length){ svg+=`<text x="${colW*ci+colW/2}" y="16" fill="#8b949e" font-size="10" text-anchor="middle">${esc(t)}</text>`; }
  });
  svg+='</svg>';
  $('#graph-svg').innerHTML=svg;
}

async function loadSamples(){
  const d=await api('/api/uploads');
  $('#samples').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>文件名</th><th>类型</th><th>Magic</th>
    <th>风险</th><th>熵</th><th>密码本条目</th><th>SHA-256</th></tr>` +
    d.uploads.map(u=>{const a=u.analysis||{}; const wl=a.wordlist||{};
      return `<tr><td class="mono">${fmt(u.created)}</td><td class="mono">${esc(u.source_ip)}</td>
        <td>${esc(u.filename)}</td><td>${esc(a.kind||'')}</td><td>${esc(a.magic||'')}</td>
        <td><span class="tag ${a.risk_level==='critical'||a.risk_level==='high'?'red':''}">${esc(a.risk_level||'')}</span></td>
        <td>${esc(a.entropy??'')}</td><td>${esc(wl.entries??'')}</td>
        <td class="mono small">${esc((u.sha256||'').slice(0,24))}</td></tr>`}).join('') + '</table>';
}

async function loadPersonas(){
  const d=await api('/api/personas');
  $('#personas').innerHTML=d.personas.map(p=>{
    const topo=p.topology||{}; const users=(p.users||[]).map(u=>esc(u.name)).join(', ');
    return `<div class="panel" style="margin-bottom:12px"><h2>${esc(p.id)} · ${esc(p.hostname)}
      <span class="sub">${esc(p.env_type)}</span></h2>
      <div class="small">${kv({os:p.os,domain:p.domain,network:p.network,users,files:p.files,decoys:p.decoys,
        vlans:(topo.vlans||[]).length,hosts:(topo.arp||[]).length,routes:(topo.routes||[]).length,
        firewall:(topo.firewall||[]).length})}</div>
      <details style="margin-top:8px"><summary class="muted">主机 / 服务 / 拓扑</summary>
      <pre>${esc(JSON.stringify({hosts:p.hosts,services:p.services,topology:topo},null,1).slice(0,4000))}</pre></details></div>`;
  }).join('');
}

async function loadSimulators(){
  const d=await api('/api/simulators');
  $('#simulators').innerHTML = `<table><tr><th>服务</th><th>端口</th><th>协议</th><th>评级</th>
    <th>24h 事件</th><th>状态</th><th>说明</th></tr>` +
    d.simulators.map(s=>`<tr><td><b>${esc(s.name)}</b><div class="muted small">${esc(s.service)}</div></td>
      <td class="mono small">${esc((s.ports||[]).join(', '))}</td><td class="small">${esc((s.protocols||[]).join(', '))}</td>
      <td><span class="tag ${s.rating==='S3'?'green':s.rating==='S2'?'blue':''}">${esc(s.rating)}</span></td>
      <td>${s.events_24h}</td><td>${esc(s.health)}</td><td class="small">${esc(s.description)}</td></tr>`).join('') + '</table>';
}

async function loadMonitor(){
  const d=await api('/api/monitor');
  const link=$('#grafana-link'); if(link && d.grafana_url){ link.href=d.grafana_url; link.textContent='Grafana 仪表盘'; }
  const up=(d.targets||[]).filter(t=>t.health==='up').length;
  const down=(d.targets||[]).filter(t=>t.health!=='up').length;
  $('#monitor').innerHTML = `<div class="cards">
      <div class="card"><div class="label">抓取目标 UP</div><div class="value green">${up}</div></div>
      <div class="card"><div class="label">抓取目标 DOWN</div><div class="value ${down?'red':''}">${down}</div></div>
      <div class="card"><div class="label">活动告警</div><div class="value ${(d.alerts||[]).length?'red':''}">${(d.alerts||[]).length}</div></div>
    </div>
    <h2>Prometheus Targets</h2><table><tr><th>Job</th><th>URL</th><th>状态</th><th>错误</th></tr>` +
    (d.targets||[]).map(t=>`<tr><td>${esc(t.job)}</td><td class="mono small">${esc(t.url)}</td>
      <td><span class="tag ${t.health==='up'?'green':'red'}">${esc(t.health)}</span></td>
      <td class="small">${esc(t.error||'')}</td></tr>`).join('') + `</table>
    <h2>Alerts</h2><table><tr><th>告警</th><th>状态</th><th>级别</th><th>摘要</th></tr>` +
    ((d.alerts||[]).length ? d.alerts.map(a=>`<tr><td>${esc(a.name)}</td><td>${esc(a.state)}</td>
      <td>${esc(a.severity||'')}</td><td>${esc(a.summary||'')}</td></tr>`).join('') : '<tr><td colspan=4>无活动告警</td></tr>') +
    `</table><p class="muted small">${esc(d.error||'')}</p>`;
  try {
    const r=await api('/api/routing');
    $('#routing').innerHTML = `<p class="muted small">TTL=${esc(r.ttl)}s · 当前映射 ${r.routes.length} · 最近识别 ${r.detections.length}</p>` +
      `<table><tr><th>端口</th><th>协议</th><th>来源</th><th>置信度</th><th>命中</th><th>过期</th></tr>` +
      (r.routes.length ? r.routes.map(x=>`<tr><td>${x.port}</td><td><span class="tag purple">${esc(x.service)}</span></td>
        <td>${esc(x.source)}</td><td>${esc(x.confidence)}</td><td>${x.hits}</td>
        <td class="mono small">${fmt(x.expires_at)}</td></tr>`).join('') : '<tr><td colspan=6>暂无</td></tr>') +
      `</table><h2>最近协议识别</h2><table><tr><th>时间</th><th>来源 IP</th><th>端口</th><th>协议</th>
        <th>方式</th><th>provider</th><th>置信度</th></tr>` +
      ((r.detections||[]).length ? r.detections.slice(0,30).map(x=>`<tr><td class="mono">${fmt(x.ts)}</td>
        <td class="mono">${esc(x.source_ip)}</td><td>${x.dest_port}</td><td>${esc(x.service)}</td>
        <td>${esc(x.source)}</td><td>${esc(x.provider||'')}</td><td>${esc(x.confidence)}</td></tr>`).join('')
        : '<tr><td colspan=7>暂无</td></tr>') + '</table>';
  } catch(e) { $('#routing').textContent = e.message; }
}

async function loadPorts(){
  const q=$('#port-search').value.trim();
  try {
    const d=await api('/api/ports?q='+encodeURIComponent(q)+'&limit=120');
    const s=d.summary||{};
    $('#port-summary').textContent=`已编目 ${s.ports_with_catalog} 个端口 · 有服务名 ${s.ports_assigned} · 有默认软件 ${s.ports_with_software} · 动态/私有端口 49152-65535 无标准服务`;
    const hot=d.hot||[];
    $('#hotports').innerHTML=`<h2>热门请求端口与后端（24h）</h2>`+
      (hot.length?`<table><tr><th>端口</th><th>请求数</th><th>来源 IP</th><th>实际协议</th>
        <th>目录服务</th><th>默认软件</th><th>后端</th><th>常驻</th></tr>`+
        hot.map(x=>`<tr><td class="mono">${x.port}</td><td>${x.hits}</td><td>${x.ips}</td>
          <td><span class="tag purple">${esc(x.observed_service||'')}</span></td>
          <td>${esc(x.service||'')}</td><td>${esc(x.software||'')}</td>
          <td>${esc(x.backend||'simulated')}</td><td>${x.pinned?'<span class="tag green">是</span>':'否'}</td></tr>`).join('')+'</table>'
        :'<div class="empty">暂无请求记录</div>');
    const rows=d.results||[];
    $('#port-results').innerHTML=rows.length?`<table><tr><th>端口</th><th>已分配</th><th>IANA 区间</th>
      <th>服务</th><th>默认开源软件</th><th>说明</th><th>协议/频率</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${x.port}</td><td>${x.assigned?'<span class="tag green">是</span>':'<span class="tag">否</span>'}</td>
        <td>${esc(x.category)}</td><td>${esc(x.service)}</td><td>${esc(x.software||'—')}</td><td class="small">${esc(x.note||'')}</td>
        <td class="mono small">${(x.protocols||[]).slice(0,3).map(p=>esc(p.protocol)+' '+esc(p.service)+' '+esc(p.frequency)).join('<br>')}</td></tr>`).join('')+'</table>'
      :'<div class="empty">无匹配端口</div>';
  } catch(e) { $('#port-results').textContent=e.message; }
}

async function loadSoftware(){
  const q=$('#soft-search').value.trim();
  const verified=$('#soft-verified').checked?'1':'0';
  try {
    const d=await api('/api/software?q='+encodeURIComponent(q)+'&limit=200&verified='+verified);
    const s=d.summary||{};
    $('#soft-summary').textContent=`共 ${s.total} 个开源项目 · 已验证镜像 ${s.verified_images} · 分类 ${Object.entries(s.categories||{}).map(([k,v])=>k+':'+v).join(' ') }`;
    const rows=d.results||[];
    $('#soft-results').innerHTML=rows.length?`<table><tr><th>名称</th><th>分类</th><th>默认端口</th>
      <th>镜像</th><th>内存</th><th>认证/采集</th><th>说明</th><th>操作</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${esc(x.name)}</td><td>${esc(x.category)}</td>
        <td class="mono small">${(x.ports||[]).map(p=>esc(p.port)+'/'+esc(p.proto)).join(', ')}</td>
        <td class="mono small">${esc(x.image||'—')} ${x.image_exists?'<span class="tag green">已验证</span>':'<span class="tag">未验证</span>'}</td>
        <td>${esc(x.memory||'')}</td><td>${esc(x.auth_capture||'')}</td>
        <td class="small">${esc((x.notes||'').slice(0,220))}</td>
        <td>${x.image_exists?`<button class="btn" data-key="${esc(x.name)}" onclick="deploySoftware(this.dataset.key)">部署</button>`:''}</td></tr>`).join('')+'</table>'
      :'<div class="empty">无匹配软件</div>';
  } catch(e) { $('#soft-results').textContent=e.message; }
}

async function deploySoftware(name){
  if(!confirm('按需启动 '+name+' 真实容器？将拉取镜像并占用端口/内存。')) return;
  try {
    const d=await api('/api/software/deploy',{method:'POST',body:JSON.stringify({name:name})});
    if(d.ok){ alert('已启动 '+name+'\\n服务键: '+d.service+'\\n端口: '+d.port+'\\n容器: '+d.container); loadSoftware(); }
    else alert('部署失败: '+(d.error||'unknown'));
  } catch(e){ alert('部署失败: '+e.message); }
}

async function loadUndeployed(){
  try {
    const d=await api('/api/undeployed?limit=1000');
    const s=d.summary||{};
    $('#undeployed-summary').textContent=`已分配端口 ${s.assigned_ports} · 已覆盖 ${s.covered_ports} · 未部署 ${s.undeployed_ports} · 有候选项目 ${s.with_candidate_projects}`;
    const rows=d.items||[];
    $('#undeployed-results').innerHTML=rows.length?`<table><tr><th>端口</th><th>目录服务</th><th>默认软件</th>
      <th>候选开源项目 / 镜像</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${x.port}</td><td>${esc(x.service)}</td><td>${esc(x.software||'—')}</td>
        <td class="small">${(x.candidates||[]).length ? x.candidates.map(c=>`<div><b>${esc(c.name)}</b>
          <span class="mono">${esc(c.image||'')}</span> ${c.image_exists?'<span class="tag green">已验证</span>':'<span class="tag">未验证</span>'}
          ${esc(c.memory||'')} ${esc(c.auth_capture||'')}</div>`).join('') : '<span class="muted">目录中暂无项目，需补充</span>'}
        </td></tr>`).join('')+'</table>'
      :'<div class="empty">没有未部署的已分配端口</div>';
  } catch(e) { $('#undeployed-results').textContent=e.message; }
}

function backendTag(kind){
  if(kind==='lab') return '<span class="tag yellow">! 漏洞实验室</span>';
  return kind==='lumen' ? '<span class="tag">Lumen</span>' : '';
}
let backendRows=[];
function filterBackends(){
  const query=$('#backend-search').value.trim().toLowerCase(), filter=$('#backend-filter').value;
  const rows=backendRows.filter(s=>{
    if(!`${s.service} ${s.image} ${(s.ports||[]).join(" ")}`.toLowerCase().includes(query)) return false;
    if(filter==='running') return s.running;
    if(filter==='disabled') return s.enabled===false;
    if(filter==='cooldown') return s.retry_in>0;
    if(filter==='stopped') return s.enabled!==false&&!s.running;
    if(filter==='pinned') return s.pinned;
    return filter==='all'||s.kind===filter;
  });
  $('#backend-count').textContent=`显示 ${rows.length} / ${backendRows.length}`;
  $('#backends').innerHTML=rows.length ? `<table aria-label="动态后端"><thead><tr>
    <th>服务</th><th>状态</th><th>常驻</th><th>入口端口</th><th>连接数</th><th>回收（秒）</th><th>镜像</th><th>内部端点</th><th>容器端口</th><th>最近使用（本地）</th></tr></thead><tbody>`+
    rows.map(s=>`<tr><td><span class="mono">${esc(s.service)}</span> ${backendTag(s.kind)}</td>
      <td class="state ${s.running?'up':''}">${s.enabled===false?'已禁用':s.retry_in?'冷却 '+esc(s.retry_in)+'s':s.running?'运行中':'未运行'}</td><td>${s.pinned?'是':'否'}</td>
      <td>${esc((s.ports||[]).join(', ')||'按协议')}</td><td>${esc(s.connections??0)}</td><td>${esc(s.ttl??'—')}</td>
      <td class="mono">${esc(s.image||'—')}</td><td class="mono">${esc(s.endpoint||'—')}</td>
      <td class="mono">${esc(s.container_port??'—')}</td><td><time>${s.last_used?esc(fmt(s.last_used)):'—'}</time></td></tr>`
    ).join('')+'</tbody></table>' : `<div class="empty">${backendRows.length?'无匹配后端':'未配置动态后端'}</div>`;
}
function renderBackends(d){
  backendRows=d.services;
  const group=kind=>{
    const rows=backendRows.filter(s=>s.kind===kind);
    return rows.length?`${rows.filter(s=>s.running).length}/${rows.length} 运行`:'未登记';
  };
  $('#backend-summary').textContent=(d.enabled?'':'管理器已禁用 · ')+
    `运行 ${d.running}/${backendRows.length} · 常驻 ${d.pinned} · 漏洞实验室 ${group('lab')} · Lumen ${group('lumen')}`+
    ` · 累计启动 ${d.starts_total} / 停止 ${d.stops_total} / 错误 ${d.errors_total}`;
  filterBackends();
}
function renderContainers(d){
  const host=d.host||'';
  const links=new Map([['hp-gitea','http://'+host+':65532/'],['hp-grafana','http://'+host+':65533/']]);
  const count=kind=>d.containers.filter(c=>c.kind===kind).length;
  $('#container-summary').textContent=`运行 ${d.containers.length} · 漏洞实验室 ${count('lab')} · Lumen ${count('lumen')}`;
  $('#real').innerHTML=d.containers.length ? `<table aria-label="运行中的容器"><thead><tr><th>容器</th><th>镜像</th>
    <th>状态</th><th>端口</th></tr></thead><tbody>`+d.containers.map(c=>`<tr><td class="mono">${esc(c.name)} ${backendTag(c.kind)}
      ${host&&!c.kind&&links.has(c.name)?`<a href="${esc(links.get(c.name))}" target="_blank" rel="noopener noreferrer">打开</a>`:''}</td>
      <td class="mono">${esc(c.image)}</td><td>${esc(c.status)}</td><td class="mono">${esc(c.ports||'—')}</td></tr>`
    ).join('')+'</tbody></table>' : '<div class="empty">没有正在运行的容器</div>';
}
function renderAudit(d){
  $('#audit').innerHTML=d.actions.length ? '<table aria-label="操作审计"><thead><tr><th>时间</th><th>操作</th></tr></thead><tbody>'+
    d.actions.map(a=>`<tr><td><time>${esc(fmt(a.ts))}</time></td><td class="mono">${esc(a.action)}</td></tr>`).join('')+
    '</tbody></table>' : '<div class="empty">暂无操作记录</div>';
}
let realRequest=null;
function cancelReal(){
  if(!realRequest) return;
  realRequest.abort();
  realRequest=null;
  $('#real-refresh').disabled=false;
  $('#real-status').textContent='刷新已暂停';
}
async function loadReal(){
  if(currentTab!=='real'||document.hidden||realRequest) return;
  const request=realRequest=new AbortController();
  const timeout=setTimeout(()=>request.abort(),12000);
  $('#real-refresh').disabled=true;
  $('#real-status').textContent='正在读取状态…';
  async function loadPanel(id,label,render){
    const panel=$('#'+id), error=$('#'+id+'-error');
    try {
      const data=await api('/api/'+id,{signal:request.signal});
      if(realRequest!==request) return;
      render(data);
      panel.dataset.updated=new Date().toLocaleTimeString();
      error.textContent='';
      return true;
    } catch(e){
      if(realRequest!==request) return;
      const last=panel.dataset.updated;
      error.textContent=label+(request.signal.aborted?'读取超时':'读取失败（'+e.message+'）')+
        (last?`，下方保留 ${last} 的快照。`:'，请检查服务后重试。');
      return false;
    }
  }
  const results=await Promise.all([loadPanel('backends','后端管理器',renderBackends),
    loadPanel('real','Docker',renderContainers),loadPanel('audit','审计记录',renderAudit)]);
  clearTimeout(timeout);
  if(realRequest!==request) return;
  realRequest=null;
  $('#real-refresh').disabled=false;
  $('#real-status').textContent=(results.every(Boolean)?'已更新':'有数据未更新')+' · '+new Date().toLocaleTimeString();
}
$('#backend-search').oninput=filterBackends;
$('#backend-filter').onchange=filterBackends;
$('#real-refresh').onclick=loadReal;
document.addEventListener('visibilitychange',()=>{
  if(document.hidden) cancelReal();
  else if(currentTab==='real'&&$('#real-auto').checked) loadReal();
});

function renderAI(r){
  if(!r){ $('#ai').innerHTML='<div class="empty">暂无分析，点击生成</div>'; return; }
  const c=r.content||{};
  const tl=(c.timeline||[]).map(t=>`<li><span class="mono muted">${esc(t.time)}</span>
    <span class="tag">${esc(t.stage)}</span> ${esc(t.description)}
    <span class="muted small">${esc((t.evidence_ids||[]).join(', '))}</span></li>`).join('');
  const mt=(c.mitre||[]).map(m=>`<li><b>${esc(m.technique)}</b> (${esc(m.confidence)}) — ${esc(m.reason)}
    <span class="muted small">${esc((m.evidence_ids||[]).join(', '))}</span></li>`).join('');
  $('#ai').innerHTML=`<p class="muted small">provider=${esc(r.provider)} model=${esc(r.model)} 置信度=${esc(c.confidence)}</p>
    <p>${esc(c.summary)}</p><h2>攻击链</h2><ol>${(c.attack_chain||[]).map(x=>`<li>${esc(x)}</li>`).join('')}</ol>
    <h2>MITRE</h2><ul>${mt||'<li>无</li>'}</ul><h2>时间线</h2><ul>${tl||'<li>无</li>'}</ul>
    <h2>待验证</h2><ul>${(c.open_questions||[]).map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`;
}
async function loadAI(){
  let cid=$('#ai-campaign').value.trim();
  if(!cid){ try{const c=await api('/api/campaigns'); cid=(c.campaigns[0]||{}).campaign_id||'';}catch(e){} }
  if(!cid){ $('#ai').innerHTML='<div class="empty">暂无 campaign</div>'; }
  else {
    $('#ai-campaign').value=cid;
    const d=await api('/api/ai?campaign='+encodeURIComponent(cid));
    renderAI(d.report);
  }
  try {
    const l=await api('/api/llm?limit=100');
    const b64ascii = s => { try { return esc(atob(s||'').replace(/[^\x20-\x7e\r\n]/g,'.').slice(0,160)); } catch(e){ return ''; } };
    $('#llmunknown').innerHTML = `<p class="muted small">provider=${esc(l.stats.provider||'')} model=${esc(l.stats.model||'')} generated=${esc(l.stats.generated||0)} cache_hits=${esc(l.stats.cache_hits||0)} day_calls=${esc(l.stats.day_calls||0)} last_error=${esc(l.stats.last_error||'')}</p>` +
      `<table><tr><th>时间</th><th>来源</th><th>端口</th><th>协议猜测</th><th>provider</th><th>model</th><th>缓存</th><th>延迟</th><th>请求</th><th>响应</th></tr>` +
      (l.records||[]).map(r=>`<tr><td class="mono">${fmt(r.ts)}</td><td class="mono">${esc(r.source_ip)}</td>
        <td>${r.dest_port}</td><td><span class="tag purple">${esc(r.protocol_guess)}</span></td>
        <td>${esc(r.provider)}</td><td class="small">${esc(r.model)}</td><td>${r.cached?'yes':'no'}</td>
        <td>${r.latency_ms}ms</td><td class="mono small">${b64ascii(r.request_b64)}</td>
        <td class="mono small">${b64ascii(r.response_b64)}</td></tr>`).join('') + '</table>';
  } catch(e) { $('#llmunknown').textContent = e.message; }
}
async function genAI(){
  const cid=$('#ai-campaign').value.trim();
  if(!cid){ alert('请输入 campaign_id'); return; }
  const d=await api('/api/ai',{method:'POST',body:JSON.stringify({campaign:cid,force:true})});
  renderAI(d);
}

async function loadIntegrity(){
  const d=await api('/api/integrity');
  const c=d.event_chain||{};
  let html=`<p>事件哈希链: <span class="tag ${c.valid?'green':'red'}">${c.valid?'VALID':'INVALID'}</span>
    ${c.truncated?'仅检查最新记录，共':'检查 '}${c.checked} 条，最后哈希 <code>${esc((c.last_hash||'').slice(0,24))}…</code></p>
    <p class="muted small">文件: ${esc((c.files||[]).join(', '))}</p>`;
  const rp=await api('/api/reports');
  html+=`<h2>证据包签名校验</h2><table><tr><th>文件</th><th>时间</th><th>操作</th></tr>`+
    rp.reports.map(r=>`<tr><td class="mono">${esc(r.name)}</td><td class="mono">${fmt(r.mtime)}</td>
      <td><button class="btn" data-key="${esc(r.name)}" onclick="verifyRep(this.dataset.key)">验证 Ed25519</button></td></tr>`).join('')+'</table>';
  $('#integrity').innerHTML=html;
}
async function verifyRep(name){
  const d=await api('/api/integrity?name='+encodeURIComponent(name));
  alert(d.report && d.report.valid ? '签名有效 (Ed25519)' : '验证失败: '+JSON.stringify(d.report));
}

let backendConfig;
function backendStatus(d){
  return (d.enabled?'':'管理器已关闭 · ')+(d.pending?'已保存，等待重启 hp-core':'已与运行配置同步');
}
async function loadBackendPolicy(){
  const status=$('#dyn-status'), save=$('#dyn-save');
  save.disabled=true;
  status.textContent='正在读取后端策略…';
  try {
    const d=await api('/api/backends/policy');
    $('#dyn-profiles').innerHTML='<table><thead><tr><th>启用</th><th>镜像</th><th>入口端口</th><th>空闲回收（秒）</th></tr></thead><tbody>'+
      Object.entries(d.config.profiles).map(([name,item])=>`<tr>
        <td><label><input type="checkbox" id="dyn-on-${name}" ${item.enabled?'checked':''}> ${esc(name)}</label></td>
        <td class="mono">${esc(d.images[name])}</td>
        <td><input required aria-label="${name} 端口" id="dyn-ports-${name}" value="${esc(item.ports.join(', '))}"></td>
        <td><input required aria-label="${name} 空闲回收" type="number" id="dyn-ttl-${name}" min="60" max="604800" value="${item.ttl}" style="width:100px"></td></tr>`
      ).join('')+'</tbody></table>';
    $('#dyn-tuning').innerHTML=Object.entries(d.fields).map(([key,[,lo,hi,label]])=>
      `<label class="small">${esc(label)} <input required type="number" min="${lo}" max="${hi}" id="dyn-${key}" value="${d.config[key]}" style="width:96px"></label>`).join('');
    backendConfig=d;
    status.textContent=backendStatus(d);
    save.disabled=false;
  } catch(e) { status.textContent='读取失败 · '+e.message; }
}
async function saveBackendPolicy(event){
  event.preventDefault();
  const status=$('#dyn-status'), save=$('#dyn-save'), d=backendConfig;
  if(!d||save.disabled) return;
  save.disabled=true;
  try {
    const config={profiles:{}};
    for(const key of Object.keys(d.fields)) config[key]=Number($('#dyn-'+key).value);
    for(const name of Object.keys(d.config.profiles)){
      const ports=$('#dyn-ports-'+name).value.split(/[,，]/).map(p=>p.trim());
      if(ports.some(p=>!/^\d{1,5}$/.test(p))) throw new Error(name+' 端口格式错误');
      config.profiles[name]={enabled:$('#dyn-on-'+name).checked, ports:ports.map(Number),
                             ttl:Number($('#dyn-ttl-'+name).value)};
    }
    const response=await fetch('/api/backends/policy',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({config,revision:d.revision})});
    const data=await response.json();
    if(!response.ok) throw new Error(data.error||'HTTP '+response.status);
    backendConfig=data;
    status.textContent=backendStatus(data);
  } catch(e) { status.textContent='保存失败 · '+e.message; }
  finally { save.disabled=false; }
}

async function loadSettings(){
  loadBackendPolicy();
  try {
    const d=await api('/api/llm/config');
    $('#llm-base').value=d.base_url||'';
    $('#llm-model').value=d.model||'';
    $('#llm-json').checked=!!d.json_mode;
    $('#llm-server-first').checked=!!d.allow_server_first;
    $('#llm-auth').value=(d.auth_header||'Authorization');
    $('#llm-key').value='';
    $('#llm-key').placeholder=d.configured ? 'API Key 已配置（留空保持不变）' : '请输入 API Key';
    $('#llm-config-status').innerHTML=`provider=<b>${esc(d.provider)}</b> · configured=<b>${d.configured}</b> · model=<b>${esc(d.model)}</b> · env=<code>${esc(d.env_file||'')}</code>`;
  } catch(e) { $('#llm-config-status').textContent=e.message; }
  try {
    const a=await api('/api/auth/policy');
    $('#auth-prob').value=Math.round((a.success_probability||0)*100);
    $('#auth-honeytoken').checked=!!a.honeytoken_always_succeeds;
    $('#auth-single-password').checked=a.single_password_per_ip_service!==false;
    $('#auth-per-service').value=Object.keys(a.per_service||{}).length ? JSON.stringify(a.per_service) : '';
    $('#auth-status').textContent=`当前成功率 ${Math.round((a.success_probability||0)*100)}% · 诱饵凭据始终成功=${!!a.honeytoken_always_succeeds} · 单密码锁定=${a.single_password_per_ip_service!==false}`;
  } catch(e) { $('#auth-status').textContent=e.message; }
}
async function saveAuthPolicy(){
  let per={};
  const raw=$('#auth-per-service').value.trim();
  if(raw){
    try { per=JSON.parse(raw); } catch(e) { alert('按服务覆盖必须是合法 JSON'); return; }
    if(Object.values(per).some(v=>typeof v!=='number'||v<0||v>1)){ alert('服务成功率必须在 0~1 之间'); return; }
  }
  const prob=Math.max(0,Math.min(100,Number($('#auth-prob').value||0)))/100;
  try {
    const d=await api('/api/auth/policy',{method:'POST',body:JSON.stringify({
      success_probability:prob, honeytoken_always_succeeds:$('#auth-honeytoken').checked,
      single_password_per_ip_service:$('#auth-single-password').checked,
      per_service:per})});
    $('#auth-status').textContent=`已保存 · 成功率 ${Math.round((d.success_probability||0)*100)}%`;
  } catch(e) { $('#auth-status').innerHTML=`<span style="color:var(--red)">保存失败：${esc(e.message)}</span>`; }
}
async function fetchLLMModels(){
  const base=$('#llm-base').value.trim();
  const key=$('#llm-key').value.trim();
  $('#llm-config-status').textContent='正在获取模型列表…';
  try {
    const d=await api('/api/llm/models',{method:'POST',body:JSON.stringify({base_url:base,api_key:key||null})});
    $('#llm-models').innerHTML=(d.models||[]).map(m=>`<option value="${esc(m)}"></option>`).join('');
    if(!$('#llm-model').value && d.models && d.models.length) $('#llm-model').value=d.models[0];
    $('#llm-config-status').textContent=`获取到 ${d.count} 个模型，可在输入框选择或手动填写`;
  } catch(e) {
    $('#llm-config-status').innerHTML=`<span style="color:var(--red)">获取失败：${esc(e.message)}</span>（可手动填写模型名）`;
  }
}
async function saveLLMConfig(){
  const body={
    base_url:$('#llm-base').value.trim(),
    api_key:$('#llm-key').value.trim()||null,
    model:$('#llm-model').value.trim(),
    json_mode:$('#llm-json').checked,
    auth_header:$('#llm-auth').value,
    allow_server_first:$('#llm-server-first').checked,
  };
  if(!body.base_url || !body.model){ alert('Base URL 与模型不能为空'); return; }
  try {
    const d=await api('/api/llm/config',{method:'POST',body:JSON.stringify(body)});
    $('#llm-key').value='';
    $('#llm-config-status').innerHTML=`已保存 · provider=<b>${esc(d.provider)}</b> · configured=<b>${d.configured}</b> · model=<b>${esc(d.model)}</b>`;
    loadAI();
  } catch(e) {
    $('#llm-config-status').innerHTML=`<span style="color:var(--red)">保存失败：${esc(e.message)}</span>`;
  }
}

setTab('overview');
setInterval(()=>{
  if(document.hidden) return;
  if(currentTab==='overview') loadOverview();
  else if(currentTab==='real'&&$('#real-auto').checked) loadReal();
},15000);
</script></body></html>"""


def verify_chain(paths, max_files: int = 2, max_lines: int = 20000) -> dict:
    files = heapq.nlargest(max_files, Path(paths.events).glob("events-*.jsonl"))
    lines = deque()
    remaining = 8*1024*1024
    truncated = False
    valid = True
    # Read only the latest complete rows. Never read a whole daily journal.
    for f in files:
        if not remaining or len(lines) >= max_lines:
            truncated = True
            break
        try:
            with f.open("rb") as fh:
                start = max(0, fh.seek(0, 2)-remaining)
                fh.seek(start)
                chunk = fh.read(remaining)
            remaining -= len(chunk)
            if start:
                truncated = True
                chunk = chunk.partition(b"\n")[2]
            for raw in reversed(chunk.splitlines()):
                if len(lines) >= max_lines:
                    truncated = True
                    break
                if raw.strip():
                    lines.appendleft(raw)
        except OSError:
            valid = False
    if not lines:
        valid = False
    count = 0
    last_hash = ""
    expected_prev = None
    errors = []
    for line in lines:
        try:
            obj = json.loads(line)
            evt = obj["event"]
            body = {k: v for k, v in evt.items() if k != "evidence_hash"}
            digest = hashlib.sha256((obj["prev_hash"] + canonical(body).decode()).encode()).hexdigest()
            if expected_prev is not None and obj["prev_hash"] != expected_prev:
                valid = False
                errors.append("chain_break")
            if digest != obj["hash"] or digest != evt.get("evidence_hash"):
                valid = False
                errors.append("hash_mismatch")
            expected_prev = obj["hash"]
            last_hash = obj["hash"]
            count += 1
        except Exception as exc:
            valid = False
            errors.append(str(exc)[:80])
    return {"valid": valid, "checked": count, "last_hash": last_hash,
            "files": [f.name for f in reversed(files)], "errors": errors[:5], "truncated": truncated}


def verify_report(paths, name: str) -> dict:
    f = Path(paths.reports) / name
    if (not re.fullmatch(r"evidence-[a-zA-Z0-9._-]{1,200}\.zip", name)
            or f.is_symlink() or not f.is_file()):
        return {"valid": False, "error": "not found"}
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        # Trust only the local public key, never a key supplied by the archive.
        pub = (Path(paths.keys)/"sign_ed25519.pub.pem").read_bytes()
        key = serialization.load_pem_public_key(pub)
        if not isinstance(key, Ed25519PublicKey) or f.stat().st_size > 128*1024*1024:
            raise ValueError()
        with zipfile.ZipFile(f) as z:
            names = set(z.namelist())
            if (len(names) != len(z.infolist()) or len(names) > 8192
                    or sum(i.file_size for i in z.infolist()) > 128*1024*1024
                    or z.getinfo("manifest.json").file_size > 2*1024*1024
                    or z.getinfo("manifest.sig").file_size != 64
                    or z.getinfo("public_key.pem").file_size != len(pub)
                    or z.read("public_key.pem") != pub):
                raise ValueError()
            data = json.loads(z.read("manifest.json"))
            key.verify(z.read("manifest.sig"), json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
            if not isinstance(data, dict) or set(data) != names - {
                    "manifest.json", "manifest.sig", "public_key.pem", "signature.json"}:
                raise ValueError()
            for entry, expected in data.items():
                digest = hashlib.sha256()
                with z.open(entry) as src:
                    for block in iter(lambda: src.read(65536), b""):
                        digest.update(block)
                if digest.hexdigest() != expected:
                    raise ValueError()
        return {"valid": True, "entries": len(data), "signature": "Ed25519"}
    except Exception:
        return {"valid": False, "error": "signature, contents or size check failed"}


def _backend_kind(name: str, image: str) -> str:
    """Display labels for both manager service keys and standalone containers."""
    key = name.lower().removeprefix("hp-dyn-").removeprefix("hp-")
    from .labpolicy import lab_image
    if key.startswith("lab-") or lab_image(image):
        return "lab"
    repository = image.rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0]
    if key == "lumen" or repository == "hp-lumen":
        return "lumen"
    return ""


def _backend_snapshot(manager) -> dict:
    # stats() normally includes status() under the same manager lock. Do not
    # serialize definitions or pass through newly added, potentially private fields.
    stats = manager.stats()
    rows = stats["services"] if "services" in stats else manager.status()
    services = []
    for row in rows:
        item = {key: row.get(key) for key in (
            "service", "image", "running", "pinned", "endpoint", "last_used", "container_port",
            "enabled", "connections", "ports", "ttl", "retry_in")}
        item["kind"] = _backend_kind(item["service"], item["image"] or "")
        services.append(item)
    return {
        "enabled": manager.enabled,
        "services": services,
        "running": sum(bool(s["running"]) for s in services),
        "pinned": sum(bool(s["pinned"]) for s in services),
        **{key: stats.get(key, 0) for key in ("starts_total", "stops_total", "errors_total")},
    }


class WebConsole:
    def __init__(self, core):
        self.core = core
        self.host = core.settings["web"].get("host", "127.0.0.1")
        self.port = int(core.settings["web"].get("port", 8787))
        self.token = core.settings.web_token
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self):
        handler = make_handler(self.core, self.token)
        try:
            self.httpd = ThreadingHTTPServer((self.host, self.port), handler,
                on_busy=lambda: note(self.core, "console_busy", "tcp", self.port))
            self.httpd.daemon_threads = True
            self.thread = threading.Thread(target=self.httpd.serve_forever, name="hp-web", daemon=True)
            self.thread.start()
            log.info("web console on http://%s:%d", self.host, self.port)
        except OSError as exc:
            log.warning("web console failed: %s", exc)
            self.httpd = None

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()


def make_handler(core, token):
    reader = core.reader
    sessions: dict[str, float] = {}
    failures = {}
    auth_lock = threading.Lock()
    heavy_job = threading.Lock()
    cookie_lifetime = 8 * 3600
    secure = "; Secure" if getattr(core, "settings", {}).get("web", {}).get("secure_cookie") else ""

    class RequestError(ValueError):
        def __init__(self, status):
            self.status = status

    event_preview = """SELECT rowid AS cursor,event_id,ts,ts_iso,session_id,campaign_id,
        source_ip,source_port,dest_port,protocol,service_id,persona_id,event_type,phase,origin,
        confidence,seq,parent_event_id,evidence_hash,context_json,substr(data,1,4096) AS data,
        length(data)>4096 AS truncated FROM events"""

    class Handler(BaseHTTPRequestHandler):
        server_version = "hp-console/1.0"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # ---- plumbing ----------------------------------------------------
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                             "style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode(), "application/json")

        def _session(self):
            with auth_lock:
                t = time.monotonic()
                for part in self.headers.get("Cookie", "").split(";"):
                    name, _, key = part.strip().partition("=")
                    if name == "hp_session" and sessions.get(key, 0) > t:
                        return key
            return None

        def _verify(self, supplied):
            if not token:
                return False
            with auth_lock:
                t = time.monotonic()
                peer = self.client_address[0]
                if peer not in failures:
                    if len(failures) >= 256:
                        failures.pop(next(iter(failures)))
                    failures[peer] = deque(maxlen=30)
                recent = failures[peer]
                while recent and recent[0] <= t-60:
                    recent.popleft()
                if len(recent) >= recent.maxlen:
                    raise RequestError(429)
                if supplied and ct_equal(supplied, token):
                    return True
                recent.append(t)
                return False

        def _login(self, supplied):
            if not self._verify(supplied):
                note(core, "console_auth", "tcp", self.server.server_port)
                self._send(401, LOGIN_HTML.replace("__ERROR__", '<div class="err">Token 无效</div>').encode(),
                           "text/html; charset=utf-8")
                return
            sid = secrets.token_urlsafe(32)
            with auth_lock:
                if len(sessions) >= 128:
                    sessions.pop(next(iter(sessions)))
                sessions[sid] = time.monotonic() + cookie_lifetime
            self._send(302, b"", "text/html", {"Location": "/", "Set-Cookie":
                       f"hp_session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={cookie_lifetime}{secure}"})

        def _body(self, size):
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise RequestError(400)
            return raw.decode("utf-8")

        def _dispatch(self, post):
            self.close_connection = True
            if len(self.path) > 8192:
                raise RequestError(414)
            u = urlparse(self.path)
            if u.scheme or u.netloc or len(self.headers.get_all("Host", [])) != 1:
                raise RequestError(400)
            q = parse_qs(u.query, max_num_fields=64)
            lengths = self.headers.get_all("Content-Length", [])
            if ("Transfer-Encoding" in self.headers or len(lengths)>1 or
                    lengths and not re.fullmatch(r"[0-9]{1,10}", lengths[0])):
                raise RequestError(400)
            n = int(lengths[0]) if lengths else 0
            if n > (4096 if u.path == "/login" else 1_000_000):
                raise RequestError(413)
            if post:
                origin = self.headers.get("Origin")
                host = self.headers["Host"]
                if (self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")
                        or origin is not None and origin not in ("http://"+host, "https://"+host)):
                    raise RequestError(403)
                if u.path == "/login":
                    fields = parse_qs(self._body(n), max_num_fields=8)
                    return self._login(fields.get("token", [""])[0])
            elif n:
                raise RequestError(400)
            elif u.path == "/" and q.get("token"):
                if not getattr(core, "settings", {}).get("web", {}).get("allow_query_login", False):
                    raise RequestError(403)
                return self._login(q["token"][0])

            sid = self._session()
            auth = self.headers.get("Authorization", "")
            hdr = self.headers.get("X-Token") or (auth[7:] if auth.startswith("Bearer ") else "")
            authed = sid or (hdr and self._verify(hdr.strip()))
            if not post and u.path == "/":
                page = APP_HTML if authed else LOGIN_HTML.replace("__ERROR__", "")
                return self._send(200, page.encode(), "text/html; charset=utf-8")
            if not authed:
                note(core, "console_auth", "tcp", self.server.server_port)
                return self._json(401, {"ok": False, "error": "unauthorized"})
            if "limit" in q and not 1 <= int(q["limit"][0]) <= 3000:
                raise RequestError(400)
            if not post:
                if u.path in ("/api/integrity", "/api/graph", "/api/diff", "/api/minecraft"):
                    return self._exclusive(self._api_get, u.path, q)
                return self._api_get(u.path, q)
            if (n or sid) and self.headers.get_content_type() != "application/json":
                raise RequestError(415)
            body = json.loads(self._body(n)) if n else {}
            if not isinstance(body, dict):
                raise RequestError(400)
            if u.path == "/api/logout":
                with auth_lock:
                    sessions.pop(sid, None)
                return self._send(200, b'{"ok":true}', "application/json", {"Set-Cookie":
                                  f"hp_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"})
            if u.path in ("/api/report", "/api/analyze", "/api/ai"):
                if busy(core):
                    raise RequestError(503)
                return self._exclusive(self._api_post, u.path, body, q)
            self._api_post(u.path, body, q)

        def _exclusive(self, action, *args):
            if not heavy_job.acquire(blocking=False):
                raise RequestError(503)
            try:
                return action(*args)
            finally:
                heavy_job.release()

        def do_GET(self):
            try:
                self._dispatch(self.command == "POST")
            except RequestError as exc:
                reason = {403: "console_forbidden", 429: "console_rate", 503: "console_busy"}
                note(core, reason.get(exc.status, "console_invalid"), "tcp", self.server.server_port)
                self._json(exc.status, {"ok": False, "error": "request rejected"})
            except (ValueError, RecursionError, OverflowError):
                note(core, "console_invalid", "tcp", self.server.server_port)
                self._json(400, {"ok": False, "error": "invalid request"})
            except ReadBudgetExceeded:
                note(core, "console_busy", "tcp", self.server.server_port)
                self._json(413, {"ok": False, "error": "结果过大，请缩小查询范围"})
            except sqlite3.OperationalError:
                self._json(503, {"ok": False, "error": "query unavailable"})
            except (ConnectionError, TimeoutError):
                return
            except Exception:
                log.exception("console request failed")
                self._json(500, {"ok": False, "error": "request failed"})

        do_POST = do_GET

        # ---- API ---------------------------------------------------------
        def _api_get(self, path: str, q: dict):
            if path == "/api/guards":
                guards = getattr(getattr(core, "bus", None), "guards", None)
                if guards is None:
                    return self._json(503, {"error": "guard log unavailable"})
                self._json(200, guards.snapshot())
            elif path == "/api/overview":
                ov = reader.overview()
                ov["host"] = self._hostname()
                ov["persona_count"] = len(core.personas)
                self._json(200, ov)
            elif path == "/api/series":
                hours = int(q.get("hours", ["24"])[0])
                self._json(200, {"series": reader.series(max(1, min(hours, 24 * 7)))})
            elif path == "/api/sessions":
                limit = min(int(q.get("limit", ["200"])[0]), 1000)
                ip = q.get("ip", [""])[0]
                if ip:
                    rows = reader.q("SELECT * FROM sessions WHERE source_ip=? ORDER BY started DESC LIMIT ?",
                                    (ip, limit))
                else:
                    rows = reader.q("SELECT * FROM sessions ORDER BY started DESC LIMIT ?", (limit,))
                self._json(200, {"sessions": rows})
            elif path == "/api/session":
                sid = q.get("id", [""])[0]
                s = reader.one("SELECT * FROM sessions WHERE session_id=?", (sid,))
                after = q.get("after", ["0"])[0]
                if not after.isascii() or not after.isdigit() or len(after) > 18:
                    self._json(400, {"error": "invalid cursor"})
                    return
                ev = reader.q(event_preview+" WHERE session_id=? AND rowid>? ORDER BY rowid LIMIT 251",
                              (sid, int(after)))
                self._json(200, {"session": s, "events": ev[:250],
                                 "next": str(ev[249]["cursor"]) if len(ev)>250 else None})
            elif path == "/api/minecraft":
                from .mc_activity import activity
                try:
                    payload = activity(reader, q)
                except ValueError:
                    self._json(400, {"error": "invalid filter"})
                except sqlite3.Error:
                    self._json(503, {"error": "query unavailable"})
                else:
                    self._json(200, payload)
            elif path == "/api/events":
                limit = min(int(q.get("limit", ["200"])[0]), 2000)
                ip = q.get("ip", [""])[0]
                etype = q.get("type", [""])[0]
                sql = event_preview+" WHERE 1=1"
                args: list = []
                if ip:
                    sql += " AND source_ip=?"
                    args.append(ip)
                if etype:
                    sql += " AND event_type=?"
                    args.append(etype)
                for key, column in (("origin","origin"), ("protocol","protocol"), ("phase","phase"),
                                    ("port","dest_port"), ("service","service_id")):
                    if q.get(key):
                        sql += f" AND {column}=?"
                        args.append(q[key][0])
                sql += " ORDER BY ts DESC,rowid DESC LIMIT ?"
                args.append(limit)
                self._json(200, {"events": reader.q(sql, tuple(args))})
            elif path == "/api/credentials":
                limit = min(int(q.get("limit", ["200"])[0]), 2000)
                rows = reader.q(
                    "SELECT credential_id,capture_ts,source_ip,username,service_id,credential_type,"
                    "password_hmac,synthetic,source_lure,session_id,campaign_id FROM credentials "
                    "ORDER BY synthetic ASC, capture_ts DESC LIMIT ?", (limit,))
                for r in rows:
                    r["password_fingerprint"] = (r.pop("password_hmac") or "")[:16]
                    r["masked"] = "********" if r["password_fingerprint"] else ""
                self._json(200, {"credentials": rows})
            elif path == "/api/decoys":
                self._json(200, {
                    "decoys": reader.q("SELECT * FROM decoys ORDER BY persona_id, path"),
                    "triggers": reader.q("SELECT * FROM decoy_triggers ORDER BY ts DESC LIMIT 300"),
                })
            elif path == "/api/findings":
                self._json(200, {"findings": reader.q("SELECT * FROM findings ORDER BY created DESC LIMIT 300")})
            elif path == "/api/campaigns":
                rows = reader.q(
                    """SELECT campaign_id, source_ip, COUNT(*) sessions,
                              COUNT(DISTINCT dest_port) ports, COUNT(DISTINCT service_id) services,
                              MIN(started) first_ts, MAX(COALESCE(ended, started)) last_ts
                       FROM sessions GROUP BY campaign_id, source_ip
                       ORDER BY last_ts DESC LIMIT 100""")
                self._json(200, {"campaigns": rows})
            elif path == "/api/reports":
                rdir = Path(core.paths.reports)
                rows = []
                if rdir.exists():
                    for f in heapq.nlargest(500, (f for f in rdir.glob("evidence-*.zip")
                                                 if not f.is_symlink() and f.is_file()), key=lambda p: p.stat().st_mtime):
                        st = f.stat()
                        rows.append({"name": f.name, "size": st.st_size, "mtime": st.st_mtime})
                self._json(200, {"reports": rows})
            elif path == "/api/download":
                name = q.get("name", [""])[0]
                if not re.fullmatch(r"evidence-[a-zA-Z0-9._-]{1,200}\.zip", name):
                    raise RequestError(400)
                f = Path(core.paths.reports) / name
                if f.is_symlink() or not f.is_file():
                    return self._json(404, {"ok": False})
                with f.open("rb") as source:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(f.stat().st_size))
                    self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    shutil.copyfileobj(source, self.wfile, length=65536)
            elif path == "/api/graph":
                from .graph import campaign_graph
                cid = q.get("campaign", [""])[0]
                if not cid:
                    row = reader.one(
                        "SELECT campaign_id, COUNT(*) n FROM sessions WHERE campaign_id IS NOT NULL "
                        "GROUP BY campaign_id ORDER BY n DESC LIMIT 1")
                    cid = row["campaign_id"] if row else ""
                self._json(200, campaign_graph(reader, cid) if cid else
                           {"campaign_id": "", "nodes": [], "edges": [], "summary": {}})
            elif path == "/api/diff":
                from .graph import behavior_diff
                cid = q.get("campaign", [""])[0]
                if not cid:
                    row = reader.one(
                        "SELECT campaign_id, COUNT(*) n FROM sessions WHERE campaign_id IS NOT NULL "
                        "GROUP BY campaign_id ORDER BY n DESC LIMIT 1")
                    cid = row["campaign_id"] if row else ""
                self._json(200, behavior_diff(reader, cid) if cid else {"error": "no campaign"})
            elif path == "/api/process":
                from .graph import process_tree
                sid = q.get("session", [""])[0]
                self._json(200, process_tree(reader, sid) if sid else {"error": "session required"})
            elif path == "/api/personas":
                out = []
                for p in core.personas:
                    out.append({
                        "id": p.id, "name": p.name, "env_type": p.env_type,
                        "hostname": p.hostname, "domain": p.domain, "network": p.network,
                        "os": f"{p.os_name} {p.os_version}", "shell_mode": p.shell_mode,
                        "users": [{"name": u["name"], "uid": u["uid"],
                                   "groups": u.get("groups", []), "home": u["home"],
                                   "desc": u.get("desc", "")} for u in p.users],
                        "hosts": p.hosts, "services": p.services, "dns": p.dns,
                        "topology": p.topology,
                        "decoys": len(p.decoys),
                        "files": len([e for e in p.fs.entries.values() if e["type"] == "file"]),
                    })
                self._json(200, {"personas": out})
            elif path == "/api/simulators":
                from .sdk import catalog
                self._json(200, {"simulators": catalog(reader)})
            elif path == "/api/ai":
                cid = q.get("campaign", [""])[0]
                row = reader.one(
                    "SELECT * FROM ai_reports WHERE campaign_id=? ORDER BY created DESC LIMIT 1",
                    (cid,)) if cid else None
                if row:
                    try:
                        row["content"] = json.loads(row["content"])
                    except Exception:
                        row["content"] = {}
                self._json(200, {"report": row})
            elif path == "/api/cross-instance":
                from .graph import cross_instance_candidates
                self._json(200, {"instance_id": core.settings.get("instance_id", ""),
                                 "candidates": cross_instance_candidates(reader)})
            elif path == "/api/llm":
                limit = min(int(q.get("limit", ["100"])[0]), 1000)
                rows = reader.q("SELECT * FROM llm_unknown ORDER BY ts DESC LIMIT ?", (limit,))
                stats = core.llm_unknown.stats() if core.llm_unknown else {}
                self._json(200, {"records": rows, "stats": stats})
            elif path == "/api/llm/config":
                from . import llm_client, ai as ai_mod
                cfg = llm_client.describe()
                cfg["stats"] = core.llm_unknown.stats() if core.llm_unknown else {}
                cfg["ai_model"] = ai_mod.MODEL
                cfg["env_file"] = str(core.paths.config / "ai.env")
                cfg["allow_server_first"] = bool(
                    core.llm_unknown.allow_server_first) if core.llm_unknown else False
                self._json(200, cfg)
            elif path == "/api/integrity":
                chain = verify_chain(core.paths)
                name = q.get("name", [""])[0]
                rep = verify_report(core.paths, name) if name else None
                self._json(200, {"event_chain": chain, "report": rep,
                                 "instance_id": core.settings.get("instance_id", "")})
            elif path == "/api/auth/policy":
                cfg = core.settings.get("auth", {}) or {}
                try:
                    prob = float(cfg.get("success_probability", 0.35))
                except (TypeError, ValueError):
                    prob = 0.35
                self._json(200, {"ok": True, "success_probability": prob,
                                 "honeytoken_always_succeeds": bool(
                                     cfg.get("honeytoken_always_succeeds", True)),
                                 "single_password_per_ip_service": bool(
                                     cfg.get("single_password_per_ip_service", True)),
                                 "per_service": cfg.get("per_service") or {}})
            elif path == "/api/ports":
                query = q.get("q", [""])[0]
                limit = q.get("limit", ["120"])[0]
                try:
                    limit = int(limit)
                except Exception:
                    limit = 120
                cat = core.port_catalog
                results = cat.search(query, limit)
                rows = reader.q(
                    "SELECT dest_port, service_id, COUNT(*) n, "
                    "COUNT(DISTINCT source_ip) ips FROM sessions "
                    "WHERE started > ? GROUP BY dest_port, service_id "
                    "ORDER BY n DESC LIMIT 200",
                    (now() - 86400,))
                agg = {}
                for r in rows:
                    p = int(r["dest_port"])
                    a = agg.setdefault(p, {"port": p, "hits": 0, "ips": 0,
                                           "observed_service": "", "_best": 0})
                    a["hits"] += r["n"]
                    a["ips"] = max(a["ips"], r["ips"])
                    if r["n"] > a["_best"]:
                        a["_best"] = r["n"]
                        a["observed_service"] = r["service_id"]
                mgr = getattr(core, "dynbackends", None)
                dyn_status = {}
                try:
                    dyn_status = {x.get("service"): x for x in (mgr.status() if mgr else [])}
                except Exception:
                    dyn_status = {}
                hot = []
                for p, a in sorted(agg.items(), key=lambda kv: -kv[1]["hits"])[:20]:
                    info = cat.lookup(p)
                    backend = "simulated"
                    pinned = False
                    if p in (49, 1433, 1521) or 65530 <= p <= 65533:
                        backend = "dedicated-real"
                    else:
                        for cand in (a.get("observed_service", ""), info["service"]):
                            resolved = (mgr.resolve(p, cand) if mgr else cand)
                            if mgr and not mgr.enabled_for(resolved, p):
                                continue
                            st = dyn_status.get(resolved)
                            if st:
                                backend = ("dynamic-real:" + resolved +
                                           ("" if st.get("running") else " (stopped)"))
                                pinned = bool(st.get("pinned"))
                                break
                    hot.append({**{k: v for k, v in a.items() if k != "_best"},
                                "service": info["service"],
                                "software": info["software"],
                                "backend": backend, "pinned": pinned})
                self._json(200, {"summary": cat.summary(), "results": results,
                                 "hot": hot})
            elif path == "/api/software":
                qq = q.get("q", [""])[0]
                category = q.get("category", [""])[0]
                verified = q.get("verified", ["0"])[0] in ("1", "true", "yes")
                try:
                    limit = int(q.get("limit", ["200"])[0])
                except Exception:
                    limit = 200
                sc = core.software_catalog
                self._json(200, {"summary": sc.summary(),
                                 "results": sc.search(qq, limit, category, verified)})
            elif path == "/api/undeployed":
                try:
                    limit = max(1, min(int(q.get("limit", ["500"])[0]), 3000))
                except Exception:
                    limit = 500
                cat = core.port_catalog
                sc = core.software_catalog
                mgr = getattr(core, "dynbackends", None)
                port_map = dict(getattr(mgr, "port_map", {}) or {})
                defs = dict(getattr(mgr, "defs", {}) or {})
                dedicated = {49, 1433, 1521}
                items, covered, with_candidates = [], 0, 0
                assigned = 0
                for port in sorted(cat.by_port):
                    info = cat.lookup(port)
                    if not info["assigned"]:
                        continue
                    assigned += 1
                    if port in dedicated or 65530 <= port <= 65533:
                        covered += 1
                        continue
                    resolved = (mgr.resolve(port, info["service"]) if mgr else info["service"])
                    if resolved in defs:
                        covered += 1
                        continue
                    cands = sc.for_port(port)
                    if cands:
                        with_candidates += 1
                    items.append({
                        "port": port,
                        "service": info["service"],
                        "software": info["software"],
                        "note": info["note"],
                        "candidates": [{
                            "name": c.get("name"), "image": c.get("image", ""),
                            "image_exists": bool(c.get("image_exists")),
                            "memory": c.get("memory", ""),
                            "auth_capture": c.get("auth_capture", ""),
                            "notes": (c.get("notes") or "")[:240],
                        } for c in cands[:5]],
                    })
                self._json(200, {
                    "summary": {"assigned_ports": assigned, "covered_ports": covered,
                                "undeployed_ports": len(items),
                                "with_candidate_projects": with_candidates,
                                "note": "covered = dedicated real ports or a configured dynamic backend definition/port_map"},
                    "items": items[:limit],
                })
            elif path == "/api/routing":
                try:
                    routes = core.router.list()
                except Exception:
                    routes = []
                detections = reader.q(
                    "SELECT * FROM protocol_detections ORDER BY ts DESC LIMIT 100")
                self._json(200, {"routes": routes, "detections": detections,
                                 "ttl": core.settings.get("dynamic_route_ttl", 300)})
            elif path == "/api/monitor":
                import urllib.request as _ur
                def _prom(path):
                    with _ur.urlopen("http://127.0.0.1:9090" + path, timeout=6) as r:
                        return json.loads(r.read())
                targets, alerts, err = [], [], ""
                try:
                    t = _prom("/api/v1/targets?state=active")
                    for x in t.get("data", {}).get("activeTargets", []):
                        targets.append({"job": x.get("labels", {}).get("job"),
                                        "url": x.get("scrapeUrl"),
                                        "health": x.get("health"),
                                        "error": (x.get("lastError") or "")[:160]})
                    a = _prom("/api/v1/alerts")
                    alerts = [{"name": y.get("labels", {}).get("alertname"),
                               "state": y.get("state"),
                               "severity": y.get("labels", {}).get("severity"),
                               "summary": (y.get("annotations") or {}).get("summary", "")}
                              for y in a.get("data", {}).get("alerts", [])]
                except Exception as exc:
                    err = str(exc)[:200]
                host = core.settings.get("public_ip", "")
                self._json(200, {"targets": targets, "alerts": alerts, "error": err,
                                 "grafana_url": f"http://{host}:65533/d/hp-overview/honeypot-and-host-overview",
                                 "prometheus_url": "http://127.0.0.1:9090"})
            elif path == "/api/backends/policy":
                self._backend_policy()
            elif path == "/api/backends":
                mgr = getattr(core, "dynbackends", None)
                if mgr is None:
                    self._json(503, {"ok": False, "error": "backend manager unavailable"})
                    return
                try:
                    snapshot = _backend_snapshot(mgr)
                except Exception:
                    log.exception("backend snapshot failed")
                    self._json(503, {"ok": False, "error": "backend status unavailable"})
                    return
                self._json(200, snapshot)
            elif path == "/api/audit":
                try:
                    actions = reader.q("SELECT ts, action FROM audit ORDER BY id DESC LIMIT 20")
                except Exception:
                    log.exception("audit lookup failed")
                    self._json(503, {"ok": False, "error": "audit unavailable"})
                    return
                self._json(200, {"actions": actions})
            elif path == "/api/real":
                import subprocess
                rows = []
                try:
                    out = subprocess.run(
                        ["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}"],
                        capture_output=True, text=True, timeout=6, check=True)
                    for line in out.stdout.splitlines():
                        parts = line.split("|")
                        if len(parts) >= 3:
                            rows.append({"name": parts[0], "image": parts[1],
                                         "kind": _backend_kind(parts[0], parts[1]),
                                         "status": parts[2],
                                         "ports": parts[3] if len(parts) > 3 else ""})
                except (OSError, subprocess.SubprocessError, UnicodeError):
                    self._json(503, {"ok": False, "error": "Docker unavailable", "containers": []})
                    return
                self._json(200, {"containers": rows,
                                 "host": core.settings.get("public_ip", "")})
            elif path == "/api/status":
                counts = core.sessions.counts()
                self._json(200, {
                    "uptime_seconds": int(now() - core.started_at),
                    "active_sessions": counts["active"],
                    "rejected_sessions": counts["rejected"],
                    "total_sessions": counts["total"],
                    "bus_queue": core.bus.q.qsize(),
                    "bus_queue_bytes": core.bus.q.bytes_used,
                    "guard_pending": core.bus.guards.snapshot()["pending"],
                    "bus_queue_capacity": core.bus.q.maxsize,
                    "bus_bytes_capacity": core.bus.q.capacity,
                    "udp_throttled": getattr(getattr(core.dispatcher, "_udp", None), "throttled", 0),
                    "admission_paused": core.bus.pressured,
                    "disk_low": core.bus.disk_low(),
                    "writer_failures": core.bus.failures,
                    "events_written": core.bus.written,
                    "events_dropped": core.bus.dropped,
                    "analyzer_last_run": core.analyzer.last_run if core.analyzer else None,
                    "findings_created": core.analyzer.findings_created if core.analyzer else 0,
                    "tcp_proxy_port": core.settings["tcp_proxy_port"],
                    "udp_proxy_port": core.settings["udp_proxy_port"],
                    "admin_ssh_port": core.settings["admin_ssh_port"],
                    "ssh_direct_ports": core.settings["ssh_direct_ports"],
                    "personas": [p.id for p in core.personas],
                    "instance_id": core.settings.get("instance_id", ""),
                    "synwatch": core.synwatch.stats() if core.synwatch else {},
                    "db": str(core.paths.db),
                })
            elif path == "/api/uploads":
                rows = reader.q("SELECT * FROM uploads ORDER BY created DESC LIMIT 300")
                for r in rows:
                    try:
                        meta = json.loads(r.get("meta") or "{}")
                    except Exception:
                        meta = {}
                    r["analysis"] = meta.get("analysis") or {}
                    r["meta"] = meta
                self._json(200, {"uploads": rows})
            else:
                self._json(404, {"ok": False, "error": "not found"})

        def _backend_policy(self, body=None, *, write=False):
            from .backend_profiles import PROFILES, TUNING
            mgr = getattr(core, "dynbackends", None)
            if mgr is None:
                self._json(503, {"error": "后端管理器不可用，请检查启动日志"})
                return
            settings = core.settings
            with settings.lock:
                previous = settings["dynamic_backends"]
                config = mgr.validate_policy(previous)
                if write:
                    if (self.headers.get_content_type() != "application/json"
                            or not isinstance(body, dict) or not isinstance(body.get("config"), dict)
                            or body["config"].keys() != config.keys()):
                        self._json(400, {"error": "配置字段不完整或包含不支持的字段"})
                        return
                    if body.get("revision") != sha256_hex(canonical(config)):
                        self._json(409, {"error": "配置已变化，请重新读取后再保存"})
                        return
                    try:
                        config = mgr.validate_policy(body["config"])
                    except ValueError as exc:
                        self._json(400, {"error": str(exc)})
                        return
                    settings.raw["dynamic_backends"] = {**previous, **config}
                    try:
                        settings.save()
                    except OSError:
                        settings.raw["dynamic_backends"] = previous
                        self._json(500, {"error": "无法写入配置，请检查目录权限和磁盘空间"})
                        return
                    core.bus.audit(f"web:{self.client_address[0]}", "backend_policy_update",
                                   "restart_required=" + str(config != mgr.policy))
            self._json(200, {
                "config": config, "revision": sha256_hex(canonical(config)),
                "enabled": mgr.enabled, "pending": config != mgr.policy, "fields": TUNING,
                "images": {key: definition["image"] for key, (_, definition) in PROFILES.items()},
            })

        def _api_post(self, path: str, body: dict, q: dict):
            if path == "/api/backends/policy":
                self._backend_policy(body, write=True)
            elif path == "/api/software/deploy":
                name = str(body.get("name", "")).strip()
                if not name:
                    self._json(400, {"ok": False, "error": "name required"})
                    return
                mgr = getattr(core, "dynbackends", None)
                if mgr is None:
                    self._json(400, {"ok": False, "error": "dynamic backends unavailable"})
                    return
                try:
                    res = mgr.deploy_catalog(name)
                except Exception as exc:
                    self._json(500, {"ok": False, "error": str(exc)[:300]})
                    return
                core.bus.audit(f"web:{self.client_address[0]}", "software_deploy",
                               f"name={name} ok={res.get('ok')} port={res.get('port')}")
                self._json(200 if res.get("ok") else 400, res)
            elif path == "/api/credential/reveal":
                cid = str(body.get("id", ""))
                row = reader.one("SELECT * FROM credentials WHERE credential_id=?", (cid,))
                if not row:
                    self._json(404, {"ok": False})
                    return
                payload = core.creds.reveal(cid, actor=f"web:{self.client_address[0]}")
                if not payload:
                    self._json(500, {"ok": False, "error": "cannot decrypt"})
                    return
                self._json(200, {"ok": True, "username": payload.get("username", ""),
                                 "password": payload.get("password", ""),
                                 "service": payload.get("service", "")})
            elif path == "/api/report":
                from .report import build_report
                campaign = (body.get("campaign") or "").strip() or None
                f = build_report(core, campaign=campaign)
                self._json(200, {"ok": True, "name": f.name, "size": f.stat().st_size})
            elif path == "/api/analyze":
                if core.analyzer:
                    core.analyzer.run_once()
                self._json(200, {"ok": True})
            elif path == "/api/decoys/rotate":
                pid = str(body.get("persona_id", "")).strip()
                targets = [p for p in core.personas if not pid or p.id == pid]
                if not targets:
                    self._json(404, {"ok": False, "error": "persona not found"})
                    return
                rotated = []
                for p in targets:
                    for d in p.rotate_decoys():
                        core.creds.register_decoy(p, d)
                        rotated.append({"persona_id": p.id, "path": d.path,
                                        "lure_id": d.lure_id})
                core.bus.audit(f"web:{self.client_address[0]}", "decoy_rotate",
                               f"personas={[p.id for p in targets]} count={len(rotated)}")
                self._json(200, {"ok": True, "rotated": rotated, "count": len(rotated)})
            elif path == "/api/llm/models":
                from . import llm_client
                base = str(body.get("base_url", "")).strip()
                api_key = body.get("api_key")
                if api_key is not None:
                    api_key = str(api_key).strip()
                if base and not base.lower().startswith(("http://", "https://")):
                    self._json(400, {"ok": False, "error": "base_url must be http(s)"})
                    return
                try:
                    models = llm_client.list_models(base_url=base or None,
                                                    api_key=api_key if api_key else None)
                    self._json(200, {"ok": True, "models": models,
                                     "count": len(models)})
                except Exception as exc:
                    self._json(400, {"ok": False, "error": str(exc)[:300]})
            elif path == "/api/auth/policy":
                try:
                    prob = float(body.get("success_probability", 0.35))
                except (TypeError, ValueError):
                    self._json(400, {"ok": False, "error": "success_probability must be 0..1"})
                    return
                if not 0.0 <= prob <= 1.0:
                    self._json(400, {"ok": False, "error": "success_probability must be 0..1"})
                    return
                per = body.get("per_service") or {}
                if not isinstance(per, dict):
                    self._json(400, {"ok": False, "error": "per_service must be an object"})
                    return
                clean = {}
                for k, v in per.items():
                    try:
                        f = float(v)
                    except (TypeError, ValueError):
                        self._json(400, {"ok": False, "error": f"invalid probability for {k}"})
                        return
                    if not 0.0 <= f <= 1.0:
                        self._json(400, {"ok": False, "error": f"invalid probability for {k}"})
                        return
                    clean[str(k).strip()[:64]] = f
                cfg = core.settings.raw.setdefault("auth", {})
                cfg["success_probability"] = prob
                cfg["honeytoken_always_succeeds"] = bool(
                    body.get("honeytoken_always_succeeds", True))
                cfg["single_password_per_ip_service"] = bool(
                    body.get("single_password_per_ip_service", True))
                cfg["per_service"] = clean
                core.settings.save()
                core.bus.audit(f"web:{self.client_address[0]}", "auth_policy_update",
                               f"probability={prob} services={sorted(clean)}")
                self._json(200, {"ok": True, "success_probability": prob,
                                 "honeytoken_always_succeeds":
                                     cfg["honeytoken_always_succeeds"],
                                 "single_password_per_ip_service":
                                     cfg["single_password_per_ip_service"],
                                 "per_service": clean})
            elif path == "/api/llm/config":
                from . import llm_client, ai as ai_mod
                base = str(body.get("base_url", "")).strip()
                model = str(body.get("model", "")).strip()
                api_key = body.get("api_key")
                if api_key is not None:
                    api_key = str(api_key).strip()
                existing_key = llm_client.current_key()
                effective_key = api_key if api_key else existing_key
                json_mode = bool(body.get("json_mode", True))
                allow_server_first = bool(body.get("allow_server_first", False))
                auth_header = str(body.get("auth_header", "Authorization")).strip()
                if auth_header.lower() not in ("authorization", "api-key"):
                    auth_header = "Authorization"
                if not base or not base.lower().startswith(("http://", "https://")):
                    self._json(400, {"ok": False, "error": "base_url must be http(s)"})
                    return
                if not model:
                    self._json(400, {"ok": False, "error": "model required"})
                    return
                if "\n" in base or "\n" in model or ("\n" in (effective_key or "")):
                    self._json(400, {"ok": False, "error": "invalid newline"})
                    return
                env_path = core.paths.config / "ai.env"
                llm_client.save_env(env_path, base_url=base, api_key=effective_key,
                                    model=model, json_mode=json_mode,
                                    auth_header_name=auth_header)
                llm_client.apply_config(base_url=base, api_key=effective_key,
                                        model=model, json_mode=json_mode,
                                        auth_header=auth_header)
                if core.llm_unknown:
                    core.llm_unknown.model = model
                    core.llm_unknown.allow_server_first = allow_server_first
                ai_mod.set_model(model)
                core.settings.raw.setdefault("llm_unknown", {})["model"] = model
                core.settings.raw["llm_unknown"]["allow_server_first"] = allow_server_first
                core.settings.save()
                core.bus.audit(f"web:{self.client_address[0]}", "llm_config_update",
                               f"base={base} model={model} key_set={bool(effective_key)}")
                cfg = llm_client.describe()
                cfg["stats"] = core.llm_unknown.stats() if core.llm_unknown else {}
                cfg["ai_model"] = ai_mod.MODEL
                self._json(200, {"ok": True, **cfg})
            elif path == "/api/ai":
                from .ai import analyze as ai_analyze
                cid = str(body.get("campaign", "")).strip()
                if not cid:
                    self._json(400, {"ok": False, "error": "campaign required"})
                    return
                res = ai_analyze(core, cid, bool(body.get("force")))
                self._json(200, {"ok": True, **res})
            elif path == "/api/credential/destroy":
                cid = str(body.get("id", ""))
                row = reader.one("SELECT * FROM credentials WHERE credential_id=?", (cid,))
                if not row or row.get("synthetic"):
                    self._json(404, {"ok": False, "error": "not found or synthetic"})
                    return
                ref = row.get("encrypted_ref")
                if ref:
                    try:
                        Path(ref).unlink(missing_ok=True)
                    except Exception:
                        pass
                core.bus.delete_credential(cid)
                core.bus.audit(f"web:{self.client_address[0]}", "credential_destroy", cid)
                self._json(200, {"ok": True, "destroyed": cid})
            else:
                self._json(404, {"ok": False})

        def _hostname(self):
            return core.personas[0].hostname if core.personas else "honeypot"

    return Handler
