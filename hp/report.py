"""Evidence package generation: hashes, signature, graph, replay, AI summary."""
from __future__ import annotations

import base64
import bisect
import os
import tempfile
import sys
import csv
import html
import io
import json
import re
import time
import zipfile
from pathlib import Path

from .util import now, sha256_hex, canonical
from .bus import ReadBudgetExceeded


class _ReportReader:
    """Reject a partial archive rather than silently omitting evidence."""
    def __init__(self, reader):
        self.reader = reader
        self.remaining = 16*1024*1024
        self.deadline = time.monotonic()+30

    def q(self, sql, args=()):
        if time.monotonic() > self.deadline:
            raise ReadBudgetExceeded("report deadline")
        rows = self.reader.q(sql, args)
        for row in rows:
            self.remaining -= sys.getsizeof(row)+sum(map(sys.getsizeof, row.values()))
            if self.remaining < 0:
                raise ReadBudgetExceeded("report data too large")
        return rows

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None


def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def _loads(v):
    try:
        return json.loads(v or "{}")
    except Exception:
        return {}


def _pcap_starts(paths) -> list[tuple[float, str]]:
    out = []
    for p in Path(paths.pcap).glob("*.pcap*"):
        m = re.search(r"(\d{8})-(\d{6})", p.name)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S"))
        except ValueError:
            continue
        if len(out) >= 50000:
            raise ReadBudgetExceeded("pcap index too large")
        out.append((ts, p.name))
    out.sort()
    return out


def _build_cast(session, cmds: list[dict], events: list[dict]) -> bytes:
    t0 = session["started"]
    lines = [json.dumps({"version": 2, "width": 120, "height": 32,
                         "timestamp": int(t0),
                         "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}},
                        ensure_ascii=False)]
    for c in cmds:
        t = max(0.0, float(c.get("ts", t0)) - t0)
        lines.append(json.dumps([round(t, 3), "i", c["cmd"] + "\r\n"], ensure_ascii=False))
        out = c.get("output") or ""
        if out:
            lines.append(json.dumps([round(t + 0.2, 3), "o", out.replace("\n", "\r\n")],
                                    ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode()


def build_report(core, campaign: str | None = None, hours: int = 168) -> Path:
    from .graph import campaign_graph, behavior_diff, process_tree
    from . import ai as ai_mod
    from . import signing

    reader = _ReportReader(core.reader)
    paths = core.paths
    since = now() - hours * 3600
    if campaign:
        sessions = reader.q("SELECT * FROM sessions WHERE campaign_id=? ORDER BY started", (campaign,))
        events = reader.q("SELECT * FROM events WHERE campaign_id=? AND ts>? ORDER BY ts",
                          (campaign, since))
        findings = reader.q("SELECT * FROM findings WHERE campaign_id=? ORDER BY created", (campaign,))
        creds = reader.q("SELECT * FROM credentials WHERE campaign_id=? ORDER BY capture_ts", (campaign,))
        triggers = reader.q(
            """SELECT t.* FROM decoy_triggers t JOIN events e ON e.session_id=t.session_id
               WHERE e.campaign_id=? GROUP BY t.trigger_id""", (campaign,))
        uploads = reader.q(
            """SELECT u.* FROM uploads u JOIN sessions s ON s.session_id=u.session_id
               WHERE s.campaign_id=?""", (campaign,))
        cmds = reader.q(
            """SELECT c.* FROM commands c JOIN sessions s ON s.session_id=c.session_id
               WHERE s.campaign_id=? ORDER BY c.ts""", (campaign,))
    else:
        sessions = reader.q("SELECT * FROM sessions WHERE started>? ORDER BY started", (since,))
        events = reader.q("SELECT * FROM events WHERE ts>? ORDER BY ts", (since,))
        findings = reader.q("SELECT * FROM findings WHERE created>? ORDER BY created", (since,))
        creds = reader.q("SELECT * FROM credentials WHERE capture_ts>? ORDER BY capture_ts", (since,))
        triggers = reader.q("SELECT * FROM decoy_triggers WHERE ts>? ORDER BY ts", (since,))
        uploads = reader.q("SELECT * FROM uploads WHERE created>? ORDER BY created", (since,))
        cmds = reader.q("SELECT * FROM commands WHERE ts>? ORDER BY ts", (since,))
    if len(sessions) > 2048:
        raise ReadBudgetExceeded("too many sessions")
    decoys = reader.q("SELECT * FROM decoys ORDER BY persona_id, path")
    if campaign:
        llm_rows = reader.q(
            """SELECT l.* FROM llm_unknown l JOIN sessions s ON s.session_id=l.session_id
               WHERE s.campaign_id=? ORDER BY l.ts""", (campaign,))
    else:
        llm_rows = reader.q("SELECT * FROM llm_unknown WHERE ts>? ORDER BY ts", (since,))
    pcap_index_raw = _pcap_starts(paths)

    masked_creds = []
    full_creds = []
    for c in creds:
        payload = {}
        try:
            payload = core.creds.read_payload(c["credential_id"]) or {}
        except Exception:
            payload = {}
        masked_creds.append({
            "credential_id": c["credential_id"], "username": c["username"],
            "service": c["service_id"], "type": c["credential_type"],
            "captured": c["capture_ts"], "source_ip": c["source_ip"],
            "password_fingerprint": (c["password_hmac"] or "")[:16],
            "password": "********",
            "session_id": c["session_id"], "source_lure": c.get("source_lure"),
        })
        full_creds.append({
            "credential_id": c["credential_id"], "username": c["username"],
            "password": payload.get("password", ""),
            "service": c["service_id"], "type": c["credential_type"],
            "captured": c["capture_ts"], "source_ip": c["source_ip"],
            "password_hmac": c["password_hmac"],
            "session_id": c["session_id"], "source_lure": c.get("source_lure"),
            "synthetic": c.get("synthetic", 0), "meta": c.get("meta"),
        })

    # choose a campaign for graph/diff/AI when reporting "all"
    focus = campaign
    if not focus and sessions:
        best = {}
        for s in sessions:
            cid = s.get("campaign_id")
            if cid:
                best[cid] = best.get(cid, 0) + 1
        if best:
            focus = max(best, key=best.get)

    graph = {}
    diff = {}
    trees = {}
    if focus:
        try:
            graph = campaign_graph(reader, focus)
            diff = behavior_diff(reader, focus)
        except ReadBudgetExceeded:
            raise
        except Exception as exc:
            graph = {"error": str(exc)}
    for s in sessions:
        try:
            trees[s["session_id"]] = process_tree(reader, s["session_id"])
        except ReadBudgetExceeded:
            raise
        except Exception:
            pass

    # asciinema replay per session
    replay: dict[str, bytes] = {}
    by_session_cmds: dict[str, list] = {}
    for c in cmds:
        by_session_cmds.setdefault(c["session_id"], []).append(c)
    events_by_session: dict[str, list] = {}
    for e in events:
        if e["session_id"]:
            events_by_session.setdefault(e["session_id"], []).append(e)
    for s in sessions:
        cast = _build_cast(s, by_session_cmds.get(s["session_id"], []),
                           events_by_session.get(s["session_id"], []))
        replay[f"replay/{s['session_id']}.cast"] = cast

    # PCAP index per session (time-window approximation)
    pcap_map = {}
    if pcap_index_raw:
        starts = [t for t, _ in pcap_index_raw]
        for s in sessions:
            idx = bisect.bisect_right(starts, s["started"])-1
            pcap_map[s["session_id"]] = [pcap_index_raw[idx][1]] if idx >= 0 else []

    # AI summary: cached LLM report if present, else offline deterministic
    ai_content = None
    ai_provider = "offline"
    if focus:
        latest = reader.one(
            "SELECT * FROM ai_reports WHERE campaign_id=? ORDER BY created DESC LIMIT 1", (focus,))
        if latest:
            ai_content = _loads(latest["content"])
            ai_provider = latest["provider"]
        else:
            try:
                bundle = ai_mod.build_bundle(reader, focus)
                ai_content = ai_mod._offline(bundle)
            except Exception:
                ai_content = None

    uploads_summary = []
    for u in uploads:
        meta = _loads(u.get("meta"))
        a = meta.get("analysis") or {}
        uploads_summary.append({
            "upload_id": u["upload_id"], "filename": u["filename"], "size": u["size"],
            "sha256": u["sha256"], "source_ip": u["source_ip"], "created": u["created"],
            "kind": a.get("kind"), "magic": a.get("magic"), "risk_level": a.get("risk_level"),
            "entropy": a.get("entropy"), "wordlist": a.get("wordlist"),
            "indicators": a.get("indicators"),
        })

    top_sources: dict[str, dict] = {}
    for s in sessions:
        ip = s["source_ip"]
        d = top_sources.setdefault(ip, {"ip": ip, "sessions": 0, "ports": set(), "services": set()})
        d["sessions"] += 1
        d["ports"].add(s["dest_port"])
        d["services"].add(s["service_id"])
    top = sorted(top_sources.values(), key=lambda x: -x["sessions"])[:20]
    for d in top:
        d["ports"] = len(d["ports"])
        d["services"] = len(d["services"])

    counts = {
        "sessions": len(sessions), "events": len(events), "findings": len(findings),
        "credentials": len(creds), "decoy_triggers": len(triggers), "uploads": len(uploads),
        "pcaps": len(pcap_index_raw), "graph_nodes": len(graph.get("nodes", [])),
        "graph_edges": len(graph.get("edges", [])), "llm_unknown": len(llm_rows),
    }
    by_type: dict[str, int] = {}
    for e in events:
        by_type[e["event_type"]] = by_type.get(e["event_type"], 0) + 1

    rows_html = "".join(
        f"<tr><td>{_esc(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts'])))}</td>"
        f"<td>{_esc(e['source_ip'])}</td><td>{_esc(e['dest_port'])}</td>"
        f"<td>{_esc(e['service_id'])}</td><td>{_esc(e['event_type'])}</td>"
        f"<td>{_esc(e['persona_id'])}</td><td>{_esc(e['data'] or '')}</td></tr>"
        for e in events)
    find_html = "".join(
        f"<li><b>{_esc(f['severity'])}</b> {_esc(f['rule'])} / {_esc(f['attack_id'])} — "
        f"{_esc(f['detail'])} <span class='muted'>({_esc(f['source_ip'])})</span></li>"
        for f in findings)
    src_html = "".join(
        f"<tr><td>{_esc(d['ip'])}</td><td>{d['sessions']}</td><td>{d['ports']}</td>"
        f"<td>{d['services']}</td></tr>" for d in top)
    type_html = "".join(f"<li>{_esc(k)}: {v}</li>" for k, v in sorted(by_type.items(), key=lambda x: -x[1]))
    upload_html = "".join(
        f"<tr><td>{_esc(u['filename'])}</td><td>{_esc(u['kind'])}</td>"
        f"<td>{_esc(u['magic'])}</td><td>{_esc(u['risk_level'])}</td>"
        f"<td>{_esc((u.get('wordlist') or {}).get('entries', ''))}</td>"
        f"<td>{_esc(u['sha256'][:24])}</td></tr>" for u in uploads_summary)
    ai_html = ""
    if ai_content:
        mitre = "".join(
            f"<li>{_esc(m.get('technique'))} (置信度 {_esc(m.get('confidence'))}) — {_esc(m.get('reason'))}</li>"
            for m in ai_content.get("mitre", []))
        timeline = "".join(
            f"<li>{_esc(t.get('time'))} [{_esc(t.get('stage'))}] {_esc(t.get('description'))}"
            f" <span class='muted'>{_esc(', '.join(t.get('evidence_ids', [])))}</span></li>"
            for t in ai_content.get("timeline", [])[:40])
        ai_html = (f"<h2>AI / 自动化分析 <span class='muted'>({_esc(ai_provider)}, "
                   f"置信度 {_esc(ai_content.get('confidence'))})</span></h2>"
                   f"<p>{_esc(ai_content.get('summary'))}</p>"
                   f"<h3>攻击链</h3><ol>{''.join(f'<li>{_esc(x)}</li>' for x in ai_content.get('attack_chain', []))}</ol>"
                   f"<h3>MITRE</h3><ul>{mitre or '<li>无</li>'}</ul>"
                   f"<h3>时间线</h3><ol>{timeline or '<li>无</li>'}</ol>"
                   f"<h3>待验证</h3><ul>{''.join(f'<li>{_esc(x)}</li>' for x in ai_content.get('open_questions', []))}</ul>")
    diff_html = ""
    if diff and "error" not in diff:
        diff_html = ("<h2>行为差异（前半段 vs 后半段）</h2><ul>"
                     f"<li>新增服务: {_esc(', '.join(diff['services']['added'])) or '无'}</li>"
                     f"<li>新增文件: {_esc(', '.join(diff['files']['added'][:30])) or '无'}</li>"
                     f"<li>新增命令: {_esc('; '.join(diff['commands']['added'][:30])) or '无'}</li>"
                     f"<li>新增 ATT&CK: {_esc(', '.join(diff['attacks']['added'])) or '无'}</li></ul>")
    graph_html = ""
    if graph and "error" not in graph:
        graph_html = ("<h2>攻击图谱</h2>"
                      f"<p>节点 {len(graph.get('nodes', []))}，边 {len(graph.get('edges', []))}；"
                      f"服务 {_esc(', '.join(graph.get('summary', {}).get('services', [])[:15]))}</p>")

    llm_html = "".join(
        f"<tr><td>{_esc(time.strftime('%H:%M:%S', time.localtime(r['ts'])))}</td>"
        f"<td>{_esc(r['source_ip'])}</td><td>{_esc(r['dest_port'])}</td>"
        f"<td>{_esc(r['protocol_guess'])}</td><td>{_esc(r['provider'])}</td>"
        f"<td>{_esc(r['model'])}</td><td>{_esc(r['latency_ms'])}ms</td>"
        f"<td>{_esc(base64.b64decode(r['response_b64']).decode('latin-1', 'replace'))}</td></tr>"
        for r in llm_rows)
    last_hash = reader.one("SELECT evidence_hash FROM events ORDER BY ts DESC LIMIT 1")
    last_hash = (last_hash or {}).get("evidence_hash", "")

    doc = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>Honeypot 取证报告</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:32px;color:#222}}
h1{{border-bottom:2px solid #333;padding-bottom:8px}} h2{{margin-top:32px}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{border:1px solid #ccc;padding:5px 7px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} .muted{{color:#777;font-size:12px}}
code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}
</style></head><body>
<h1>Full-Port Hybrid Honeypot 取证报告</h1>
<p class="muted">生成时间: {_esc(time.strftime('%Y-%m-%d %H:%M:%S'))} |
范围: {('campaign ' + _esc(campaign)) if campaign else f'最近 {hours} 小时'} |
最后证据哈希: <code>{_esc(last_hash)}</code></p>
<h2>统计概览</h2><ul>{''.join(f'<li>{_esc(k)}: <b>{v}</b></li>' for k, v in counts.items())}</ul>
<h2>事件类型</h2><ul>{type_html or '<li>无</li>'}</ul>
<h2>TOP 来源</h2><table><tr><th>来源 IP</th><th>会话数</th><th>端口数</th><th>服务数</th></tr>{src_html or '<tr><td colspan=4>无</td></tr>'}</table>
{ai_html}
{graph_html}
{diff_html}
<h2>上传样本分析</h2>
<table><tr><th>文件名</th><th>类型</th><th>Magic</th><th>风险</th><th>密码本条目</th><th>SHA-256</th></tr>
{upload_html or '<tr><td colspan=6>无</td></tr>'}</table>
<h2>未知端口 LLM 自动响应</h2>
<table><tr><th>时间</th><th>来源</th><th>端口</th><th>协议猜测</th><th>provider</th><th>model</th><th>延迟</th><th>响应预览</th></tr>
{llm_html or '<tr><td colspan=8>无</td></tr>'}</table>
<h2>分析发现</h2><ul>{find_html or '<li>无</li>'}</ul>
<h2>事件时间线（全部）</h2>
<table><tr><th>时间</th><th>来源</th><th>端口</th><th>服务</th><th>类型</th><th>Persona</th><th>数据</th></tr>
{rows_html or '<tr><td colspan=7>无事件</td></tr>'}</table>
<p class="muted">原始证据: events.jsonl、findings.json、credentials_full.json、credentials_masked.json、decoys.json、
sessions.csv、graph.json、behavior_diff.json、process_tree.json、ai_summary.json、
replay/*.cast、pcap_index.json；完整性见 manifest.json + manifest.sig + public_key.pem。</p>
</body></html>"""

    ts = time.strftime("%Y%m%d-%H%M%S")
    out_dir = Path(paths.reports)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"evidence-{ts}-{time.time_ns()}.zip"
    entries: dict[str, bytes] = {
        "report.html": doc.encode(),
        "events.jsonl": ("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n").encode(),
        "findings.json": json.dumps(findings, ensure_ascii=False, indent=1).encode(),
        "credentials_masked.json": json.dumps(masked_creds, ensure_ascii=False, indent=1).encode(),
        "credentials_full.json": json.dumps(full_creds, ensure_ascii=False, indent=1).encode(),
        "decoys.json": json.dumps(decoys, ensure_ascii=False, indent=1).encode(),
        "decoy_triggers.json": json.dumps(triggers, ensure_ascii=False, indent=1).encode(),
        "uploads.json": json.dumps(uploads, ensure_ascii=False, indent=1).encode(),
        "samples.json": json.dumps(uploads_summary, ensure_ascii=False, indent=1).encode(),
        "llm_unknown.json": json.dumps(llm_rows, ensure_ascii=False, indent=1).encode(),
        "graph.json": json.dumps(graph, ensure_ascii=False, indent=1).encode(),
        "behavior_diff.json": json.dumps(diff, ensure_ascii=False, indent=1).encode(),
        "process_tree.json": json.dumps(trees, ensure_ascii=False, indent=1).encode(),
        "pcap_index.json": json.dumps({"files": [n for _, n in pcap_index_raw],
                                       "sessions": pcap_map}, ensure_ascii=False, indent=1).encode(),
        "ai_summary.json": json.dumps({"provider": ai_provider, "content": ai_content},
                                      ensure_ascii=False, indent=1).encode(),
        "summary.json": json.dumps({"counts": counts, "by_type": by_type,
                                    "campaign": campaign, "focus_campaign": focus,
                                    "hours": hours, "last_evidence_hash": last_hash},
                                   ensure_ascii=False, indent=1).encode(),
    }
    entries.update(replay)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["session_id", "campaign_id", "source_ip", "dest_port", "service",
                "persona", "started", "ended", "events", "auth_ok", "auth_fail", "commands"])
    for s in sessions:
        w.writerow([s["session_id"], s["campaign_id"], s["source_ip"], s["dest_port"],
                    s["service_id"], s["persona_id"],
                    time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(s["started"])),
                    time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(s["ended"])) if s["ended"] else "",
                    s["event_count"], s["auth_ok"], s["auth_fail"], s["cmd_count"]])
    entries["sessions.csv"] = buf.getvalue().encode()

    manifest = {name: sha256_hex(data) for name, data in entries.items()}
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    try:
        sig, pub = signing.sign(paths, manifest_bytes)
        entries["manifest.sig"] = base64.b64decode(sig)
        entries["public_key.pem"] = pub.encode()
        entries["signature.json"] = json.dumps({
            "algorithm": "Ed25519",
            "signed": "manifest.json (canonical JSON: sorted keys, separators ',':')",
            "signature_b64": sig,
        }, indent=1).encode()
    except Exception as exc:
        entries["signature.json"] = json.dumps({"algorithm": "none", "error": str(exc)[:200]},
                                               indent=1).encode()
    if sum(map(len, entries.values())) > 120*1024**2:
        raise ReadBudgetExceeded("archive too large")
    # Keep incomplete archives out of the download list, even when a write fails.
    fd, tmp = tempfile.mkstemp(dir=out_dir, prefix=".partial-")
    try:
        with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in entries.items():
                z.writestr(name, data)
            z.writestr("manifest.json", json.dumps(manifest, indent=1).encode())
        os.replace(tmp, out)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return out
