"""Optional LLM-assisted attack analysis + deterministic offline fallback.

The LLM only receives summarized, synthetic honeypot telemetry (no plaintext
passwords) and never controls the host. Without OPENAI_API_KEY the module
produces a rule-based, evidence-grounded narrative.
"""
from __future__ import annotations

import json
import os
import time
from collections import Counter

from . import llm_client
from .util import rand_id, sha256_hex, canonical

MODEL = (os.environ.get("HP_AI_MODEL")
         or os.environ.get("OPENAI_MODEL")
         or "gpt-4o-mini")


def set_model(name: str | None):
    global MODEL
    if name:
        MODEL = name
SYSTEM = (
    "You are a defensive honeypot forensics analyst. The input is synthetic telemetry "
    "collected from an authorized honeypot. Summarize the attack, map observed behavior "
    "to MITRE ATT&CK, and cite evidence IDs (event_id/finding_id/credential_id). "
    "Never invent evidence, never provide instructions for attacking third parties, and "
    "never attempt to control any host. Clearly separate observation from inference and "
    "include a confidence score (0-1). Answer in Chinese."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "timeline": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "time": {"type": "string"},
                    "stage": {"type": "string"},
                    "description": {"type": "string"},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["time", "stage", "description", "evidence_ids"],
                "additionalProperties": False,
            },
        },
        "attack_chain": {"type": "array", "items": {"type": "string"}},
        "mitre": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "technique": {"type": "string"},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"type": "number"},
                    "reason": {"type": "string"},
                },
                "required": ["technique", "evidence_ids", "confidence", "reason"],
                "additionalProperties": False,
            },
        },
        "behaviors": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number"},
        "open_questions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "timeline", "attack_chain", "mitre", "behaviors",
                 "confidence", "open_questions"],
    "additionalProperties": False,
}


def build_bundle(reader, campaign_id: str) -> dict:
    sessions = reader.q("SELECT * FROM sessions WHERE campaign_id=? ORDER BY started", (campaign_id,))
    events = reader.q(
        "SELECT event_id,ts,source_ip,dest_port,service_id,event_type,data FROM events "
        "WHERE campaign_id=? ORDER BY ts DESC LIMIT 120", (campaign_id,))
    findings = reader.q("SELECT finding_id,rule,severity,attack_id,detail,created FROM findings "
                        "WHERE campaign_id=? ORDER BY created DESC LIMIT 50", (campaign_id,))
    creds = reader.q(
        "SELECT credential_id,username,service_id,credential_type,password_hmac,source_lure "
        "FROM credentials WHERE campaign_id=? AND synthetic=0 LIMIT 50", (campaign_id,))
    cmds = reader.q(
        "SELECT c.cmd,c.attack_id FROM commands c JOIN sessions s ON s.session_id=c.session_id "
        "WHERE s.campaign_id=? ORDER BY c.id DESC LIMIT 60", (campaign_id,))
    triggers = reader.q(
        "SELECT t.lure_id,t.action,t.ts FROM decoy_triggers t JOIN sessions s "
        "ON s.session_id=t.session_id WHERE s.campaign_id=? ORDER BY t.ts DESC LIMIT 50",
        (campaign_id,))
    by_type = Counter(e["event_type"] for e in events)
    bundle = {
        "campaign_id": campaign_id,
        "sessions": len(sessions),
        "sources": sorted({s["source_ip"] for s in sessions}),
        "services": sorted({s["service_id"] for s in sessions}),
        "ports": sorted({s["dest_port"] for s in sessions}),
        "event_counts": dict(by_type),
        "first_seen": min((s["started"] for s in sessions), default=None),
        "last_seen": max((s["ended"] or s["started"] for s in sessions), default=None),
        "findings": findings,
        "credentials": [{**c, "password_hmac": (c.get("password_hmac") or "")[:16]} for c in creds],
        "commands": cmds,
        "decoy_triggers": triggers,
        "events": [{
            "event_id": e["event_id"], "ts": e["ts"],
            "source_ip": e["source_ip"], "dest_port": e["dest_port"],
            "service": e["service_id"], "type": e["event_type"],
            "data": (json.loads(e["data"] or "{}") if isinstance(e["data"], str) else e["data"]),
        } for e in events],
    }
    return bundle


def _offline(bundle: dict) -> dict:
    ev = bundle["events"]
    findings = bundle["findings"]
    cmds = bundle["commands"]
    timeline = []
    for e in reversed(ev[:40]):
        d = e.get("data") or {}
        desc = d.get("cmd") or d.get("detail") or d.get("path") or d.get("username") \
            or d.get("qname") or d.get("method") or e["type"]
        timeline.append({
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])),
            "stage": e["type"], "description": f"{e['service']}:{e['dest_port']} {str(desc)[:160]}",
            "evidence_ids": [e["event_id"]],
        })
    mitre = []
    seen = set()
    for f in findings:
        aid = f.get("attack_id")
        if aid and aid not in seen:
            seen.add(aid)
            mitre.append({"technique": aid,
                          "evidence_ids": [f["finding_id"]],
                          "confidence": 0.7,
                          "reason": f.get("detail", "")[:200]})
    for c in cmds:
        aid = c.get("attack_id")
        if aid and aid not in seen:
            seen.add(aid)
            mitre.append({"technique": aid, "evidence_ids": [],
                          "confidence": 0.5, "reason": f"命令行为: {c['cmd'][:120]}"})
    chain = []
    s = set(bundle["services"])
    for stage, condition in [
        ("侦察/扫描", any(x in s for x in ("http", "unknown"))),
        ("服务探测", bool(ev)),
        ("认证尝试", any(e["type"] == "AUTH" for e in ev)),
        ("凭据发现/复用", bool(bundle["credentials"]) or any(
            (e.get("data") or {}).get("kind") == "credential_reuse" for e in ev)),
        ("命令执行", any(e["type"] == "EXEC" for e in ev)),
        ("文件访问/上传", any(e["type"] in ("FILE", "UPLOAD") for e in ev)),
        ("诱饵触发", bool(bundle["decoy_triggers"])),
    ]:
        if condition:
            chain.append(stage)
    confidence = 0.4
    if len(ev) > 10:
        confidence += 0.15
    if findings:
        confidence += 0.15
    if bundle["credentials"]:
        confidence += 0.1
    confidence = min(0.85, round(confidence, 2))
    summary = (
        f"活动 {bundle['campaign_id']} 来自 {', '.join(bundle['sources'][:5]) or '未知来源'}，"
        f"共 {bundle['sessions']} 个会话、{sum(bundle['event_counts'].values())} 条事件，"
        f"访问服务 {', '.join(bundle['services'][:8])}。"
        f"捕获非合成凭据 {len(bundle['credentials'])} 条，诱饵触发 {len(bundle['decoy_triggers'])} 次，"
        f"规则发现 {len(findings)} 条。"
        "上述结论基于规则与原始事件，未使用外部模型。"
    )
    return {
        "summary": summary,
        "timeline": timeline,
        "attack_chain": chain,
        "mitre": mitre,
        "behaviors": [f"{e['type']} on {e['service']}:{e['dest_port']}" for e in ev[:10]],
        "confidence": confidence,
        "open_questions": [
            "同一来源是否为多阶段长期活动（需要跨实例/指纹关联）",
            "上传样本的家族与意图（需要静态/沙箱深度分析）",
            "凭据是否在其他外部系统被复用（禁止在真实第三方系统验证）",
        ],
    }


def _llm(bundle: dict) -> dict:
    result = llm_client.chat_json(
        SYSTEM,
        "分析以下蜜罐活动并以 JSON 返回：\n" + json.dumps(bundle, ensure_ascii=False),
        SCHEMA,
        model=MODEL,
        timeout=90.0,
        max_tokens=4000,
    )
    return result["data"]


def analyze(core, campaign_id: str, force: bool = False) -> dict:
    if not campaign_id:
        return {"error": "campaign_id required"}
    reader = core.reader
    if not force:
        latest = reader.one(
            "SELECT * FROM ai_reports WHERE campaign_id=? ORDER BY created DESC LIMIT 1",
            (campaign_id,))
        if latest and time.time() - latest["created"] < 900:
            try:
                return {"ai_id": latest["ai_id"], "provider": latest["provider"],
                        "model": latest["model"], "created": latest["created"],
                        "content": json.loads(latest["content"]), "cached": True}
            except Exception:
                pass
    bundle = build_bundle(reader, campaign_id)
    provider, model = "offline", "rules-v1"
    content = _offline(bundle)
    if llm_client.configured():
        try:
            content = _llm(bundle)
            provider, model = "openai", MODEL
        except Exception as exc:
            content["summary"] = content.get("summary", "") + f"（LLM 调用失败，已回退离线摘要：{str(exc)[:120]}）"
    ai_id = rand_id("ai_", 16)
    row = {
        "ai_id": ai_id, "campaign_id": campaign_id, "created": time.time(),
        "provider": provider, "model": model,
        "content": json.dumps(content, ensure_ascii=False),
        "evidence_hash": sha256_hex(canonical(bundle)),
    }
    core.bus.insert_ai(row)
    return {"ai_id": ai_id, "provider": provider, "model": model,
            "created": row["created"], "content": content}
