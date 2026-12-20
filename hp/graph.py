"""Attack graph, process tree and behavior-diff builders."""
from __future__ import annotations

import json
from collections import Counter, defaultdict


def _event_data(v):
    try:
        data = json.loads(v or "{}")
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError, RecursionError):
        return {}


class GraphBuilder:
    def __init__(self, node_id: str, node_type: str, label: str, **meta):
        self.id, self.type, self.label, self.meta = node_id, node_type, label, meta

    def as_dict(self):
        return {"id": self.id, "type": self.type, "label": self.label, "meta": self.meta}


def campaign_graph(reader, campaign_id: str) -> dict:
    sessions = reader.q("SELECT * FROM sessions WHERE campaign_id=? ORDER BY started", (campaign_id,))
    events = reader.q("SELECT * FROM events WHERE campaign_id=? ORDER BY ts LIMIT 20000", (campaign_id,))
    commands = reader.q(
        """SELECT c.* FROM commands c JOIN sessions s ON s.session_id=c.session_id
           WHERE s.campaign_id=? ORDER BY c.id""", (campaign_id,))
    creds = reader.q("SELECT * FROM credentials WHERE campaign_id=?", (campaign_id,))
    triggers = reader.q(
        """SELECT t.* FROM decoy_triggers t JOIN sessions s ON s.session_id=t.session_id
           WHERE s.campaign_id=?""", (campaign_id,))
    findings = reader.q("SELECT * FROM findings WHERE campaign_id=?", (campaign_id,))

    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node(nid, ntype, label, **meta):
        if nid not in nodes:
            nodes[nid] = GraphBuilder(nid, ntype, label, **meta).as_dict()

    def edge(src, dst, etype, ts=None):
        if not src or not dst or src == dst:
            return
        key = (src, dst, etype)
        e = edges.get(key)
        if e is None:
            e = {"source": src, "target": dst, "type": etype, "count": 0, "first": ts, "last": ts}
            edges[key] = e
        e["count"] += 1
        if ts:
            e["first"] = min(e["first"] or ts, ts)
            e["last"] = max(e["last"] or ts, ts)

    node(f"campaign:{campaign_id}", "campaign", campaign_id)
    for s in sessions:
        sid = f"session:{s['session_id']}"
        node(sid, "session", s["session_id"][:14], service=s["service_id"],
             port=s["dest_port"], status=s["status"], source=s["source_ip"])
        ip = f"ip:{s['source_ip']}"
        node(ip, "source", s["source_ip"])
        edge(ip, sid, "opens", s["started"])
        edge(f"campaign:{campaign_id}", sid, "contains", s["started"])
        svc = f"service:{s['service_id']}"
        node(svc, "service", s["service_id"], port=s["dest_port"])
        edge(sid, svc, "accesses", s["started"])
        host = f"host:{s['persona_id']}"
        node(host, "persona_host", s["persona_id"])
        edge(svc, host, "runs_on", s["started"])

    for e in events:
        data = _event_data(e["data"])
        sid = f"session:{e['session_id']}" if e["session_id"] else None
        if e["event_type"] == "AUTH":
            cid = data.get("credential_id")
            if cid:
                cn = f"cred:{cid}"
                node(cn, "credential", data.get("username", ""),
                     service=e["service_id"], synthetic=False,
                     fingerprint=data.get("password_fingerprint", ""))
                edge(sid, cn, "submits", e["ts"])
                edge(cn, f"service:{e['service_id']}", "authenticates_to", e["ts"])
        elif e["event_type"] == "FILE":
            path = data.get("path")
            if isinstance(path, str) and path:
                fn = f"file:{path}"
                node(fn, "file", path)
                action = data.get("action")
                edge(sid, fn, action if isinstance(action, str) else "access", e["ts"])
                if data.get("lure_id"):
                    ln = f"decoy:{data['lure_id']}"
                    node(ln, "decoy", data["lure_id"], path=path)
                    edge(fn, ln, "is_decoy", e["ts"])
        elif e["event_type"] == "DECEPTION":
            lure = data.get("lure_id")
            if lure:
                ln = f"decoy:{lure}"
                node(ln, "decoy", lure, kind=data.get("kind", ""),
                     path=data.get("decoy_path") or data.get("path", ""))
                edge(sid, ln, "triggers", e["ts"])
        elif e["event_type"] == "EXEC":
            cmd = data.get("cmd", "")
            if isinstance(cmd, str) and cmd:
                cn = f"cmd:{e['event_id']}"
                node(cn, "command", cmd[:120], attack=data.get("attack_id"))
                edge(sid, cn, "executes", e["ts"])
                if data.get("attack_id"):
                    an = f"attack:{data['attack_id']}"
                    node(an, "attack", data["attack_id"])
                    edge(cn, an, "mapped_to", e["ts"])
        elif e["event_type"] == "UPLOAD":
            fn = data.get("filename")
            if fn:
                un = f"upload:{data.get('upload_id')}"
                node(un, "upload", fn, size=data.get("size"),
                     sha256=data.get("sha256"))
                edge(sid, un, "uploads", e["ts"])

    for c in commands:
        cn = f"cmd:{c['session_id']}:{c['id']}"
        node(cn, "command", (c["cmd"] or "")[:120], attack=c.get("attack_id"))
        edge(f"session:{c['session_id']}", cn, "executes", c["ts"])
        if c.get("attack_id"):
            an = f"attack:{c['attack_id']}"
            node(an, "attack", c["attack_id"])
            edge(cn, an, "mapped_to", c["ts"])

    for cr in creds:
        if cr.get("synthetic"):
            continue
        cn = f"cred:{cr['credential_id']}"
        node(cn, "credential", cr.get("username", ""), service=cr.get("service_id"),
             fingerprint=(cr.get("password_hmac") or "")[:16], synthetic=False)
        if cr.get("session_id"):
            edge(f"session:{cr['session_id']}", cn, "submits", cr.get("capture_ts"))

    for tr in triggers:
        ln = f"decoy:{tr['lure_id']}"
        node(ln, "decoy", tr["lure_id"], kind=tr.get("action", ""))
        edge(f"session:{tr['session_id']}", ln, tr.get("action", "trigger"), tr.get("ts"))

    for f in findings:
        fn = f"finding:{f['finding_id']}"
        node(fn, "finding", f.get("rule", ""), severity=f.get("severity"),
             attack=f.get("attack_id"))
        edge(f"campaign:{campaign_id}", fn, "produces", f.get("created"))
        if f.get("attack_id"):
            an = f"attack:{f['attack_id']}"
            node(an, "attack", f["attack_id"])
            edge(fn, an, "mapped_to", f.get("created"))

    summary = {
        "sessions": len(sessions),
        "events": len(events),
        "commands": len(commands),
        "credentials": len([c for c in creds if not c.get("synthetic")]),
        "decoy_triggers": len(triggers),
        "findings": len(findings),
        "sources": sorted({s["source_ip"] for s in sessions if s["source_ip"]}),
        "services": sorted({s["service_id"] for s in sessions if s["service_id"]}),
        "attacks": sorted({f.get("attack_id") for f in findings if f.get("attack_id")}),
    }
    return {"campaign_id": campaign_id, "nodes": list(nodes.values()),
            "edges": list(edges.values()), "summary": summary}


def process_tree(reader, session_id: str) -> dict:
    session = reader.one("SELECT * FROM sessions WHERE session_id=?", (session_id,))
    cmds = reader.q("SELECT id, ts, cmd, attack_id FROM commands WHERE session_id=? ORDER BY id", (session_id,))
    nodes = [{"pid": 1000, "ppid": 0, "name": "bash" if (not session or session.get("service_id") != "telnet") else "busybox",
              "cmd": "", "ts": session.get("started") if session else None}]
    pid_map = {}
    for i, c in enumerate(cmds):
        pid = 1001 + i
        cmd = c["cmd"] or ""
        ppid = 1000
        if cmd.startswith(("sudo ", "bash -c", "sh -c", "xargs ")) and i > 0:
            ppid = 1000 + i  # previous command is treated as parent
        nodes.append({"pid": pid, "ppid": ppid, "name": cmd.split()[0][:40] if cmd.split() else "cmd",
                      "cmd": cmd[:300], "attack_id": c.get("attack_id") or None,
                      "ts": c["ts"]})
        pid_map[c["id"]] = pid
    return {"session_id": session_id, "root_pid": 1000, "nodes": nodes}


def behavior_diff(reader, campaign_id: str) -> dict:
    sessions = reader.q("SELECT * FROM sessions WHERE campaign_id=? ORDER BY started", (campaign_id,))
    if not sessions:
        return {"campaign_id": campaign_id, "error": "no sessions"}
    mid = max(1, len(sessions) // 2)
    first, second = sessions[:mid], sessions[mid:]

    def collect(ss):
        ids = [s["session_id"] for s in ss]
        if not ids:
            return {"services": set(), "ports": set(), "event_types": set(),
                    "commands": set(), "files": set(), "creds": set(), "attacks": set()}
        ph = ",".join("?" for _ in ids)
        ev = reader.q(f"SELECT event_type, service_id, data FROM events WHERE session_id IN ({ph})", tuple(ids))
        cmds = reader.q(f"SELECT cmd, attack_id FROM commands WHERE session_id IN ({ph})", tuple(ids))
        creds = reader.q(f"SELECT username, service_id FROM credentials WHERE session_id IN ({ph})", tuple(ids))
        services = {s["service_id"] for s in ss if s["service_id"]}
        services.update(e["service_id"] for e in ev if e["service_id"])
        ports = {s["dest_port"] for s in ss if isinstance(s["dest_port"], int)}
        types = {e["event_type"] for e in ev if e["event_type"]}
        files, attacks = set(), set()
        for e in ev:
            d = _event_data(e["data"])
            if isinstance(d.get("path"), str) and d["path"]:
                files.add(d["path"])
            if isinstance(d.get("attack_id"), str) and d["attack_id"]:
                attacks.add(d["attack_id"])
        command_set = {c["cmd"] for c in cmds if c["cmd"]}
        attacks |= {c["attack_id"] for c in cmds if c.get("attack_id")}
        cred_set = {f"{c['username']}@{c['service_id']}" for c in creds}
        return {"services": services, "ports": ports, "event_types": types,
                "commands": command_set, "files": files, "creds": cred_set,
                "attacks": attacks}

    a, b = collect(first), collect(second)

    def diff(x, y):
        return {"added": sorted(y - x), "removed": sorted(x - y)}

    return {
        "campaign_id": campaign_id,
        "first_sessions": len(first), "second_sessions": len(second),
        "first_window": [first[0]["started"], first[-1]["started"]],
        "second_window": [second[0]["started"], second[-1]["started"]] if second else [],
        "services": diff(a["services"], b["services"]),
        "ports": diff(a["ports"], b["ports"]),
        "event_types": diff(a["event_types"], b["event_types"]),
        "commands": diff(a["commands"], b["commands"]),
        "files": diff(a["files"], b["files"]),
        "credentials": diff(a["creds"], b["creds"]),
        "attacks": diff(a["attacks"], b["attacks"]),
        "summary": {
            "new_services": sorted(b["services"] - a["services"]),
            "new_files": sorted(b["files"] - a["files"]),
            "new_commands": sorted(b["commands"] - a["commands"])[:50],
            "new_attacks": sorted(b["attacks"] - a["attacks"]),
        },
    }


def cross_instance_candidates(reader, limit: int = 100) -> list[dict]:
    """Group campaigns sharing a client fingerprint (HASSH/UA) across sources."""
    rows = reader.q(
        """SELECT campaign_id, source_ip, client_fp, COUNT(*) n, MIN(started) first, MAX(started) last
           FROM sessions WHERE client_fp IS NOT NULL AND client_fp != ''
           GROUP BY campaign_id, source_ip, client_fp""")
    by_fp = defaultdict(list)
    for r in rows:
        by_fp[r["client_fp"]].append(r)
    out = []
    for fp, items in by_fp.items():
        if len(items) >= 2:
            out.append({"client_fp": fp, "campaigns": items,
                        "sources": sorted({i["source_ip"] for i in items if i["source_ip"]}),
                        "confidence": 0.4 if len(items) < 4 else 0.6})
    out.sort(key=lambda x: -len(x["campaigns"]))
    return out[:limit]
