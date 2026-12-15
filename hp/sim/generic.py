"""Fallback handler for unknown ports.

Order:
1. heuristic protocol detection -> temporarily route the port to the matching
   deployed simulator (SSH is proxied to the local high-interaction server);
2. if heuristic fails, ask the LLM to classify against deployed protocols;
3. if still unknown, let the LLM generate a plausible response;
4. final fallback: deterministic service profile.
"""
from __future__ import annotations

import hashlib

from ..backendproxy import try_backend
from ..util import b64e
from .base import Ctx

HTTP_PREFIXES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ",
                 b"PATCH ", b"CONNECT ", b"TRACE ")

KINDS = ["ftp", "smtp", "pop3", "imap", "irc", "vnc", "rtsp", "telnet",
         "sshish", "banner", "banner", "silent"]


def _pick(persona_id: str, port: int) -> str:
    h = hashlib.sha256(f"{persona_id}:{port}".encode()).hexdigest()
    return KINDS[int(h[:8], 16) % len(KINDS)]


async def _route(ctx: Ctx, detection: dict, source: str,
                 provider: str = "", model: str = "") -> bool:
    router = ctx.core.router
    service = router.normalize(detection.get("service"))
    if not service or service in ("tls", "unknown"):
        return False
    if not router.deployed(service):
        return False
    handler = router.handler_for(service)
    if handler is None:
        return False
    confidence = float(detection.get("confidence", 0.5))
    ctx.session.service = service
    router.record(ctx.session, {"service": service, "confidence": confidence,
                                "reason": detection.get("reason", "")},
                  source, provider=provider, model=model)
    router.remember(ctx.dest_port, service, confidence=confidence,
                    source=source, reason=detection.get("reason", ""))
    try:
        await handler(ctx)
        return True
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"route {service}: {exc}"[:200]})
        return False


async def _route_dynamic(ctx: Ctx) -> bool:
    router = ctx.core.router
    entry = router.lookup(ctx.dest_port)
    if not entry:
        return False
    if await try_backend(ctx, entry["service"], prefix=ctx.prefix,
                         reason="dynamic-route"):
        return True
    handler = router.handler_for(entry["service"])
    if handler is None:
        return False
    ctx.session.service = entry["service"]
    try:
        await handler(ctx)
        return True
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"dynamic route: {exc}"[:200]})
        return False


async def generic_handler(ctx: Ctx):
    prefix = await ctx.peek(16, timeout=1.0)
    router = ctx.core.router

    if prefix.startswith(HTTP_PREFIXES):
        if await try_backend(ctx, "http", prefix=prefix, reason="http-prefix"):
            return
        if await _route(ctx, {"service": "http", "confidence": 0.99,
                              "reason": "http_request"}, "heuristic"):
            return
        from .http import http_handler
        await http_handler(ctx)
        return

    if prefix.startswith(b"SSH-"):
        ctx.session.emit("PROBE", {"detail": "ssh_client_version",
                                   "client": prefix.decode("latin-1", "replace").strip()[:120]})
        if await try_backend(ctx, "ssh", prefix=prefix, reason="ssh-prefix"):
            return
        if await _route(ctx, {"service": "ssh", "confidence": 0.99,
                              "reason": "ssh_banner"}, "heuristic"):
            return
        p = ctx.persona
        ctx.session.service = "ssh"
        await ctx.send(p.ssh_banner + "\r\n")
        await ctx.readline(timeout=10)
        await ctx.send("Permission denied (publickey,password).\r\n")
        return

    if prefix.startswith(b"\x16\x03"):
        ctx.session.emit("PROBE", {"detail": "tls_client_hello_nonstandard_port",
                                   "length": len(prefix), "port": ctx.dest_port})
        return

    # A previous detection may already have mapped this port.
    if await _route_dynamic(ctx):
        return

    # Heuristic protocol classification against the deployed simulators.
    det = router.detect(prefix, ctx.dest_port) if prefix else None
    if det and det.get("service") not in ("tls", None):
        if await try_backend(ctx, det["service"], prefix=prefix,
                             reason="heuristic"):
            return
        if await _route(ctx, det, "heuristic"):
            return

    responder = getattr(ctx.core, "llm_unknown", None)
    if prefix and responder is not None:
        # Ask the LLM only when heuristics did not identify a deployed protocol.
        try:
            cls = await responder.classify(ctx, prefix)
            if cls and cls.get("deployed"):
                if await _route(ctx, {"service": cls.get("service"),
                                      "confidence": cls.get("confidence", 0.3),
                                      "reason": cls.get("reason", "")}, "llm",
                                provider=cls.get("provider", ""),
                                model=cls.get("model", "")):
                    return
        except Exception as exc:
            ctx.session.emit("ERROR", {"detail": f"llm_classify: {exc}"[:200]})
        # Not a deployed protocol: generate a synthetic response.
        try:
            res = await responder.respond(ctx, prefix)
            if res:
                await ctx.send(res["data"])
                ctx.prefix = b""
                turns = 1
                while turns < max(1, int(getattr(responder, "max_turns", 1))):
                    more = await ctx.read(4096, timeout=5)
                    if not more:
                        break
                    res2 = await responder.respond(ctx, more)
                    if not res2:
                        break
                    await ctx.send(res2["data"])
                    turns += 1
                return
        except Exception as exc:
            ctx.session.emit("ERROR", {"detail": f"llm_unknown: {exc}"[:200]})

    kind = _pick(ctx.persona.id, ctx.dest_port)
    ctx.session.service = kind if kind not in ("banner", "silent", "sshish") else "generic"
    ctx.session.emit("PROBE", {"detail": "generic_port_profile", "kind": kind,
                               "port": ctx.dest_port, "prefix_b64": b64e(prefix[:48])})
    if kind == "silent":
        await ctx.sleep(1.5)
        return
    if kind == "banner":
        await ctx.send(f"220 {ctx.persona.hostname}.{ctx.persona.domain} ESMTP ready\r\n")
        await ctx.sleep(0.5)
        return
    if kind == "sshish":
        await ctx.send(ctx.persona.ssh_banner + "\r\n")
        await ctx.sleep(0.5)
        return
    handler = router.handler_for(kind)
    if handler is not None:
        await handler(ctx)


def register(reg):
    reg.register_default(generic_handler)
