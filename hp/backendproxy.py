"""Raw TCP proxy from a honeypot session to a dynamic real backend."""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("hp.backendproxy")


async def try_backend(ctx, service: str, *, prefix: bytes | None = None,
                      reason: str = "auto") -> bool:
    """Start/reuse a dynamic real backend and proxy this connection to it.

    Returns False when no backend is configured or the start failed, so the
    caller can fall back to a protocol simulator.
    """
    mgr = getattr(ctx.core, "dynbackends", None)
    if mgr is None or not service:
        return False
    try:
        service = mgr.resolve(ctx.dest_port, service)
        if not mgr.enabled_for(service, ctx.dest_port):
            return False
    except Exception:
        return False
    try:
        loop = asyncio.get_running_loop()
        endpoint = await asyncio.wait_for(
            loop.run_in_executor(None, mgr.ensure, service), timeout=25)
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"backend start failed: {exc}"[:200],
                                   "backend_service": service})
        return False
    if not endpoint:
        return False
    try:
        mgr.touch(service)
    except Exception:
        pass
    return await proxy_to_backend(ctx, endpoint, prefix=prefix, reason=reason)


async def proxy_to_backend(ctx, endpoint: dict, *, prefix: bytes | None = None,
                           reason: str = "dynamic") -> bool:
    """Pipe the client to a real backend. Returns True once connected.

    ``prefix`` is data already consumed by the dispatcher (SSH/HTTP first
    bytes); it is replayed to the backend before the bidirectional pipe.
    """
    host = endpoint.get("host")
    port = int(endpoint.get("port") or 0)
    if not host or not port:
        return False
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=6)
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"backend connect failed: {exc}"[:200],
                                   "backend": endpoint.get("container", "")})
        return False
    pre = ctx.prefix if prefix is None else prefix
    ctx.prefix = b""
    try:
        if pre:
            writer.write(pre)
            await writer.drain()
        ctx.session.service = endpoint.get("service") or ctx.session.service
        ctx.session.emit("PROBE", {
            "kind": "real_backend", "reason": reason,
            "backend": endpoint.get("container", ""),
            "backend_host": host, "backend_port": port,
            "image": endpoint.get("image", ""),
        })
        async def client_to_backend():
            while True:
                data = await ctx.read(65536, timeout=600)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        async def backend_to_client():
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ctx.send(data)
        await asyncio.gather(client_to_backend(), backend_to_client())
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"backend pipe: {exc}"[:200]})
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    return True
