"""Raw TCP proxy from a honeypot session to a dynamic real backend."""
from __future__ import annotations

import asyncio

from .backend_profiles import defaults


async def try_backend(ctx, service: str, *, prefix: bytes | None = None,
                      reason: str = "auto") -> bool:
    """Only fall back to simulation before a backend has consumed the stream."""
    mgr = getattr(ctx.core, "dynbackends", None)
    if mgr is None or not service:
        return False
    service = mgr.resolve(ctx.dest_port, service)
    if not mgr.enabled_for(service, ctx.dest_port) or not mgr.acquire(service):
        return False
    try:
        try:
            endpoint = await asyncio.wait_for(
                asyncio.to_thread(mgr.ensure, service), mgr.policy["acquire_timeout"])
        except Exception as exc:
            ctx.session.emit("ERROR", {"detail": "backend start failed: " + type(exc).__name__,
                                       "backend_service": service})
            return False
        if not endpoint:
            return False
        return await proxy_to_backend(ctx, endpoint, prefix=prefix, reason=reason,
                                      policy=mgr.policy)
    finally:
        mgr.release(service)


async def proxy_to_backend(ctx, endpoint: dict, *, prefix: bytes | None = None,
                           reason: str = "dynamic", policy: dict | None = None) -> bool:
    """Replay the pre-read prefix once. A client FIN still allows a final reply."""
    host = endpoint.get("host")
    port = int(endpoint.get("port") or 0)
    if not host or not port:
        return False
    policy = policy or defaults()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), policy["connect_timeout"])
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"backend connect failed: {exc}"[:200],
                                   "backend": endpoint.get("container", "")})
        return False

    pre = ctx.prefix if prefix is None else prefix
    ctx.prefix = b""
    idle, size = policy["proxy_idle_timeout"], policy["buffer_bytes"]
    clock = asyncio.get_running_loop().time
    last_io = clock()

    async def upstream():
        nonlocal last_io
        while True:
            data = await ctx.read(size, timeout=idle)
            if not data:
                if ctx.closed or getattr(ctx.session, "closed", False) or ctx.reader.exception():
                    return
                if not ctx.reader.at_eof() and clock() - last_io < idle:
                    continue
                if writer.can_write_eof():
                    writer.write_eof()
                return
            last_io = clock()
            writer.write(data)
            await writer.drain()

    async def downstream():
        nonlocal last_io
        while not ctx.closed:
            data = await reader.read(size)
            if not data:
                return
            last_io = clock()
            await ctx.send(data)

    pending = set()
    try:
        if pre:
            writer.write(pre)
            await asyncio.wait_for(writer.drain(), idle)
        ctx.session.service = endpoint.get("service") or ctx.session.service
        ctx.session.emit("PROBE", {
            "kind": "real_backend", "reason": reason,
            "backend": endpoint.get("container", ""),
            "backend_host": host, "backend_port": port,
            "image": endpoint.get("image", ""),
        })
        reply = asyncio.create_task(downstream())
        pending = {asyncio.create_task(upstream()), reply}
        while reply in pending:
            left = idle - (clock() - last_io)
            if left <= 0:
                break
            done, pending = await asyncio.wait(pending, timeout=left,
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            if ctx.closed or getattr(ctx.session, "closed", False):
                break
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"backend pipe: {exc}"[:200]})
    finally:
        for task in pending:
            task.cancel()
        writer.close()
        await asyncio.gather(*pending, return_exceptions=True)
        try:
            await asyncio.wait_for(writer.wait_closed(), policy["connect_timeout"])
        except (OSError, asyncio.TimeoutError):
            pass
    return True
