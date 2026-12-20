"""Route a detected SSH client on an unknown port to the local SSH simulator."""
from __future__ import annotations

import asyncio

from .base import Ctx

UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 2222


async def ssh_proxy_handler(ctx: Ctx):
    prefix = ctx.prefix
    ctx.prefix = b""
    try:
        # Do not send data to an unrelated process if our listener is disabled
        # or failed to bind (including isolated --test-port runs).
        server = getattr(ctx.core, "ssh_server", None)
        if not server or not any(listener.bound_port == UPSTREAM_PORT and listener.is_alive()
                                 and not listener.stop_event.is_set() for listener in server.listeners):
            raise ConnectionRefusedError
        r, w = await asyncio.wait_for(
            asyncio.open_connection(UPSTREAM_HOST, UPSTREAM_PORT), 5)
    except Exception:
        # Upstream unavailable: keep a plausible SSH refusal.
        await ctx.send(ctx.persona.ssh_banner + "\r\n")
        await ctx.sleep(0.5)
        return
    ctx.session.emit("PROBE", {"kind": "ssh_proxy", "upstream": "127.0.0.1:2222"})
    try:
        header = (f"PROXY TCP4 {ctx.session.source_ip} 127.0.0.1 "
                  f"{ctx.session.source_port} {ctx.dest_port}\r\n").encode()
        w.write(header)
        if prefix:
            w.write(prefix)
        await w.drain()

        async def client_to_upstream():
            while True:
                data = await ctx.read(65536, timeout=600)
                if not data:
                    break
                w.write(data)
                await w.drain()

        async def upstream_to_client():
            while True:
                data = await r.read(65536)
                if not data:
                    break
                await ctx.send(data)

        await asyncio.gather(client_to_upstream(), upstream_to_client())
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


def register(reg):
    # Not registered by port; router invokes it for detected SSH on unknown ports.
    pass
