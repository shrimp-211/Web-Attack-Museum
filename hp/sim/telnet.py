"""Telnet simulator with login capture and a virtual shell."""
from __future__ import annotations

import asyncio
import re

from ..shell import PowerShell, VirtualShell
from ..util import sha256_hex
from .base import Ctx

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def _strip_iac(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == IAC and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd in (WILL, WONT, DO, DONT) and i + 2 < len(data):
                i += 3
                continue
            if cmd == SB:
                j = data.find(bytes([IAC, SE]), i + 2)
                i = (j + 2) if j != -1 else len(data)
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


async def _negotiate(ctx: Ctx, data: bytes) -> bytes:
    """Refuse all telnet options, return stripped user data."""
    resp = bytearray()
    i = 0
    while i < len(data):
        if data[i] == IAC and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd == WILL and i + 2 < len(data):
                resp += bytes([IAC, DONT, data[i + 2]])
                i += 3
                continue
            if cmd == DO and i + 2 < len(data):
                resp += bytes([IAC, WONT, data[i + 2]])
                i += 3
                continue
            if cmd == SB:
                j = data.find(bytes([IAC, SE]), i + 2)
                i = (j + 2) if j != -1 else len(data)
                continue
            i += 2
            continue
        i += 1
    if resp:
        await ctx.send(bytes(resp))
    return _strip_iac(data)


async def telnet_handler(ctx: Ctx):
    persona = ctx.persona
    host = persona.hostname
    await ctx.send(b"\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x18\xff\xfb\x20")  # ECHO, NAWS, TERM-TYPE, TSPEED
    if persona.id == "P-IOT":
        await ctx.send(f"\r\n\r\nBusyBox v1.36.1 (2023-11-14 11:22:33 UTC) built-in shell (ash)\r\n\r\n")
    else:
        await ctx.send(f"\r\n{persona.os_name} {persona.os_version} {host} ttyS0\r\n\r\n")
    await ctx.sleep(0.3)
    ok = False
    for _attempt in range(3):
        await ctx.send(f"{host} login: ")
        raw = await ctx.read(2048, timeout=60)
        raw = await _negotiate(ctx, raw)
        username = raw.decode("utf-8", "replace").strip().split("\n")[0].strip()
        username = re.sub(r"[\x00-\x1f]", "", username)
        await ctx.send("Password: ")
        raw = await ctx.read(2048, timeout=60)
        password = re.sub(r"[\x00-\x1f]", "", raw.decode("utf-8", "replace").strip().split("\n")[0])
        if not username and not password:
            break
        if ctx.session.login(username, password, service="telnet"):
            ok = True
            break
        await ctx.sendline("\r\nLogin incorrect")
        await ctx.sleep(0.4)
    if not ok:
        return
    await ctx.sendline("")
    await ctx.sendline(f"Last login: {_last_login()} from 10.10.10.100")
    if persona.shell_mode == "powershell":
        shell = PowerShell(persona, username or "Administrator")
    else:
        shell = VirtualShell(persona, username or "admin")
    await ctx.sendline(shell.motd() if persona.id != "P-IOT" else "")
    while not ctx.closed:
        await ctx.send(shell.prompt())
        line = await ctx.read_line_text(timeout=600)
        if line is None:
            break
        cmd = line.strip("\x00\r\n")
        if not cmd:
            continue
        if cmd.lower() in ("exit", "logout", "quit"):
            await ctx.sendline("logout")
            break
        out = shell.execute(cmd)
        if out == "__EXIT__\n" or out == "__EXIT__":
            break
        from ..analyzer import map_attack
        ctx.session.command(cmd, out, map_attack(cmd))
        for a in shell.accesses:
            ctx.session.file_access(a["path"], a["action"], lure_id=a.get("lure_id"),
                                    size=a.get("size", 0), content_sha256=a.get("sha256"))
        shell.accesses.clear()
        if out:
            await ctx.send(out.replace("\n", "\r\n"))
    ctx.session.emit("EXIT", {"reason": "telnet_logout"})


def _last_login() -> str:
    import time
    return time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(time.time() - 86400 * 2))


def register(reg):
    reg.register(23, telnet_handler, "telnet")
    reg.register(2323, telnet_handler, "telnet")
