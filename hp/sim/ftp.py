"""FTP simulator (banner, auth capture, PASV/PORT data channels, virtual FS)."""
from __future__ import annotations

import asyncio
import os
import time

from ..guard_log import note
from ..guards import BODY_SLOTS, busy
from ..util import rand_id, sanitize_filename, sha256_hex
from .base import Ctx


def _fmt_ls(name, entry):
    isdir = entry["type"] == "dir"
    perm = ("drwxr-xr-x" if isdir else "-rw-r--r--")
    size = 4096 if isdir else len(entry.get("content", b""))
    ts = time.strftime("%b %d %H:%M", time.localtime(entry.get("mtime", time.time())))
    owner = entry.get("owner", "ftp")
    group = entry.get("group", "ftp")
    return f"{perm}    1 {owner:<8} {group:<8} {size:>8} {ts} {name}"


class FTPSession:
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.user = None
        self.logged_in = False
        self.cwd = "/"
        self.type = "A"
        self.pasv_server = None
        self.pasv_future = None
        self.rename_from = None
        self.public_ip = str(ctx.settings.get("public_ip", "127.0.0.1"))

    async def reply(self, text: str):
        await self.ctx.sendline(text)

    # ---- data channels ---------------------------------------------------
    async def open_pasv(self) -> int:
        await self.close_data()
        lo, hi = (self.ctx.settings.get("ftp_pasv_ports") or [50000, 50100])[:2]
        loop = asyncio.get_running_loop()
        for port in range(int(lo), int(hi)):
            try:
                fut = loop.create_future()

                async def on_client(r, w, fut=fut):
                    peer = w.get_extra_info("peername")
                    if peer and peer[0] == self.ctx.session.source_ip and not fut.done():
                        fut.set_result((r, w))
                    else:
                        w.close()

                server = await asyncio.start_server(on_client, "0.0.0.0", port)
                self.pasv_server = server
                self.pasv_future = fut
                return port
            except OSError:
                continue
        raise OSError("no free pasv port")

    async def wait_data(self, timeout=20.0):
        if self.pasv_future is None:
            return None, None
        try:
            return await asyncio.wait_for(self.pasv_future, timeout)
        except asyncio.TimeoutError:
            return None, None

    async def close_data(self):
        if self.pasv_server:
            self.pasv_server.close()
            try:
                await self.pasv_server.wait_closed()
            except Exception:
                pass
            self.pasv_server = None
        fut, self.pasv_future = self.pasv_future, None
        if fut is not None:
            if not fut.done():
                fut.cancel()
            elif not fut.cancelled():
                fut.result()[1].close()

    async def send_data(self, data: bytes):
        r, w = await self.wait_data()
        if not w:
            await self.reply("425 No data connection")
            await self.close_data()
            return False
        try:
            w.write(data)
            await asyncio.wait_for(w.drain(), 10)
            self.ctx.session.add_bytes(outb=len(data))
        except Exception:
            pass
        w.close()
        await self.close_data()
        return True

    async def recv_data(self) -> bytes:
        r, w = await self.wait_data()
        if not r:
            await self.close_data()
            return b""
        try:
            data = await asyncio.wait_for(r.readexactly(1024*1024+1), 20)
            note(self.ctx.core, "ftp_limit", "tcp", self.ctx.dest_port)
            self.ctx.session.add_bytes(inb=len(data))
            data = b""
        except asyncio.IncompleteReadError as exc:
            data = exc.partial
            self.ctx.session.add_bytes(inb=len(data))
        except (asyncio.TimeoutError, OSError):
            data = b""
        try:
            w.close()
        except Exception:
            pass
        await self.close_data()
        return data

    # ---- commands --------------------------------------------------------
    async def handle(self, cmd: str, arg: str) -> bool:
        ctx = self.ctx
        persona = ctx.persona
        fs = persona.fs
        cmd = cmd.upper()
        if cmd == "USER":
            self.user = arg
            await self.reply("331 Please specify the password.")
        elif cmd == "PASS":
            pw = arg
            if ctx.session.login(self.user or "", pw, service="ftp"):
                self.logged_in = True
                self.ctx.session.meta["ftp_user"] = self.user
                await self.reply("230 Login successful.")
            else:
                self.logged_in = False
                await self.reply("530 Login incorrect.")
        elif cmd in ("SYST",):
            await self.reply("215 UNIX Type: L8")
        elif cmd == "FEAT":
            await self.ctx.send("211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")
        elif cmd == "OPTS":
            await self.reply("200 Always in UTF8 mode.")
        elif cmd == "PWD" or cmd == "XPWD":
            await self.reply(f'257 "{self.cwd}" is the current directory')
        elif cmd == "CWD":
            p = _resolve(self.cwd, arg)
            if fs.isdir(p):
                self.cwd = p
                await self.reply("250 Directory successfully changed.")
            else:
                await self.reply("550 Failed to change directory.")
        elif cmd == "CDUP":
            self.cwd = _resolve(self.cwd, "..")
            await self.reply("250 Directory successfully changed.")
        elif cmd == "TYPE":
            self.type = arg.upper()[:1] or "A"
            await self.reply("200 Switching to Binary mode.")
        elif cmd in ("PASV", "EPSV"):
            try:
                port = await self.open_pasv()
            except OSError:
                await self.reply("425 Can't open passive connection")
                return True
            if cmd == "EPSV":
                await self.reply(f"229 Entering Extended Passive Mode (|||{port}|)")
            else:
                ip = self.public_ip.split(".")
                if len(ip) != 4:
                    ip = ["127", "0", "0", "1"]
                p1, p2 = port // 256, port % 256
                await self.reply(f"227 Entering Passive Mode ({','.join(ip)},{p1},{p2}).")
        elif cmd == "LIST":
            entries = fs.listdir(self.cwd)
            lines = [ _fmt_ls(e["name"], e) for e in entries ]
            data = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode()
            await self.reply("150 Here comes the directory listing.")
            if await self.send_data(data):
                await self.reply("226 Directory send OK.")
            ctx.session.emit("FILE", {"action": "list", "path": self.cwd, "count": len(entries)})
        elif cmd == "NLST":
            names = [e["name"] for e in fs.listdir(self.cwd)]
            await self.reply("150 Here comes the directory listing.")
            if await self.send_data(("\r\n".join(names) + ("\r\n" if names else "")).encode()):
                await self.reply("226 Directory send OK.")
        elif cmd == "SIZE":
            p = _resolve(self.cwd, arg)
            e = fs.entries.get(p)
            if e and e["type"] == "file":
                await self.reply(f"213 {len(e.get('content', b''))}")
            else:
                await self.reply("550 Could not get file size.")
        elif cmd == "MDTM":
            p = _resolve(self.cwd, arg)
            e = fs.entries.get(p)
            if e:
                await self.reply("213 " + time.strftime("%Y%m%d%H%M%S", time.gmtime(e.get("mtime", time.time()))))
            else:
                await self.reply("550 Could not get file modification time.")
        elif cmd == "RETR":
            p = _resolve(self.cwd, arg)
            e = fs.entries.get(p)
            if not e or e["type"] != "file":
                await self.reply("550 Failed to open file.")
                return True
            data = e.get("content", b"")
            ctx.session.file_access(p, "read", lure_id=e.get("lure_id"), size=len(data),
                                    content_sha256=sha256_hex(data))
            await self.reply("150 Opening BINARY mode data connection.")
            if await self.send_data(data):
                await self.reply("226 Transfer complete.")
        elif cmd in ("STOR", "APPE"):
            if not BODY_SLOTS.acquire(blocking=False):
                note(ctx.core, "body_busy", "tcp", ctx.dest_port)
                await self.close_data()
                await self.reply("452 Insufficient resources")
                return True
            try:
                filename = sanitize_filename(arg)
                await self.reply("150 Ok to send data.")
                data = await self.recv_data()
                if not data or busy(ctx.core) or getattr(ctx.session, "exhausted", False) is True:
                    await self.reply("426 Transfer aborted.")
                    return True
                sha = sha256_hex(data)
                uid = rand_id("upl_", 16)
                dest = ctx.core.paths.quarantine / f"{uid}.bin"
                try:
                    dest.write_bytes(data)
                    os.chmod(dest, 0o600)
                except Exception:
                    pass
                ctx.session.upload(filename, data, sha, str(dest), {"via": "ftp"})
                fs.write(_resolve(self.cwd, filename), data)
                await self.reply("226 Transfer complete.")
            finally:
                BODY_SLOTS.release()
        elif cmd == "DELE":
            p = _resolve(self.cwd, arg)
            fs.remove(p)
            await self.reply("250 Delete operation successful.")
        elif cmd == "MKD":
            p = _resolve(self.cwd, arg)
            fs.add_dir(p)
            await self.reply(f'257 "{p}" created')
        elif cmd == "RMD":
            p = _resolve(self.cwd, arg)
            fs.remove(p)
            await self.reply("250 Remove directory operation successful.")
        elif cmd == "RNFR":
            self.rename_from = _resolve(self.cwd, arg)
            await self.reply("350 Ready for RNTO.")
        elif cmd == "RNTO":
            if self.rename_from and fs.rename(self.rename_from, _resolve(self.cwd, arg)):
                await self.reply("250 Rename successful.")
            else:
                await self.reply("550 RNFR command failed.")
        elif cmd == "REST":
            await self.reply("350 Restart position accepted (0).")
        elif cmd == "NOOP":
            await self.reply("200 NOOP ok.")
        elif cmd == "ALLO":
            await self.reply("202 ALLO command ignored.")
        elif cmd == "HELP":
            await self.reply("214-The following commands are recognized.\r\n USER PASS SYST FEAT PWD CWD TYPE PASV LIST NLST SIZE MDTM RETR STOR DELE MKD RMD RNFR RNTO QUIT\r\n214 Help OK.")
        elif cmd == "QUIT":
            await self.reply("221 Goodbye.")
            return False
        elif cmd in ("AUTH", "PBSZ", "PROT"):
            await self.reply("502 Command not implemented.")
        elif cmd == "PORT":
            await self.reply("200 PORT command successful.")
        elif cmd == "EPRT":
            await self.reply("200 EPRT command successful.")
        else:
            await self.reply("500 Unknown command.")
        return True


def _resolve(cwd: str, arg: str) -> str:
    from ..persona import _norm
    if not arg:
        return cwd
    if arg.startswith("/"):
        return _norm(arg)
    return _norm(cwd.rstrip("/") + "/" + arg)


async def ftp_handler(ctx: Ctx):
    persona = ctx.persona
    if persona.shell_mode == "powershell":
        await ctx.sendline("220 Microsoft FTP Service")
    elif persona.id == "P-IOT":
        await ctx.sendline("220 (vsFTPd 3.0.5)")
    else:
        await ctx.sendline("220 (vsFTPd 3.0.5)")
    sess = FTPSession(ctx)
    try:
        while not ctx.closed:
            line = await ctx.read_line_text(timeout=300)
            if not line:
                break
            line = line.strip("\x00\r\n")
            if not line:
                continue
            if " " in line:
                cmd, arg = line.split(" ", 1)
            else:
                cmd, arg = line, ""
            if not sess.logged_in and cmd.upper() not in ("USER", "PASS", "QUIT", "AUTH", "FEAT", "SYST", "NOOP"):
                await sess.reply("530 Please login with USER and PASS.")
                continue
            if cmd.upper() == "PASS":
                ctx.session.meta["password_supplied"] = True
            keep = await sess.handle(cmd, arg)
            if not keep:
                break
    finally:
        await sess.close_data()
        ctx.session.emit("EXIT", {"reason": "ftp_disconnect"})


def register(reg):
    reg.register(21, ftp_handler, "ftp")
    reg.register(2121, ftp_handler, "ftp")
