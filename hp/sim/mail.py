"""Mail protocol simulators: SMTP, POP3, IMAP, ManageSieve."""
from __future__ import annotations

import base64
import os
import time

from ..guard_log import note
from ..guards import BODY_SLOTS, busy
from ..util import b64d, rand_id, sha256_hex
from .base import Ctx


async def _store_mail(ctx: Ctx, rcpt: str, content: bytes):
    uid = rand_id("upl_", 16)
    dest = ctx.core.paths.quarantine / f"{uid}.eml"
    try:
        dest.write_bytes(content)
        os.chmod(dest, 0o600)
    except Exception:
        pass
    ctx.session.upload(f"message-{uid}.eml", content, sha256_hex(content), str(dest),
                       {"via": "smtp", "rcpt": rcpt})


async def smtp_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.sendline(f"220 {p.hostname}.{p.domain} ESMTP Postfix (Ubuntu)")
    mail_from = ""
    rcpts: list[str] = []
    authed = False
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=600)
        if not line:
            break
        line = line.strip("\x00\r\n")
        if not line:
            continue
        up = line.upper()
        if up.startswith("EHLO") or up.startswith("HELO"):
            host = line.split(" ", 1)[1] if " " in line else "unknown"
            ctx.set_client_fp(f"smtp:{host[:60]}")
            await ctx.send(f"250-{p.hostname}.{p.domain}\r\n250-PIPELINING\r\n250-SIZE 1048576\r\n"
                           f"250-ETRN\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n"
                           f"250-8BITMIME\r\n250-DSN\r\n250 SMTPUTF8\r\n")
        elif up.startswith("AUTH LOGIN"):
            await ctx.sendline("334 VXNlcm5hbWU6")
            u = (await ctx.read_line_text(timeout=120)).strip()
            await ctx.sendline("334 UGFzc3dvcmQ6")
            pw = (await ctx.read_line_text(timeout=120)).strip()
            try:
                user = b64d(u).decode("utf-8", "replace")
                password = b64d(pw).decode("utf-8", "replace")
            except Exception:
                user, password = u, pw
            if ctx.session.login(user, password, service="smtp"):
                authed = True
                await ctx.sendline("235 2.7.0 Authentication successful")
            else:
                authed = False
                await ctx.sendline("535 5.7.8 Error: authentication failed")
        elif up.startswith("AUTH PLAIN"):
            parts = line.split(" ", 2)
            blob = parts[2] if len(parts) > 2 else (await ctx.read_line_text()).strip()
            try:
                raw = b64d(blob)
                fields = raw.split(b"\x00")
                user = fields[-2].decode("utf-8", "replace") if len(fields) >= 2 else ""
                password = fields[-1].decode("utf-8", "replace") if fields else ""
            except Exception:
                user, password = "", ""
            if user or password:
                if ctx.session.login(user, password, service="smtp"):
                    authed = True
                    await ctx.sendline("235 2.7.0 Authentication successful")
                else:
                    authed = False
                    await ctx.sendline("535 5.7.8 Error: authentication failed")
            else:
                await ctx.sendline("535 5.7.8 Error: authentication failed")
        elif up.startswith("MAIL FROM:"):
            mail_from = line[10:].strip().strip("<>")
            rcpts = []
            await ctx.sendline("250 2.1.0 Ok")
        elif up.startswith("RCPT TO:"):
            if len(rcpts) >= 100:
                note(ctx.core, "smtp_limit", "tcp", ctx.dest_port)
                await ctx.sendline("452 Too many recipients")
                continue
            rcpts.append(line[8:].strip().strip("<>"))
            await ctx.sendline("250 2.1.5 Ok")
        elif up == "DATA":
            if not BODY_SLOTS.acquire(blocking=False):
                note(ctx.core, "body_busy", "tcp", ctx.dest_port)
                await ctx.sendline("452 Insufficient resources")
                return
            try:
                await ctx.sendline("354 End data with <CR><LF>.<CR><LF>")
                chunks = []
                total = 0
                while True:
                    dl = await ctx.read_line_text(timeout=120)
                    if not ctx.line_complete:
                        note(ctx.core, "smtp_incomplete", "tcp", ctx.dest_port)
                        return
                    if dl.strip("\r") == ".":
                        break
                    chunks.append(dl + "\r\n")
                    total += len(dl.encode())+2
                    if total > 1024 * 1024 or len(chunks) > 8192:
                        note(ctx.core, "smtp_limit", "tcp", ctx.dest_port)
                        await ctx.sendline("552 Message too large")
                        return
                content = ("Received: from %s\r\nFrom: %s\r\nTo: %s\r\nSubject: (no subject)\r\n\r\n" %
                           (ctx.session.source_ip, mail_from, ", ".join(rcpts)) + "".join(chunks)).encode()
                if busy(ctx.core):
                    return
                await _store_mail(ctx, ",".join(rcpts), content)
                await ctx.sendline("250 2.0.0 Ok: queued as " + rand_id("", 10).upper())
                del content, chunks
            finally:
                BODY_SLOTS.release()
        elif up == "STARTTLS":
            await ctx.sendline("454 4.7.0 TLS not available due to local problem")
        elif up == "RSET":
            mail_from, rcpts = "", []
            await ctx.sendline("250 2.0.0 Ok")
        elif up == "NOOP":
            await ctx.sendline("250 2.0.0 Ok")
        elif up == "VRFY":
            await ctx.sendline("252 2.0.0 Cannot VRFY user")
        elif up == "QUIT":
            await ctx.sendline("221 2.0.0 Bye")
            break
        else:
            await ctx.sendline("502 5.5.2 Error: command not recognized")
    ctx.session.emit("EXIT", {"reason": "smtp_disconnect"})


async def pop3_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.sendline(f"+OK Dovecot ready.")
    user = ""
    authed = False
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=600)
        if not line:
            break
        parts = line.strip().split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""
        if (not authed and cmd not in ("USER", "PASS", "CAPA", "AUTH", "STLS",
                                       "QUIT", "NOOP", "RSET")):
            await ctx.sendline("-ERR Authorization required.")
            continue
        if cmd == "USER":
            user = arg
            await ctx.sendline("+OK")
        elif cmd == "PASS":
            if ctx.session.login(user, arg, service="pop3"):
                authed = True
                await ctx.sendline("+OK Logged in.")
            else:
                authed = False
                await ctx.sendline("-ERR [AUTH] Authentication failed.")
        elif cmd == "CAPA":
            await ctx.send("+OK Capability list follows\r\nTOP\r\nUSER\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSTLS\r\n.\r\n")
        elif cmd == "STAT":
            await ctx.sendline("+OK 3 4212")
        elif cmd == "LIST":
            if arg:
                await ctx.sendline("+OK 1 1420")
            else:
                await ctx.send("+OK 3 messages:\r\n1 1420\r\n2 1680\r\n3 1112\r\n.\r\n")
        elif cmd == "UIDL":
            await ctx.send("+OK\r\n1 0000001a1b2c3d4e\r\n2 0000002f3a4b5c6d\r\n3 0000003e5f607182\r\n.\r\n")
        elif cmd in ("RETR", "TOP"):
            await ctx.send("+OK 1420 octets\r\n"
                           "Return-Path: <it@corp.local>\r\nFrom: IT Support <it@corp.local>\r\n"
                           "To: admin@corp.local\r\nSubject: VPN access renewal\r\nDate: Thu, 10 Dec 2026 09:12:00 +0800\r\n\r\n"
                           "Your VPN account will expire in 7 days. Contact helpdesk.\r\n.\r\n")
        elif cmd == "DELE":
            await ctx.sendline("+OK Marked for deletion.")
        elif cmd == "NOOP":
            await ctx.sendline("+OK")
        elif cmd == "RSET":
            await ctx.sendline("+OK")
        elif cmd == "STLS":
            await ctx.sendline("-ERR TLS not available.")
        elif cmd == "QUIT":
            await ctx.sendline("+OK Logging out.")
            break
        elif cmd == "AUTH":
            await ctx.sendline("-ERR AUTH not supported.")
        else:
            await ctx.sendline("-ERR Unknown command.")
    ctx.session.emit("EXIT", {"reason": "pop3_disconnect"})


async def imap_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.sendline("* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot ready.")
    authed = False
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=600)
        if not line:
            break
        line = line.strip("\x00\r\n")
        if not line:
            continue
        parts = line.split(" ", 2)
        tag = parts[0]
        cmd = parts[1].upper() if len(parts) > 1 else ""
        rest = parts[2] if len(parts) > 2 else ""
        if not authed and cmd in ("LIST", "SELECT", "EXAMINE", "FETCH", "SEARCH",
                                  "STORE", "ENABLE"):
            await ctx.sendline(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.")
            continue
        if cmd == "CAPABILITY":
            await ctx.send("* CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ AUTH=PLAIN\r\n")
            await ctx.sendline(f"{tag} OK Pre-login capabilities listed.")
        elif cmd == "LOGIN":
            toks = _imap_tokens(rest)
            u = toks[0] if toks else ""
            pw = toks[1] if len(toks) > 1 else ""
            if ctx.session.login(u, pw, service="imap"):
                authed = True
                await ctx.sendline(f"{tag} OK [CAPABILITY IMAP4rev1] Logged in")
            else:
                authed = False
                await ctx.sendline(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.")
        elif cmd == "AUTHENTICATE":
            mech = rest.strip().upper()
            if mech == "PLAIN":
                await ctx.send("+ \r\n")
                blob = (await ctx.read_line_text(timeout=120)).strip()
                try:
                    fields = b64d(blob).split(b"\x00")
                    u = fields[-2].decode("utf-8", "replace") if len(fields) >= 2 else ""
                    pw = fields[-1].decode("utf-8", "replace") if fields else ""
                except Exception:
                    u, pw = "", ""
                if ctx.session.login(u, pw, service="imap"):
                    authed = True
                    await ctx.sendline(f"{tag} OK Logged in")
                else:
                    authed = False
                    await ctx.sendline(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.")
            else:
                await ctx.sendline(f"{tag} NO Unsupported authentication mechanism.")
        elif cmd == "LIST":
            await ctx.send('* LIST (\\HasNoChildren) "." "INBOX"\r\n'
                           '* LIST (\\HasChildren) "." "Archive"\r\n'
                           '* LIST (\\HasChildren) "." "Sent"\r\n')
            await ctx.sendline(f"{tag} OK List completed.")
        elif cmd == "SELECT" or cmd == "EXAMINE":
            await ctx.send("* 42 EXISTS\r\n* 1 RECENT\r\n* OK [UNSEEN 3] First unseen.\r\n"
                           "* OK [UIDVALIDITY 1699900000] UIDs valid\r\n* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n")
            await ctx.sendline(f"{tag} OK [READ-WRITE] Select completed.")
        elif cmd == "FETCH":
            await ctx.send("* 1 FETCH (UID 101 FLAGS (\\Seen) RFC822.SIZE 1420 BODY[] {1420}\r\n"
                           "Return-Path: <it@corp.local>\r\nSubject: VPN access renewal\r\n\r\nYour VPN account will expire soon.\r\n)\r\n")
            await ctx.sendline(f"{tag} OK Fetch completed.")
        elif cmd == "SEARCH":
            await ctx.send("* SEARCH 1 2 3\r\n")
            await ctx.sendline(f"{tag} OK Search completed.")
        elif cmd == "STORE":
            await ctx.sendline(f"{tag} OK Store completed.")
        elif cmd == "NOOP":
            await ctx.sendline(f"{tag} OK NOOP completed.")
        elif cmd == "LOGOUT":
            await ctx.send("* BYE Logging out\r\n")
            await ctx.sendline(f"{tag} OK Logout completed.")
            break
        elif cmd == "ID":
            await ctx.send('* ID ("name" "Dovecot")\r\n')
            await ctx.sendline(f"{tag} OK ID completed.")
        elif cmd == "STARTTLS":
            await ctx.sendline(f"{tag} NO TLS not available.")
        elif cmd == "ENABLE":
            await ctx.sendline(f"{tag} OK ENABLE completed.")
        else:
            await ctx.sendline(f"{tag} BAD Error in IMAP command.")
    ctx.session.emit("EXIT", {"reason": "imap_disconnect"})


def _imap_tokens(rest: str) -> list[str]:
    out = []
    i = 0
    while i < len(rest):
        if rest[i] == '"':
            j = i + 1
            buf = ""
            while j < len(rest):
                if rest[j] == "\\" and j + 1 < len(rest):
                    buf += rest[j + 1]; j += 2; continue
                if rest[j] == '"':
                    break
                buf += rest[j]; j += 1
            out.append(buf)
            i = j + 1
        elif rest[i] == " ":
            i += 1
        else:
            j = rest.find(" ", i)
            if j == -1:
                j = len(rest)
            out.append(rest[i:j])
            i = j + 1
    return out


async def sieve_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.send('"IMPLEMENTATION" "Dovecot Pigeonhole"\r\n'
                   '"SIEVE" "fileinto reject envelope encoded-character vacation subaddress comparator-i;ascii-numeric relational regex imap4flags copy include variables body enotify environment mailbox date index ihave duplicate mime foreverypart extracttext"\r\n'
                   '"NOTIFY" "mailto"\r\n'
                   '"SASL" "PLAIN"\r\n'
                   '"STARTTLS"\r\n'
                   '"VERSION" "1.0"\r\n')
    await ctx.sendline('OK "Dovecot ready."')
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=600)
        if not line:
            break
        parts = line.strip().split(" ", 2)
        cmd = parts[0].upper()
        if cmd == "CAPABILITY":
            await ctx.sendline('"IMPLEMENTATION" "Dovecot Pigeonhole"')
            await ctx.sendline('"SIEVE" "fileinto reject envelope"')
            await ctx.sendline('OK "Capability completed."')
        elif cmd == "AUTHENTICATE":
            rest = line.strip()[len("AUTHENTICATE"):].strip()
            mech = rest.split(" ", 1)[0].strip('"').upper()
            if mech == "PLAIN":
                blob = rest.split(" ", 1)[1] if " " in rest else ""
                if blob.strip('"'):
                    try:
                        fields = b64d(blob.strip('"')).split(b"\x00")
                        u = fields[-2].decode("utf-8", "replace") if len(fields) >= 2 else ""
                        pw = fields[-1].decode("utf-8", "replace") if fields else ""
                        ok = ctx.session.login(u, pw, service="managesieve")
                    except Exception:
                        ok = False
                else:
                    ok = False
                if ok:
                    await ctx.sendline('OK "Authentication successful."')
                else:
                    await ctx.sendline('NO "Authentication failed."')
            else:
                await ctx.sendline('NO "Authentication failed."')
        elif cmd == "LOGOUT":
            await ctx.sendline('OK "Logout completed."')
            break
        elif cmd == "NOOP":
            await ctx.sendline('OK "NOOP completed."')
        else:
            await ctx.sendline('NO "Unknown command."')
    ctx.session.emit("EXIT", {"reason": "sieve_disconnect"})


def register(reg):
    reg.register(25, smtp_handler, "smtp")
    reg.register(465, smtp_handler, "smtp")
    reg.register(587, smtp_handler, "smtp")
    reg.register(110, pop3_handler, "pop3")
    reg.register(995, pop3_handler, "pop3")
    reg.register(143, imap_handler, "imap")
    reg.register(993, imap_handler, "imap")
    reg.register(4190, sieve_handler, "managesieve")
