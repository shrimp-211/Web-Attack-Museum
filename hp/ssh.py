"""High-interaction SSH simulator (paramiko) on dedicated direct ports."""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import socket
import struct
import threading
import time

import paramiko

from .guard_log import note
from .shell import PowerShell, VirtualShell
from .util import rand_id, sanitize_filename, sha256_hex

log = logging.getLogger("hp.ssh")

def _sf_send(chan, payload: bytes):
    chan.send(struct.pack('>I', len(payload)) + payload)

BANNER_PREFIX = "SSH-2.0-"


class _CountedChannel:
    """Count post-auth channel payloads without retaining them."""
    def __init__(self, channel, session):
        self.channel = channel
        self.session = session

    def __getattr__(self, name):
        return getattr(self.channel, name)

    def recv(self, *args, **kwargs):
        if self.session.closed or self.session.exhausted:
            return b""
        data = self.channel.recv(*args, **kwargs)
        self.session.add_bytes(inb=len(data))
        return data

    def send(self, *args, **kwargs):
        if self.session.closed or self.session.exhausted:
            raise EOFError("session limit")
        size = self.channel.send(*args, **kwargs)
        self.session.add_bytes(outb=size)
        return size


class SSHServerInterface(paramiko.ServerInterface):
    def __init__(self, core, session, persona, channel_holder, ready=None):
        self.core = core
        self.session = session
        self.persona = persona
        self.channel_holder = channel_holder
        self.ready = ready
        self.username = ""

    def check_auth_password(self, username, password):
        self.username = username
        ok = self.session.login(username, password, service="ssh")
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.username = username
        blob = key.asbytes()
        fp = hashlib.sha256(blob).hexdigest()
        ok = self.session.login(username, base64.b64encode(blob).decode(), service="ssh",
                                credential_type="ssh_publickey",
                                extra={"key_type": key.get_name(),
                                       "key_fingerprint": "SHA256:" + fp[:43]})
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_interactive(self, username, submethods=""):
        self.username = username
        return paramiko.AUTH_INTERACTIVE

    def check_auth_interactive_response(self, responses):
        values = [str(r) for r in (responses or [])]
        if self.username:
            self.session.login(self.username, "\n".join(values), service="ssh",
                               credential_type="ssh_interactive",
                               extra={"responses": values})
        return paramiko.AUTH_FAILED

    def check_auth_none(self, username):
        self.username = username
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "publickey,password,keyboard-interactive"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.channel_holder["shell"] = True
        if self.ready:
            self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.channel_holder["exec"] = command.decode("utf-8", "replace")
        if self.ready:
            self.ready.set()
        return True

    def check_channel_subsystem_request(self, channel, name):
        if name in ("sftp", "netconf"):
            self.channel_holder["subsystem"] = name
            if self.ready:
                self.ready.set()
            return True
        return False

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        return True


class SSHListener(threading.Thread):
    def __init__(self, core, port: int, *, host: str = "0.0.0.0"):
        super().__init__(name=f"hp-ssh-{port}", daemon=True)
        self.core = core
        self.port = port
        self.host = host
        self.bound_port = None
        self.slots = threading.BoundedSemaphore(24)
        self.sock: socket.socket | None = None
        self.stop_event = threading.Event()

    def run(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
            s.listen(128)
            s.settimeout(1.0)
            self.sock = s
            self.bound_port = s.getsockname()[1]
        except OSError as exc:
            log.warning("SSH listener :%d failed: %s", self.port, exc)
            return
        log.info("SSH simulator listening on :%d", self.port)
        while not self.stop_event.is_set():
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                note(self.core, "ssh_busy", "tcp", self.port)
                conn.close()
                continue
            try:
                threading.Thread(target=self._serve, args=(conn, addr), daemon=True).start()
            except RuntimeError:
                note(self.core, "ssh_busy", "tcp", self.port)
                self.slots.release()
                conn.close()
        try:
            s.close()
        except OSError:
            pass

    def stop(self):
        self.stop_event.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass

    # ---- per connection --------------------------------------------------
    def _serve(self, conn, addr):
        def expire():
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = threading.Timer(max(10, int(self.core.settings.limits.get("session_seconds", 900))), expire)
        try:
            timer.start()
            self._handle(conn, addr)
        finally:
            timer.cancel()
            conn.close()
            self.slots.release()

    def _handle(self, conn: socket.socket, addr):
        src_ip, src_port = addr[0], addr[1]
        dest_port = self.port
        # Trusted local proxy from the unknown-port dispatcher may prepend a
        # PROXY v1 header carrying the original client address.
        if src_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            try:
                conn.settimeout(2.0)
                peek = conn.recv(256, socket.MSG_PEEK)
                if peek.startswith(b"PROXY "):
                    buf = b""
                    while b"\n" not in buf and len(buf) < 256:
                        chunk = conn.recv(1)
                        if not chunk:
                            break
                        buf += chunk
                    parts = buf.decode("ascii", "replace").split()
                    if len(parts) >= 6 and parts[1].startswith("TCP"):
                        src_ip = parts[2]
                        src_port = int(parts[4])
                        dest_port = int(parts[5])
                conn.settimeout(None)
            except Exception:
                try:
                    conn.settimeout(None)
                except Exception:
                    pass
        core = self.core
        persona = core.persona_for(src_ip)
        session = core.new_session(src_ip, src_port, dest_port, "tcp", "ssh", persona)
        if session is None:
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_8.9p1\r\n")
            except OSError:
                pass
            conn.close()
            return
        session.emit("CONNECT", {"dest_port": dest_port, "service": "ssh", "ssh": True,
                                  "proxied": dest_port != self.port},
                     confidence=1.0)
        transport = None
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            transport = paramiko.Transport(conn)
            transport.banner_timeout = 20
            transport.auth_timeout = 60
            transport.add_server_key(self._host_key(persona))
            transport.local_version = persona.ssh_banner
            holder: dict = {}
            ready = threading.Event()
            iface = SSHServerInterface(core, session, persona, holder, ready)
            transport.start_server(server=iface)
            chan = transport.accept(30)
            if chan is None:
                session.emit("EXIT", {"reason": "no_channel"})
                return
            # The channel request (shell/exec/subsystem) may arrive just after
            # accept() returns; wait briefly so SFTP/NETCONF are not mistaken
            # for an interactive shell.
            ready.wait(2.0)
            try:
                session.client_fp = (transport.remote_version or "")[:120]
            except Exception:
                pass
            chan = _CountedChannel(chan, session)
            if holder.get("subsystem") == "sftp":
                self._run_sftp(session, persona, iface.username, chan)
                return
            if holder.get("subsystem") == "netconf":
                self._run_netconf(session, persona, iface.username, chan)
                return
            if "exec" in holder:
                self._run_exec(session, persona, iface.username, holder["exec"], chan)
                return
            self._run_shell(session, persona, iface.username, chan)
        except Exception as exc:
            session.emit("ERROR", {"detail": f"ssh: {exc}"[:300]})
        finally:
            try:
                if transport:
                    transport.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
            core.sessions.end(session, "ssh_disconnect")

    def _host_key(self, persona) -> paramiko.RSAKey:
        path = self.core.paths.keys / f"ssh_host_{persona.id}.key"
        if path.exists():
            try:
                return paramiko.RSAKey(filename=str(path))
            except Exception:
                pass
        key = paramiko.RSAKey.generate(2048)
        try:
            key.write_private_key_file(str(path))
            os.chmod(path, 0o600)
        except Exception:
            pass
        return key

    def _shell_obj(self, persona, username):
        if persona.shell_mode == "powershell":
            return PowerShell(persona, username or "Administrator")
        return VirtualShell(persona, username or "admin")

    def _run_exec(self, session, persona, username, command, chan):
        shell = self._shell_obj(persona, username)
        out = shell.execute(command)
        try:
            chan.send(out.replace("\n", "\r\n").encode() + b"\r\n")
            chan.send_exit_status(0)
            chan.close()
        except Exception:
            pass
        from .analyzer import map_attack
        session.command(command, out, map_attack(command))
        for a in shell.accesses:
            session.file_access(a["path"], a["action"], lure_id=a.get("lure_id"),
                                size=a.get("size", 0), content_sha256=a.get("sha256"))
        session.emit("EXIT", {"reason": "exec_session"})

    # ---- SFTP subsystem -------------------------------------------------
    @staticmethod
    def _rx(chan, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = chan.recv(n - len(buf))
            if not chunk:
                return b""
            buf += chunk
        return buf

    @staticmethod
    def _sstr(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    @classmethod
    def _attrs(cls, e: dict) -> bytes:
        size = 0 if e["type"] == "dir" else len(e.get("content", b""))
        try:
            perms = int(e.get("mode", "644"), 8)
        except Exception:
            perms = 0o644
        perms |= 0o040000 if e["type"] == "dir" else 0o100000
        mtime = int(e.get("mtime", time.time()))
        return (struct.pack(">I", 0x0F) + struct.pack(">Q", size) +
                struct.pack(">I", 0) + struct.pack(">I", 0) +
                struct.pack(">I", perms) + struct.pack(">I", mtime) + struct.pack(">I", mtime))

    @classmethod
    def _status(cls, rid: int, code: int, msg: bytes = b"") -> bytes:
        return b"\x65" + struct.pack(">I", rid) + struct.pack(">I", code) + cls._sstr(msg) + cls._sstr(b"")

    @classmethod
    def _rd_str(cls, body: bytes, off: int):
        n = struct.unpack(">I", body[off:off + 4])[0]
        off += 4
        return body[off:off + n], off + n

    @classmethod
    def _name_packet(cls, rid: int, entries: list) -> bytes:
        out = b"\x68" + struct.pack(">I", rid) + struct.pack(">I", len(entries))
        for name, e in entries:
            isdir = e["type"] == "dir"
            perm = ("d" if isdir else "-") + "rwxr-xr-x"
            size = 4096 if isdir else len(e.get("content", b""))
            long = f"{perm}    1 {e.get('owner','root'):<8} {e.get('group','root'):<8} {size:>8} " \
                   f"{time.strftime('%b %d %H:%M', time.localtime(e.get('mtime', time.time())))} {name}"
            out += cls._sstr(name.encode()) + cls._sstr(long.encode()) + cls._attrs(e)
        return out

    def _run_sftp(self, session, persona, username, chan):
        sh = VirtualShell(persona, username or "admin")
        fs = sh.fs
        handles: dict[bytes, dict] = {}
        chan.settimeout(600)
        session.emit("PROBE", {"detail": "sftp_subsystem_opened", "user": username})
        try:
            while not chan.closed:
                lb = self._rx(chan, 4)
                if len(lb) < 4:
                    break
                ln = struct.unpack(">I", lb)[0]
                if ln == 0 or ln > 1024 * 1024:
                    note(self.core, "frame_size", "tcp", session.dest_port)
                    break
                pkt = self._rx(chan, ln)
                if len(pkt) < 5:
                    break
                typ = pkt[0]
                if typ == 1:  # INIT
                    ext = (self._sstr(b"posix-rename@openssh.com") + self._sstr(b"1") +
                           self._sstr(b"statvfs@openssh.com") + self._sstr(b"2") +
                           self._sstr(b"hardlink@openssh.com") + self._sstr(b"1"))
                    _sf_send(chan, b"\x02" + struct.pack(">I", 3) + ext)
                    continue
                rid = struct.unpack(">I", pkt[1:5])[0]
                body = pkt[5:]
                try:
                    if typ in (3, 11) and len(handles) >= 32:
                        note(self.core, "sftp_limit", "tcp", session.dest_port)
                        _sf_send(chan, self._status(rid, 4))
                        continue
                    if typ == 16:  # REALPATH
                        path, _ = self._rd_str(body, 0)
                        p = sh.resolve(path.decode("utf-8", "replace"))
                        e = fs.entries.get(p, {"type": "dir", "mode": "755", "owner": "root",
                                               "group": "root", "mtime": time.time()})
                        _sf_send(chan, self._name_packet(rid, [(p, e)]))
                    elif typ in (17, 7):  # STAT / LSTAT
                        path, _ = self._rd_str(body, 0)
                        p = sh.resolve(path.decode("utf-8", "replace"))
                        e = fs.entries.get(p)
                        _sf_send(chan, b"\x69" + struct.pack(">I", rid) + self._attrs(e)) if e else _sf_send(chan, self._status(rid, 2))
                    elif typ == 11:  # OPENDIR
                        path, _ = self._rd_str(body, 0)
                        p = sh.resolve(path.decode("utf-8", "replace"))
                        if not fs.isdir(p):
                            _sf_send(chan, self._status(rid, 2)); continue
                        h = rand_id("d_", 12).encode()
                        handles[h] = {"kind": "dir", "path": p, "entries": fs.listdir(p), "done": False}
                        _sf_send(chan, b"\x66" + struct.pack(">I", rid) + self._sstr(h))
                    elif typ == 12:  # READDIR
                        h, _ = self._rd_str(body, 0)
                        st = handles.get(h)
                        if not st or st["kind"] != "dir":
                            _sf_send(chan, self._status(rid, 4)); continue
                        if st["done"]:
                            _sf_send(chan, self._status(rid, 1)); continue
                        entries = [(e["name"], e) for e in st["entries"]]
                        st["done"] = True
                        _sf_send(chan, self._name_packet(rid, entries))
                    elif typ == 3:  # OPEN
                        path, off = self._rd_str(body, 0)
                        pflags = struct.unpack(">I", body[off:off + 4])[0]
                        p = sh.resolve(path.decode("utf-8", "replace"))
                        e = fs.entries.get(p)
                        if e is None:
                            if pflags & 0x02:
                                fs.add_file(p, b"", owner=username or "admin", group=username or "admin")
                                e = fs.entries.get(p)
                            else:
                                _sf_send(chan, self._status(rid, 2)); continue
                        h = rand_id("f_", 12).encode()
                        handles[h] = {"kind": "file", "path": p, "dirty": False}
                        _sf_send(chan, b"\x66" + struct.pack(">I", rid) + self._sstr(h))
                    elif typ == 5:  # READ
                        h, off = self._rd_str(body, 0)
                        offset, length = struct.unpack(">QI", body[off:off + 12])
                        st = handles.get(h)
                        if not st or st["kind"] != "file":
                            _sf_send(chan, self._status(rid, 4)); continue
                        e = fs.entries.get(st["path"])
                        data = (e.get("content", b"") if e else b"")[offset:offset + length]
                        if e and e.get("lure_id"):
                            session.file_access(st["path"], "read", lure_id=e["lure_id"],
                                                size=len(e.get("content", b"")),
                                                content_sha256=sha256_hex(e.get("content", b"")))
                        _sf_send(chan, b"\x67" + struct.pack(">I", rid) + self._sstr(data))
                    elif typ == 6:  # WRITE
                        h, off = self._rd_str(body, 0)
                        offset = struct.unpack(">Q", body[off:off + 8])[0]; off += 8
                        data, _ = self._rd_str(body, off)
                        st = handles.get(h)
                        if not st or st["kind"] != "file":
                            _sf_send(chan, self._status(rid, 4)); continue
                        old = fs.read(st["path"]) or b""
                        if offset + len(data) > 1024 * 1024:
                            note(self.core, "sftp_limit", "tcp", session.dest_port)
                            _sf_send(chan, self._status(rid, 4))
                            continue
                        if offset > len(old):
                            old += b"\x00" * (offset - len(old))
                        new = old[:offset] + data + old[offset + len(data):]
                        fs.write(st["path"], new)
                        st["dirty"] = True
                        _sf_send(chan, self._status(rid, 0))
                    elif typ == 4:  # CLOSE
                        h, _ = self._rd_str(body, 0)
                        st = handles.pop(h, None)
                        if st and st.get("dirty") and not session.exhausted:
                            data = fs.read(st["path"]) or b""
                            sha = sha256_hex(data)
                            uid = rand_id("upl_", 16)
                            dest = self.core.paths.quarantine / f"{uid}.bin"
                            try:
                                dest.write_bytes(data); os.chmod(dest, 0o600)
                            except Exception:
                                pass
                            session.upload(sanitize_filename(st["path"].rsplit("/", 1)[-1]),
                                           data, sha, str(dest), {"via": "sftp"})
                        _sf_send(chan, self._status(rid, 0))
                    elif typ == 14:  # MKDIR
                        path, _ = self._rd_str(body, 0)
                        fs.add_dir(sh.resolve(path.decode("utf-8", "replace")), owner=username or "admin")
                        _sf_send(chan, self._status(rid, 0))
                    elif typ == 13:  # REMOVE
                        path, _ = self._rd_str(body, 0)
                        ok = fs.remove(sh.resolve(path.decode("utf-8", "replace")))
                        _sf_send(chan, self._status(rid, 0 if ok else 2))
                    elif typ == 15:  # RMDIR
                        path, _ = self._rd_str(body, 0)
                        ok = fs.remove(sh.resolve(path.decode("utf-8", "replace")))
                        _sf_send(chan, self._status(rid, 0 if ok else 2))
                    elif typ == 18:  # RENAME
                        old, off = self._rd_str(body, 0)
                        new, _ = self._rd_str(body, off)
                        src = sh.resolve(old.decode("utf-8", "replace"))
                        dst = sh.resolve(new.decode("utf-8", "replace"))
                        if fs.rename(src, dst):
                            _sf_send(chan, self._status(rid, 0))
                        else:
                            _sf_send(chan, self._status(rid, 2))
                    elif typ == 8:  # FSTAT
                        h, _ = self._rd_str(body, 0)
                        st = handles.get(h)
                        e = fs.entries.get(st["path"]) if st else None
                        _sf_send(chan, b"\x69" + struct.pack(">I", rid) + self._attrs(e)) if e else _sf_send(chan, self._status(rid, 4))
                    elif typ in (9, 10):  # SETSTAT / FSETSTAT
                        _sf_send(chan, self._status(rid, 0))
                    elif typ == 19:  # READLINK
                        _sf_send(chan, self._status(rid, 8))
                    elif typ == 20:  # SYMLINK
                        _sf_send(chan, self._status(rid, 0))
                    elif typ == 200:  # EXTENDED
                        name, off = self._rd_str(body, 0)
                        nm = name.decode("utf-8", "replace")
                        if nm.startswith("statvfs"):
                            vals = struct.pack(">11Q", 4096, 4096, 1048576, 524288, 524288,
                                               262144, 100000, 100000, 1, 0, 255)
                            _sf_send(chan, b"\xc9" + struct.pack(">I", rid) + vals)
                        else:
                            _sf_send(chan, self._status(rid, 0))
                    else:
                        _sf_send(chan, self._status(rid, 8))
                except Exception as exc:
                    session.emit("ERROR", {"detail": f"sftp: {exc}"[:200]})
                    try:
                        _sf_send(chan, self._status(rid, 4))
                    except Exception:
                        break
        finally:
            session.emit("EXIT", {"reason": "sftp_closed"})
            try:
                chan.close()
            except Exception:
                pass

    # ---- NETCONF subsystem ------------------------------------------------
    def _run_netconf(self, session, persona, username, chan):
        sid = rand_id("", 8)
        caps = "".join(f"<capability>{c}</capability>" for c in (
            "urn:ietf:params:netconf:base:1.1",
            "urn:ietf:params:netconf:base:1.0",
            "urn:ietf:params:netconf:capability:writable-running:1.0",
            "urn:ietf:params:netconf:capability:candidate:1.0",
            "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
            "urn:ietf:params:netconf:capability:validate:1.1",
            "urn:ietf:params:netconf:capability:startup:1.0",
            "urn:ietf:params:netconf:capability:url:1.0?scheme=http,ftp,file",
            "urn:ietf:params:netconf:capability:notification:1.0",
        ))
        hello = (f'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                 f"<capabilities>{caps}</capabilities><session-id>{sid}</session-id></hello>]]>]]>")
        chan.send(hello.encode())
        session.emit("PROBE", {"detail": "netconf_subsystem_opened", "user": username})
        buf = ""
        chan.settimeout(600)
        ifaces = "".join(
            f"<interface><name>eth{i}</name><ip>{h['ip']}</ip><hostname>{h['hostname']}</hostname></interface>"
            for i, h in enumerate(persona.hosts, start=1))
        try:
            while not chan.closed:
                data = chan.recv(16384)
                if not data:
                    break
                buf += data.decode("utf-8", "replace")
                if len(buf) > 262144:
                    note(self.core, "frame_size", "tcp", session.dest_port)
                    return
                while "]]>]]>" in buf:
                    chunk, buf = buf.split("]]>]]>", 1)
                    if "<rpc" not in chunk:
                        continue
                    m = re.search(r'message-id=["\']([^"\']+)["\']', chunk)
                    mid = m.group(1) if m else "1"
                    session.emit("PROBE", {"detail": "netconf_rpc", "rpc": chunk})
                    if "close-session" in chunk:
                        reply = f'<rpc-reply message-id="{mid}" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>]]>]]>'
                        chan.send(reply.encode())
                        return
                    if "get-config" in chunk or "<get" in chunk:
                        reply = (f'<rpc-reply message-id="{mid}" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                                 f"<data><interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\">"
                                 f"{ifaces}</interfaces><system><hostname>{persona.hostname}</hostname>"
                                 f"<os>{persona.os_name} {persona.os_version}</os></system></data></rpc-reply>]]>]]>")
                    else:
                        reply = f'<rpc-reply message-id="{mid}" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>]]>]]>'
                    chan.send(reply.encode())
        finally:
            session.emit("EXIT", {"reason": "netconf_closed"})
            try:
                chan.close()
            except Exception:
                pass

    def _run_shell(self, session, persona, username, chan):
        shell = self._shell_obj(persona, username)
        chan.settimeout(600)
        try:
            motd = shell.motd()
            if motd:
                chan.send(motd.replace("\n", "\r\n").encode())
            chan.send(shell.prompt().encode())
            buf = ""
            while not chan.closed:
                try:
                    data = chan.recv(1024)
                except socket.timeout:
                    break
                if not data:
                    break
                text = data.decode("utf-8", "replace")
                for ch in text:
                    if ch in ("\r", "\n"):
                        chan.send(b"\r\n")
                        cmd = buf.strip()
                        buf = ""
                        if not cmd:
                            chan.send(shell.prompt().encode())
                            continue
                        if cmd.lower() in ("exit", "logout", "quit") and shell.mode != "powershell":
                            chan.send(b"logout\r\n")
                            chan.close()
                            return
                        out = shell.execute(cmd)
                        if out in ("__EXIT__\n", "__EXIT__"):
                            chan.close()
                            return
                        from .analyzer import map_attack
                        session.command(cmd, out, map_attack(cmd))
                        for a in shell.accesses:
                            session.file_access(a["path"], a["action"], lure_id=a.get("lure_id"),
                                                size=a.get("size", 0), content_sha256=a.get("sha256"))
                        shell.accesses.clear()
                        if out:
                            chan.send(out.replace("\n", "\r\n").encode())
                        chan.send(shell.prompt().encode())
                    elif ch in ("\x7f", "\b"):
                        if buf:
                            buf = buf[:-1]
                            chan.send(b"\b \b")
                    elif ch == "\x03":
                        buf = ""
                        chan.send(b"^C\r\n" + shell.prompt().encode())
                    elif ch == "\x04":
                        chan.send(b"logout\r\n")
                        chan.close()
                        return
                    elif ch >= " ":
                        if len(buf) >= 8192:
                            note(self.core, "frame_size", "tcp", session.dest_port)
                            return
                        buf += ch
                        chan.send(ch.encode())
        finally:
            try:
                chan.close()
            except Exception:
                pass


class SSHServer:
    def __init__(self, core):
        self.core = core
        self.listeners: list[SSHListener] = []

    def start(self):
        admin = int(self.core.settings["admin_ssh_port"])
        for port in self.core.settings.get("ssh_direct_ports", []):
            port = int(port)
            if port == admin:
                continue
            l = SSHListener(self.core, port)
            l.start()
            self.listeners.append(l)

    def stop(self):
        for l in self.listeners:
            l.stop()
