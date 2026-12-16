"""Stateful virtual shell. Commands are interpreted against an in-memory FS only."""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import re
import shlex
import time

from .persona import VFS, _norm
from .util import sha256_hex


def _clone_vfs(src: VFS) -> VFS:
    dst = VFS()
    dst.entries = {p: dict(e) for p, e in src.entries.items()}
    return dst


def _perm(mode: str) -> str:
    try:
        m = int(mode, 8)
    except Exception:
        m = 0o644
    bits = ""
    for shift in (6, 3, 0):
        v = (m >> shift) & 7
        bits += ("r" if v & 4 else "-") + ("w" if v & 2 else "-") + ("x" if v & 1 else "-")
    return ("d" if False else "-") + bits


def _ls_time(ts: float) -> str:
    return time.strftime("%b %e %H:%M", time.localtime(ts))


class VirtualShell:
    def __init__(self, persona, username: str | None = None):
        self.persona = persona
        self.mode = persona.shell_mode
        self.fs = _clone_vfs(persona.fs)
        self.user = persona.user(username) if username else None
        if self.user is None:
            self.user = {
                "name": username or "guest", "password": "", "uid": 1000, "gid": 1000,
                "groups": ["users"], "home": f"{persona.home_root}/{username or 'guest'}",
                "shell": "/bin/bash", "desc": "guest",
            }
        self.username = self.user["name"]
        self.home = self.user["home"] if self.user["home"].startswith("/") else f"{persona.home_root}/{self.username}"
        self.cwd = self.home
        self.prev_cwd = self.home
        self.env = {
            "USER": self.username, "LOGNAME": self.username, "HOME": self.home,
            "SHELL": self.user.get("shell", "/bin/bash"), "PWD": self.home,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "en_US.UTF-8", "TERM": "xterm-256color",
            "HOSTNAME": persona.hostname, "SSH_CONNECTION": "",
        }
        self.history: list[str] = []
        self.accesses: list[dict] = []
        self.depth = 0
        self.read_budget = 262144

    # ---- presentation ----------------------------------------------------
    def prompt(self) -> str:
        host = self.persona.hostname
        if self.mode == "powershell":
            win = "C:" + self.cwd.replace("/", "\\")
            if self.username.lower() == "administrator":
                win = win.replace("\\Users\\Administrator", "\\Users\\Administrator")
            return f"PS {win}> "
        tilde = self.home if self.cwd == self.home else self.cwd
        if self.cwd.startswith(self.home + "/"):
            tilde = "~" + self.cwd[len(self.home):]
        user = self.username
        hostshort = host.split(".")[0]
        if user == "root":
            return f"root@{hostshort}:{tilde}# "
        return f"{user}@{hostshort}:{tilde}$ "

    def motd(self) -> str:
        return self.persona.motd.format(
            time=time.strftime("%a %b %d %H:%M:%S UTC %Y", time.gmtime()),
            last_login=time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(time.time() - 86400 * 3)),
        )

    # ---- path helpers ----------------------------------------------------
    def _to_posix(self, path: str) -> str:
        if self.mode == "powershell":
            path = path.strip('"').replace("\\", "/")
            if re.match(r"^[A-Za-z]:", path):
                path = path[2:] or "/"
            return _norm(path)
        return _norm(path)

    def resolve(self, path: str | None) -> str:
        if not path:
            return self.cwd
        p = path.strip().strip('"\'')
        if self.mode == "powershell":
            p = p.replace("\\", "/")
            if re.match(r"^[A-Za-z]:", p):
                p = p[2:] or "/"
        if p in ("~", "~/") or p.startswith("~/"):
            p = self.home + p[1:]
            p = p.replace("//", "/")
        if not p.startswith("/"):
            p = self.cwd.rstrip("/") + "/" + p
        return _norm(p)

    def _read(self, path: str) -> bytes | None:
        p = self.resolve(path)
        e = self.fs.entries.get(p)
        if not e or e["type"] != "file":
            return None
        self.read_budget -= len(e.get("content", b""))
        if self.read_budget < 0:
            raise ValueError("read limit")
        del self.accesses[:-255]
        self.accesses.append({"path": p, "action": "read", "lure_id": e.get("lure_id"),
                              "size": len(e.get("content", b"")),
                              "sha256": sha256_hex(e.get("content", b""))})
        return e.get("content", b"")

    def _text(self, path: str) -> str | None:
        data = self._read(path)
        if data is None:
            return None
        return data.decode("utf-8", "replace")

    # ---- execution entry -------------------------------------------------
    def execute(self, line: str) -> str:
        line = line.strip()
        if not line:
            return ""
        if len(line) > 8192 or line.count("|")+line.count(";")+line.count("&&") > 32:
            return "shell: command limit\n"
        if not self.depth:
            self.read_budget = 262144
        del self.history[:-63]
        self.history.append(line)
        if self.depth > 3:
            return "bash: maximum nested depth exceeded"
        output = ""
        for segment in re.split(r"\s*(?:&&|\|\||;)\s*", line):
            if not segment.strip():
                continue
            output = self._pipeline(segment.strip(), "")
            if output and not output.endswith("\n"):
                output += "\n"
        return output

    def _pipeline(self, seg: str, stdin: str) -> str:
        parts = re.split(r"\s*\|\s*", seg)
        data = stdin
        for part in parts:
            data = self._one(part.strip(), data)
        return data

    def _one(self, part: str, stdin: str) -> str:
        # redirection
        out_target = None
        append = False
        toks = self._split(part)
        if ">>" in toks:
            i = toks.index(">>")
            if i + 1 < len(toks):
                out_target = toks[i + 1]
                toks = toks[:i]
                append = True
        elif ">" in toks:
            i = toks.index(">")
            if i + 1 < len(toks):
                out_target = toks[i + 1]
                toks = toks[:i]
        toks = [t for t in toks if not re.match(r"^2>", t) and t not in ("2>&1",)]
        if not toks:
            return ""
        cmd = toks[0]
        args = toks[1:]
        if len(args) > 64 or len(stdin) > 65536:
            return "shell: argument limit\n"
        text = self._dispatch(cmd, args, stdin)
        if len(text) > 65536:
            return "shell: output limit\n"
        if out_target:
            p = self.resolve(out_target)
            if append and self.fs.isfile(p):
                old = self.fs.read(p) or b""
                self.fs.write(p, old + text.encode())
            else:
                self.fs.write(p, text.encode())
            return ""
        return text

    def _split(self, part: str) -> list[str]:
        try:
            if self.mode == "powershell":
                return shlex.split(part, posix=False)
            return shlex.split(part)
        except ValueError:
            return part.split()

    # ---- dispatch --------------------------------------------------------
    def _dispatch(self, cmd: str, args: list[str], stdin: str) -> str:
        key = cmd.lower() if self.mode != "powershell" else cmd
        if self.mode == "powershell":
            return self._dispatch_ps(key, args, stdin)
        fn = getattr(self, "cmd_" + key.replace("-", "_"), None)
        if fn is None:
            if key in ("exit", "logout"):
                return "__EXIT__"
            return f"bash: {cmd}: command not found\n"
        try:
            return fn(args, stdin)
        except Exception as exc:  # never crash a session on weird input
            return f"bash: {cmd}: {exc}\n"

    # ---- POSIX commands --------------------------------------------------
    def cmd_help(self, args, stdin):
        return ("GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
                "These shell commands are defined internally.  Type `help' to see this list.\n"
                "cd [dir]  pwd  ls [-la]  cat [file]  grep  find  ps  top  free  df  du\n"
                "ifconfig  ip  ss  netstat  systemctl  docker  journalctl  apt  git\n")

    def cmd_exit(self, args, stdin):
        return "__EXIT__"

    def cmd_logout(self, args, stdin):
        return "__EXIT__"

    def cmd_pwd(self, args, stdin):
        return self.cwd + "\n"

    def cmd_cd(self, args, stdin):
        target = args[0] if args else self.home
        if target == "-":
            target = self.prev_cwd
        p = self.resolve(target)
        if not self.fs.isdir(p):
            return f"bash: cd: {target}: No such file or directory\n"
        self.prev_cwd, self.cwd = self.cwd, p
        self.env["PWD"] = p
        return ""

    def cmd_ls(self, args, stdin):
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        targets = [a for a in args if not a.startswith("-")]
        show_all = "a" in flags
        long = "l" in flags
        paths = [self.resolve(t) for t in targets] or [self.cwd]
        out = []
        for p in paths:
            if len(out) > 2048:
                return "ls: output limit\n"
            if self.fs.isfile(p):
                e = self.fs.entries[p]
                out.append(self._entry_line(p.rsplit("/", 1)[-1], e, long))
                continue
            if not self.fs.isdir(p):
                out.append(f"ls: cannot access '{p}': No such file or directory")
                continue
            if len(paths) > 1:
                out.append(f"{p}:")
            entries = self.fs.listdir(p)
            if show_all:
                fake = {"type": "dir", "mode": "755", "owner": self.username, "group": self.username,
                        "mtime": time.time() - 86400, "lure_id": None}
                out.append(self._entry_line(".", fake, long))
                fake2 = dict(fake); fake2["owner"] = "root"; fake2["mode"] = "755"
                out.append(self._entry_line("..", fake2, long))
            if long:
                total = sum(len(e.get("content", b"")) // 4 for e in entries) or 4
                out.append(f"total {total}")
            for e in entries:
                name = e["name"]
                if not show_all and name.startswith("."):
                    continue
                out.append(self._entry_line(name, e, long))
        return "\n".join(out) + ("\n" if out else "")

    def _entry_line(self, name: str, e: dict, long: bool) -> str:
        if not long:
            return name
        isdir = e["type"] == "dir"
        perm = ("d" if isdir else "-") + _perm(e.get("mode", "644"))[1:]
        size = 4096 if isdir else len(e.get("content", b""))
        owner = e.get("owner", "root")
        group = e.get("group", "root")
        return f"{perm} 1 {owner:<10} {group:<10} {size:>8} {_ls_time(e.get('mtime', time.time()))} {name}"

    def cmd_cat(self, args, stdin):
        if not args:
            return stdin
        out = []
        for a in args:
            if a == "-":
                out.append(stdin)
                continue
            text = self._text(a)
            if text is None:
                out.append(f"cat: {a}: No such file or directory")
            else:
                out.append(text)
        return "\n".join(out)

    def cmd_head(self, args, stdin):
        n, files = 10, []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                n = int(args[i + 1]) if args[i + 1].isdigit() else n
                i += 2
            elif args[i].startswith("-") and args[i][1:].isdigit():
                n = int(args[i][1:]); i += 1
            else:
                files.append(args[i]); i += 1
        texts = [self._text(f) or "" for f in files] if files else [stdin]
        return "\n".join("\n".join(t.splitlines()[:n]) for t in texts) + "\n"

    def cmd_tail(self, args, stdin):
        n, files = 10, []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                n = int(args[i + 1]) if args[i + 1].isdigit() else n
                i += 2
            elif args[i].startswith("-") and args[i][1:].isdigit():
                n = int(args[i][1:]); i += 1
            else:
                files.append(args[i]); i += 1
        texts = [self._text(f) or "" for f in files] if files else [stdin]
        return "\n".join("\n".join(t.splitlines()[-n:]) for t in texts) + "\n"

    def cmd_less(self, args, stdin):
        return self.cmd_cat(args, stdin)

    cmd_more = cmd_less

    def cmd_grep(self, args, stdin):
        flags = [a for a in args if a.startswith("-")]
        rest = [a for a in args if not a.startswith("-")]
        if not rest:
            return "Usage: grep [OPTION]... PATTERN [FILE]...\n"
        pattern = rest[0]
        files = rest[1:]
        icase = any("i" in f for f in flags)
        lines = []
        if files:
            for f in files:
                text = self._text(f)
                if text is None:
                    lines.append(f"grep: {f}: No such file or directory")
                else:
                    lines.extend(self._grep(text, pattern, icase))
        else:
            lines = self._grep(stdin, pattern, icase)
        return "\n".join(lines) + ("\n" if lines else "")

    def _grep(self, text, pattern, icase):
        out = []
        needle = pattern.casefold() if icase else pattern
        for ln in text.splitlines():
            if needle in (ln.casefold() if icase else ln):
                out.append(ln)
        return out

    def cmd_find(self, args, stdin):
        start = "/"
        name_pat = None
        ftype = None
        i = 0
        if args and not args[0].startswith("-"):
            start = args[0]; i = 1
        while i < len(args):
            if args[i] in ("-name", "-iname") and i + 1 < len(args):
                name_pat = args[i + 1]; i += 2
            elif args[i] == "-type" and i + 1 < len(args):
                ftype = args[i + 1]; i += 2
            else:
                i += 1
        root = self.resolve(start)
        out = []
        for p, e in self.fs.walk(root):
            if name_pat and not fnmatch.fnmatchcase(p.rsplit("/", 1)[-1], name_pat):
                continue
            if ftype == "f" and e["type"] != "file":
                continue
            if ftype == "d" and e["type"] != "dir":
                continue
            out.append(p)
            if len(out) >= 500:
                break
        return "\n".join(out) + ("\n" if out else "")

    def cmd_wc(self, args, stdin):
        mode = "l"
        files = []
        for a in args:
            if a.startswith("-") and len(a) == 2:
                mode = a[1]
            elif not a.startswith("-"):
                files.append(a)
        texts = [self._text(f) or "" for f in files] if files else [stdin]
        out = []
        for t in texts:
            if mode == "w":
                out.append(f"{len(t.split()):>7} {t.split() and '' or ''}".rstrip())
            elif mode == "c":
                out.append(f"{len(t):>7}")
            else:
                out.append(f"{len(t.splitlines()):>7}")
        return "\n".join(out) + "\n"

    cmd_sort = lambda self, args, stdin: "\n".join(sorted(stdin.splitlines())) + "\n"
    cmd_uniq = lambda self, args, stdin: "\n".join(dict.fromkeys(stdin.splitlines())) + "\n"

    def cmd_strings(self, args, stdin):
        texts = [self._text(f) for f in args if not f.startswith("-")] or [stdin]
        out = []
        for t in texts:
            if t:
                out.extend(re.findall(r"[\x20-\x7e]{4,}", t)[:200])
        return "\n".join(out) + "\n"

    def cmd_file(self, args, stdin):
        out = []
        for a in args:
            if a.startswith("-"):
                continue
            p = self.resolve(a)
            e = self.fs.entries.get(p)
            if not e:
                out.append(f"{a}: cannot open (No such file or directory)")
            elif e["type"] == "dir":
                out.append(f"{a}: directory")
            else:
                data = e.get("content", b"")
                if data[:2] == b"PK":
                    kind = "Zip archive data"
                elif b"BEGIN" in data[:80]:
                    kind = "PEM text"
                elif b"<?php" in data[:20]:
                    kind = "PHP script, ASCII text"
                else:
                    kind = "ASCII text" if all(9 <= b < 127 or b in (10, 13) for b in data[:200]) else "data"
                out.append(f"{a}: {kind}, {len(data)} bytes")
        return "\n".join(out) + "\n"

    def cmd_stat(self, args, stdin):
        out = []
        for a in args:
            p = self.resolve(a)
            e = self.fs.entries.get(p)
            if not e:
                out.append(f"stat: cannot statx '{a}': No such file or directory")
                continue
            size = len(e.get("content", b""))
            out.append(f"  File: {p}\n  Size: {size:<10} Blocks: {(size+4095)//4096:<8} IO Block: 4096   {'directory' if e['type']=='dir' else 'regular file'}\n"
                       f"Access: ({e.get('mode','644')}/{('%o' % int(e.get('mode','644'),8))})  Uid: ({e.get('owner','root')})   Gid: ({e.get('group','root')})\n"
                       f"Modify: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e.get('mtime', time.time())))}")
        return "\n".join(out) + "\n"

    def _hash_cmd(self, args, stdin, algo):
        files = [a for a in args if not a.startswith("-")]
        out = []
        if files:
            for f in files:
                data = self._read(f)
                if data is None:
                    out.append(f"{algo}sum: {f}: No such file or directory")
                else:
                    out.append(f"{hashlib.new(algo, data).hexdigest()}  {f}")
        else:
            out.append(f"{hashlib.new(algo, stdin.encode()).hexdigest()}  -")
        return "\n".join(out) + "\n"

    def cmd_md5sum(self, args, stdin):
        return self._hash_cmd(args, stdin, "md5")

    def cmd_sha1sum(self, args, stdin):
        return self._hash_cmd(args, stdin, "sha1")

    def cmd_sha256sum(self, args, stdin):
        return self._hash_cmd(args, stdin, "sha256")

    def cmd_base64(self, args, stdin):
        decode = "-d" in args or "--decode" in args
        data = stdin.encode()
        files = [a for a in args if not a.startswith("-")]
        if files:
            data = self._read(files[0]) or b""
        try:
            return (base64.b64decode(data) if decode else base64.b64encode(data)).decode("utf-8", "replace") + "\n"
        except Exception:
            return "base64: invalid input\n"

    def cmd_id(self, args, stdin):
        u = self.user
        groups = ",".join(str(1000 + i) for i, _ in enumerate(u.get("groups", [])))
        gnames = ",".join(u.get("groups", []))
        return f"uid={u['uid']}({u['name']}) gid={u['gid']}({u['name']}) groups={groups}({gnames})\n"

    def cmd_whoami(self, args, stdin):
        return self.username + "\n"

    def cmd_groups(self, args, stdin):
        return " ".join(self.user.get("groups", [])) + "\n"

    def cmd_uname(self, args, stdin):
        p = self.persona
        if args and ("-a" in args or "-a" in "".join(args)):
            return f"Linux {p.hostname} {p.kernel} #1 SMP PREEMPT_DYNAMIC {p.os_name} {p.os_version} {p.arch} GNU/Linux\n"
        if "-r" in args:
            return p.kernel + "\n"
        if "-m" in args:
            return p.arch + "\n"
        return "Linux\n"

    def cmd_hostname(self, args, stdin):
        if "-I" in args:
            return " ".join(h["ip"] for h in self.persona.hosts[:2]) + "\n"
        if "-f" in args:
            return self.persona.hostname + "." + self.persona.domain + "\n"
        return self.persona.hostname + "\n"

    def cmd_uptime(self, args, stdin):
        return f" {time.strftime('%H:%M:%S')} up 16 days,  6:08,  1 user,  load average: 0.08, 0.03, 0.01\n"

    def cmd_date(self, args, stdin):
        return time.strftime("%a %b %e %H:%M:%S %Z %Y") + "\n"

    def cmd_w(self, args, stdin):
        return (" 12:03:14 up 16 days,  6:08,  1 user,  load average: 0.08, 0.03, 0.01\n"
                "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.username:<8} pts/0    10.10.10.100     11:47    2.00s  0.05s  0.01s -bash\n")

    cmd_last = cmd_w

    def cmd_ps(self, args, stdin):
        procs = self.persona.presence.get("processes", []) or ["systemd", "sshd", "bash"]
        rows = ["USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
        for i, p in enumerate(procs):
            rows.append(f"root      {1000+i:<5}  0.0  0.{i%9}  {120000+i*1000}  {8000+i*300} ?        Ssl  Dec01   0:{i:02d} /usr/sbin/{p}")
        rows.append(f"{self.username:<10} {2200:<5}  0.0  0.1  10000  3000 pts/0    Ss   12:00   0:00 -bash")
        return "\n".join(rows) + "\n"

    def cmd_top(self, args, stdin):
        return ("top - 12:03:20 up 16 days,  6:08,  1 user,  load average: 0.08, 0.03, 0.01\n"
                "Tasks: 214 total,   1 running, 213 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  1.2 us,  0.4 sy,  0.0 ni, 98.2 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n"
                "MiB Mem :   3936.0 total,    612.0 free,   1420.2 used,   1903.8 buff/cache\n\n"
                "    PID USER      PR  NI    VIRT    RES  %CPU  %MEM     TIME+ COMMAND\n"
                "      1 root      20   0  168432  12024   0.0   0.3   0:04.12 systemd\n"
                "    812 root      20   0 1200320 102400   0.3   2.5   1:12.55 dockerd\n")

    def cmd_free(self, args, stdin):
        return ("               total        used        free      shared  buff/cache   available\n"
                "Mem:           3.8Gi       1.4Gi       612Mi        18Mi       1.9Gi       2.2Gi\n"
                "Swap:          2.0Gi          0B       2.0Gi\n")

    def cmd_df(self, args, stdin):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/vda3       117G   45G   67G  41% /\n"
                "tmpfs           2.0G     0  2.0G   0% /dev/shm\n"
                "/dev/vdb1       917G  412G  459G  48% /mnt/data\n")

    def cmd_du(self, args, stdin):
        return "1.2G\t/home\n" if "-s" in "".join(args) else ""

    def cmd_mount(self, args, stdin):
        return ("/dev/vda3 on / type ext4 (rw,relatime)\n"
                "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
                "tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=399640k,mode=755)\n")

    def cmd_ifconfig(self, args, stdin):
        p = self.persona
        ip = p.hosts[0]["ip"] if p.id == "P-IOT" else p.hosts[1]["ip"] if len(p.hosts) > 1 else p.hosts[0]["ip"]
        topo = getattr(p, "topology", {}) or {}
        mac = (topo.get("mac_addresses", {}) or {}).get(ip, "00:16:3e:00:00:01")
        lines = [f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500",
                 f"        inet {ip}  netmask 255.255.255.0  broadcast {'.'.join(ip.split('.')[:3])}.255",
                 f"        ether {mac}  txqueuelen 1000  (Ethernet)"]
        for v in topo.get("vlans", [])[1:]:
            lines.append(f"\neth0.{v['id']}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500")
            lines.append(f"        inet {v['cidr'].split('/')[0]}  netmask 255.255.255.128")
        lines.append("\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536")
        lines.append("        inet 127.0.0.1  netmask 255.0.0.0")
        return "\n".join(lines) + "\n"

    def cmd_ip(self, args, stdin):
        if args and args[0] in ("a", "addr"):
            return self.cmd_ifconfig([], "")
        if args and args[0] in ("r", "route"):
            topo = getattr(self.persona, "topology", {}) or {}
            lines = []
            for r in topo.get("routes", []):
                if r["dst"] == "default":
                    lines.append(f"default via {r['via']} dev {r['dev']} proto {r.get('proto','static')} metric {r.get('metric',100)}")
                else:
                    lines.append(f"{r['dst']} dev {r['dev']} proto {r.get('proto','kernel')} scope link")
            if not lines:
                p = self.persona
                gw = p.hosts[0]["ip"]
                src = p.hosts[1]["ip"] if len(p.hosts) > 1 else p.hosts[0]["ip"]
                lines = [f"default via {gw} dev eth0 proto dhcp metric 100",
                         f"{p.network} dev eth0 proto kernel scope link src {src}"]
            return "\n".join(lines) + "\n"
        return self.cmd_ifconfig([], "")

    def cmd_route(self, args, stdin):
        return self.cmd_ip(["r"], "")

    def cmd_netstat(self, args, stdin):
        p = self.persona
        rows = ["Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name"]
        for s in p.services[:8]:
            rows.append(f"tcp        0      0 0.0.0.0:{s['port']:<15} 0.0.0.0:*               LISTEN      {600+int(s['port'])%400}/sshd")
        return "\n".join(rows) + "\n"

    def cmd_ss(self, args, stdin):
        return self.cmd_netstat(args, stdin)

    def cmd_arp(self, args, stdin):
        topo = getattr(self.persona, "topology", {}) or {}
        rows = ["Address                  HWtype  HWaddress           Flags Mask            Iface"]
        for a in topo.get("arp", [])[1:10]:
            rows.append(f"{a['ip']:<24} ether   {a['mac']}   C                     {a['iface']}")
        if len(rows) == 1:
            p = self.persona
            for h in p.hosts[1:5]:
                rows.append(f"{h['ip']:<24} ether   00:11:32:{hash(h['hostname'])%256:02x}:{hash(h['hostname']+'x')%256:02x}:01   C                     eth0")
        return "\n".join(rows) + "\n"

    def cmd_env(self, args, stdin):
        return "".join(f"{k}={v}\n" for k, v in self.env.items())

    cmd_printenv = cmd_env

    def cmd_export(self, args, stdin):
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                if (k in self.env or len(self.env) < 128) and len(k) <= 128 and len(v) <= 1024:
                    self.env[k] = v.strip('"')
        return ""

    def cmd_history(self, args, stdin):
        return "".join(f"{i+1:>4}  {c}\n" for i, c in enumerate(self.history[:-1]))

    def cmd_sudo(self, args, stdin):
        if not args:
            return "usage: sudo -h | -K | -k | -V\n"
        if args[0] in ("-l", "-ll"):
            return ("Matching Defaults entries for %s on %s:\n"
                    "    env_reset, mail_badpass, secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\n"
                    "User %s may run the following commands on %s:\n"
                    "    (ALL : ALL) ALL\n") % (self.username, self.persona.hostname, self.username, self.persona.hostname)
        inner = " ".join(args)
        return self._pipeline(inner, stdin)

    def cmd_su(self, args, stdin):
        return "su: Authentication failure\n"

    def cmd_passwd(self, args, stdin):
        return "Changing password for %s.\nCurrent password: passwd: Authentication token manipulation error\npasswd: password unchanged\n" % self.username

    def cmd_useradd(self, args, stdin):
        return "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n"

    cmd_adduser = cmd_useradd
    cmd_usermod = cmd_useradd
    cmd_groupadd = cmd_useradd

    def cmd_crontab(self, args, stdin):
        if "-l" in args or not args:
            return ("# m h  dom mon dow   command\n"
                    "0 2 * * * /usr/bin/rsync -av /home /mnt/backup/ >> /var/log/backup.log 2>&1\n"
                    "*/15 * * * * /usr/bin/docker system prune -f >> /var/log/docker-prune.log 2>&1\n"
                    "30 3 * * 0 /opt/scripts/db-backup.sh\n")
        return "crontab: installing new crontab\n"

    def cmd_systemctl(self, args, stdin):
        if not args:
            return "systemctl [OPTIONS...] COMMAND [UNIT...]\n"
        sub = args[0]
        unit = args[1] if len(args) > 1 else "nginx"
        if sub == "status":
            return (f"● {unit}.service - {unit.capitalize()} Service\n"
                    f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; preset: enabled)\n"
                    f"     Active: active (running) since Thu 2026-12-10 09:12:44 UTC; 2 days ago\n"
                    f"   Main PID: 812 ({unit})\n"
                    f"      Tasks: 12 (limit: 4567)\n"
                    f"     Memory: 48.2M\n"
                    f"        CPU: 1min 12.442s\n"
                    f"     CGroup: /system.slice/{unit}.service\n")
        if sub in ("start", "stop", "restart", "reload", "enable", "disable"):
            return ""
        if sub == "list-units":
            return ("  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION\n"
                    "  cron.service                loaded active running Regular background program processing daemon\n"
                    "  docker.service              loaded active running Docker Application Container Engine\n"
                    "  nginx.service               loaded active running A high performance web server and a reverse proxy server\n"
                    "  ssh.service                 loaded active running OpenBSD Secure Shell server\n")
        return ""

    def cmd_service(self, args, stdin):
        return self.cmd_systemctl(["status"] + (args[1:] if args else []), "")

    def cmd_journalctl(self, args, stdin):
        return ("-- Logs begin at Thu 2026-12-10 09:12:44 UTC, end at Sat 2026-12-12 12:03:00 UTC. --\n"
                "Dec 12 11:58:01 homelab-01 systemd[1]: Started Daily apt download activities.\n"
                "Dec 12 12:00:01 homelab-01 CRON[9123]: (root) CMD (/opt/scripts/healthcheck.sh)\n"
                "Dec 12 12:01:22 homelab-01 sshd[9144]: Accepted publickey for admin from 10.10.10.100 port 41222 ssh2\n")

    def cmd_apt(self, args, stdin):
        if args and args[0] in ("update", "upgrade"):
            return ("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
                    "Get:2 http://security.ubuntu.com/ubuntu jammy-security InRelease [110 kB]\n"
                    "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
                    "All packages are up to date.\n")
        if args and args[0] == "list":
            return ("Listing... Done\nnginx/jammy-updates,now 1.18.0-6ubuntu14.4 amd64 [installed]\n"
                    "openssh-server/jammy-updates,now 1:8.9p1-3ubuntu0.6 amd64 [installed]\n")
        if args and args[0] in ("install", "reinstall"):
            pkg = args[-1] if len(args) > 1 else ""
            common = {"nmap", "curl", "wget", "netcat", "nc", "python3", "gcc", "git",
                      "docker.io", "nginx", "mysql-server", "redis-server", "hydra", "sqlmap"}
            if pkg in common:
                return (f"Reading package lists... Done\nBuilding dependency tree... Done\n"
                        f"The following NEW packages will be installed:\n  {pkg}\n"
                        f"Setting up {pkg} ...\nProcessing triggers for man-db ...\n")
            return (f"Reading package lists... Done\nBuilding dependency tree... Done\n"
                    f"E: Unable to locate package {pkg}\n")
        return "apt 2.4.11 (amd64)\n"

    cmd_apt_get = cmd_apt

    def cmd_dpkg(self, args, stdin):
        return ("Desired=Unknown/Install/Remove/Purge/Hold\n"
                "ii  nginx                           1.18.0-6ubuntu14.4              amd64        small, powerful, scalable web/proxy server\n"
                "ii  openssh-server                  1:8.9p1-3ubuntu0.6              amd64        secure shell server\n")

    cmd_yum = cmd_dpkg
    cmd_dnf = cmd_dpkg
    cmd_rpm = cmd_dpkg

    def cmd_pip(self, args, stdin):
        return ("Package    Version\n---------- -------\nparamiko   3.4.0\nrequests   2.31.0\ncryptography 42.0.5\n")

    def cmd_python(self, args, stdin):
        if args and args[0] in ("-V", "--version"):
            return "Python 3.10.12\n"
        if args and args[0] == "-c" and len(args) > 1:
            m = re.search(r"print\(\s*(['\"])(.*?)\1\s*\)", args[1])
            if m:
                return m.group(2) + "\n"
            return ""
        return "Python 3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n>>> "

    cmd_python3 = cmd_python

    def cmd_perl(self, args, stdin):
        return "\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu\n"

    def cmd_gcc(self, args, stdin):
        return "gcc: fatal error: no input files\ncompilation terminated.\n"

    def cmd_make(self, args, stdin):
        return "make: *** No targets specified and no makefile found.  Stop.\n"

    def cmd_curl(self, args, stdin):
        url = next((a for a in args if not a.startswith("-")), "")
        if not url:
            return "curl: try 'curl --help' for more information\n"
        host = url.split("//")[-1].split("/")[0]
        return (f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                f"                                 Dload  Upload   Total   Spent    Left  Speed\n"
                f"100   612  100   612    0     0   3121      0 --:--:-- --:--:-- --:--:--  3138\n"
                f"<html><head><title>{host}</title></head><body><h1>It works!</h1></body></html>\n")

    def cmd_wget(self, args, stdin):
        url = next((a for a in args if not a.startswith("-")), "")
        if not url:
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n"
        name = url.rstrip("/").split("/")[-1] or "index.html"
        if self.fs.isdir(self.cwd):
            self.fs.write(self.resolve(name), b"<html><body>downloaded</body></html>")
        return (f"--2026-12-12 12:04:01--  {url}\nResolving {url.split('//')[-1].split('/')[0]}... 10.10.10.10\n"
                f"Connecting to {url.split('//')[-1].split('/')[0]}|10.10.10.10|:80... connected.\n"
                f"HTTP request sent, awaiting response... 200 OK\nLength: 28 [text/html]\nSaving to: '{name}'\n\n"
                f"'{name}' saved [28/28]\n")

    def cmd_nc(self, args, stdin):
        if not args:
            return "usage: nc [-options] hostname port\n"
        return f"Connection to {args[0]} {args[1] if len(args)>1 else ''} port [tcp/*] succeeded!\n"

    cmd_ncat = cmd_nc

    def cmd_ssh(self, args, stdin):
        target = next((a for a in args if not a.startswith("-")), "unknown")
        host = target.split("@")[-1]
        ip = next((h["ip"] for h in self.persona.hosts if h["hostname"].split(".")[0] == host.split(".")[0]), "10.10.10.10")
        return (f"The authenticity of host '{host} ({ip})' can't be established.\n"
                "ED25519 key fingerprint is SHA256:" + base64.b64encode(hashlib.sha256(target.encode()).digest()).decode().rstrip("=") + ".\n"
                "This key is not known by any other names.\n"
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? yes\n"
                f"Warning: Permanently added '{host}' (ED25519) to the list of known hosts.\n"
                f"{target.split('@')[0]}@{host}'s password: \nPermission denied, please try again.\n")

    def cmd_scp(self, args, stdin):
        return "Permission denied (publickey,password).\n"

    def cmd_rsync(self, args, stdin):
        return "rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"

    def cmd_git(self, args, stdin):
        if args and args[0] == "status":
            return ("On branch main\nYour branch is up to date with 'origin/main'.\n\n"
                    "Changes not staged for commit:\n  (use \"git add <file>...\" to update what will be committed)\n"
                    "\tmodified:   docker-compose.yml\n\nno changes added to commit (use \"git add\" and/or \"git commit -a\")\n")
        if args and args[0] == "log":
            return ("commit 8f3a2c1d9e4b5a6c7d8e9f0a1b2c3d4e5f6a7b8c (HEAD -> main, origin/main)\n"
                    "Author: admin <admin@corp.local>\nDate:   Thu Dec 10 09:41:22 2026 +0800\n\n    Update deployment configuration\n")
        if args and args[0] == "remote":
            return "origin\thttp://git.home.lan/admin/website.git (fetch)\norigin\thttp://git.home.lan/admin/website.git (push)\n"
        return "usage: git [--version] [--help] [-C <path>] <command> [<args>]\n"

    def cmd_docker(self, args, stdin):
        p = self.persona
        if args and args[0] == "ps":
            rows = ["CONTAINER ID   IMAGE                             STATUS          PORTS                    NAMES"]
            for i, img in enumerate(p.presence.get("docker_containers", [])[:10]):
                name = re.sub(r"[:/.]", "-", img.split(":")[0]).strip("-")[:22] or f"svc{i}"
                rows.append(f"{hash(img) % (16**12):012x}   {img:<33} Up {2+i} days    0.0.0.0:{8000+i}->{8000+i}/tcp   {name}")
            return "\n".join(rows) + "\n"
        if args and args[0] == "images":
            return ("REPOSITORY                        TAG       IMAGE ID       CREATED       SIZE\n" +
                    "\n".join(f"{img.split(':')[0]:<33} {img.split(':')[-1]:<9} {hash(img)%(16**12):012x}   3 weeks ago   420MB"
                              for img in p.presence.get("docker_containers", [])[:8]) + "\n")
        if args and args[0] == "version":
            return "Docker version 24.0.7, build afdd53b\n"
        if args and args[0] in ("inspect", "logs", "exec"):
            return "[]\n" if args[0] == "inspect" else "2026-12-12T04:03:11Z INFO service started\n"
        return "Usage:  docker [OPTIONS] COMMAND\n"

    def cmd_docker_compose(self, args, stdin):
        return ("NAME                IMAGE               COMMAND             SERVICE             CREATED             STATUS              PORTS\n"
                "homelab-gitea-1     gitea/gitea:1.21    \"/usr/bin/entrypoint…\"   gitea               2 weeks ago         Up 2 weeks          0.0.0.0:3001->3000/tcp\n")

    def cmd_kubectl(self, args, stdin):
        p = self.persona
        if args and args[0] == "get":
            what = args[1] if len(args) > 1 else "pods"
            if what == "nodes":
                rows = ["NAME            STATUS   ROLES           AGE   VERSION"]
                for h in p.hosts[:3]:
                    rows.append(f"{h['hostname']:<15} Ready    {'control-plane' if 'master' in h['hostname'] else 'worker':<15} 34d   v1.29.2")
                return "\n".join(rows) + "\n"
            rows = ["NAMESPACE     NAME                                   READY   STATUS    RESTARTS   AGE"]
            ns = ["kube-system", "monitoring", "argocd", "harbor", "default"]
            names = ["kube-apiserver", "etcd", "prometheus", "grafana", "argocd-server", "harbor-core", "redis", "kafka"]
            for i, n in enumerate(names):
                rows.append(f"{ns[i%len(ns)]:<13} {n+'-'+str(hash(n)%900+100):<38} 1/1     Running   {i%3}          {(i+1)*2}d")
            return "\n".join(rows) + "\n"
        if args and args[0] == "version":
            return "Client Version: v1.29.2\nKustomize Version: v5.0.4\nServer Version: v1.29.2\n"
        if args and args[0] == "cluster-info":
            return "Kubernetes control plane is running at https://172.16.50.10:6443\nCoreDNS is running at https://172.16.50.10:6443/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\n"
        return "kubectl controls the Kubernetes cluster manager.\n"

    def cmd_mysql(self, args, stdin):
        query = ""
        user = ""
        for i, a in enumerate(args):
            if a == "-e" and i + 1 < len(args):
                query = args[i + 1]
            if a.startswith("-u") and len(a) > 2:
                user = a[2:]
            if a == "-u" and i + 1 < len(args):
                user = args[i + 1]
        if not query:
            return "ERROR 1045 (28000): Access denied for user '%s'@'localhost' (using password: YES)\n" % (user or "root")
        q = query.strip().lower()
        db = self.persona.db
        if "show databases" in q:
            rows = ["Database", db["name"], "information_schema", "mysql", "performance_schema", "sys"]
            return "\n".join(rows) + "\n"
        if "show tables" in q:
            return "\n".join(["Tables_in_" + db["name"]] + db.get("tables", [])) + "\n"
        if "user()" in q or "current_user" in q:
            return f"user()\n{user or 'root'}@{self.persona.hostname}\n"
        if "version()" in q:
            return "version()\n8.0.36-0ubuntu0.22.04.1\n"
        if q.startswith("select"):
            return "id\tname\temail\n1\tadmin\tadmin@%s\n2\tdev\tdev@%s\n3\tsvc\tservice@%s\n" % (self.persona.domain, self.persona.domain, self.persona.domain)
        if q.startswith("delete") or q.startswith("drop") or q.startswith("update"):
            return "Query OK, 0 rows affected (0.00 sec)\n"
        return "ERROR 1064 (42000): You have an error in your SQL syntax\n"

    def cmd_psql(self, args, stdin):
        return ("psql: error: connection to server at \"localhost\" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user \"postgres\"\n")

    def cmd_redis_cli(self, args, stdin):
        cmd = " ".join(a for a in args if not a.startswith("-")).upper()
        if cmd.startswith("PING"):
            return "PONG\n"
        if cmd.startswith("INFO"):
            return ("# Server\nredis_version:7.0.15\nredis_mode:standalone\nos:Linux 5.15.0-105-generic x86_64\n"
                    "process_id:1422\ntcp_port:6379\nuptime_in_days:15\n\n# Keyspace\ndb0:keys=142,expires=12,avg_ttl=0\n")
        if cmd.startswith("KEYS"):
            return "1) \"session:admin\"\n2) \"queue:emails\"\n3) \"cache:config\"\n"
        if cmd.startswith("AUTH"):
            return "OK\n"
        return "OK\n"

    def cmd_mongo(self, args, stdin):
        return "MongoDB shell version v6.0.13\nconnecting to: mongodb://127.0.0.1:27017\n"

    def cmd_tar(self, args, stdin):
        return ""

    def cmd_zip(self, args, stdin):
        return "  adding: files (deflated 72%)\n"

    cmd_unzip = cmd_zip
    cmd_gzip = cmd_tar

    def cmd_chmod(self, args, stdin):
        if len(args) < 2:
            return "chmod: missing operand\n"
        mode = args[0]
        for f in args[1:]:
            p = self.resolve(f)
            if p in self.fs.entries:
                self.fs.entries[p]["mode"] = mode
        return ""

    def cmd_chown(self, args, stdin):
        if len(args) < 2:
            return "chown: missing operand\n"
        owner = args[0].split(":")[0]
        for f in args[1:]:
            p = self.resolve(f)
            if p in self.fs.entries:
                self.fs.entries[p]["owner"] = owner
        return ""

    def cmd_mkdir(self, args, stdin):
        parents = "-p" in args
        for a in [x for x in args if not x.startswith("-")]:
            p = self.resolve(a)
            if self.fs.exists(p) and not parents:
                return f"mkdir: cannot create directory '{a}': File exists\n"
            self.fs.add_dir(p, owner=self.username, group=self.username)
        return ""

    def cmd_touch(self, args, stdin):
        for a in args:
            p = self.resolve(a)
            if not self.fs.exists(p):
                self.fs.add_file(p, b"", owner=self.username, group=self.username)
            else:
                self.fs.entries[p]["mtime"] = time.time()
        return ""

    def cmd_rm(self, args, stdin):
        recursive = "-r" in args or "-rf" in args or "-fr" in args
        targets = [a for a in args if not a.startswith("-")]
        for a in targets:
            p = self.resolve(a)
            e = self.fs.entries.get(p)
            if not e:
                return f"rm: cannot remove '{a}': No such file or directory\n"
            if e["type"] == "dir" and not recursive:
                return f"rm: cannot remove '{a}': Is a directory\n"
            self.fs.remove(p)
        return ""

    def cmd_cp(self, args, stdin):
        files = [a for a in args if not a.startswith("-")]
        if len(files) < 2:
            return "cp: missing destination file operand\n"
        src, dst = self.resolve(files[0]), self.resolve(files[1])
        data = self.fs.read(src)
        if data is None:
            return f"cp: cannot stat '{files[0]}': No such file or directory\n"
        if self.fs.isdir(dst):
            dst = dst.rstrip("/") + "/" + src.rsplit("/", 1)[-1]
        self.fs.write(dst, data)
        return ""

    def cmd_mv(self, args, stdin):
        files = [a for a in args if not a.startswith("-")]
        if len(files) < 2:
            return "mv: missing destination file operand\n"
        src, dst = self.resolve(files[0]), self.resolve(files[1])
        e = self.fs.entries.get(src)
        if not e:
            return f"mv: cannot stat '{files[0]}': No such file or directory\n"
        if self.fs.isdir(dst):
            dst = dst.rstrip("/") + "/" + src.rsplit("/", 1)[-1]
        if not self.fs.rename(src, dst):
            return "mv: invalid destination\n"
        return ""

    def cmd_ln(self, args, stdin):
        return ""

    def cmd_echo(self, args, stdin):
        text = " ".join(args)
        text = text.replace("\\n", "\n")
        return text + "\n"

    def cmd_printf(self, args, stdin):
        if not args:
            return ""
        fmt = args[0].replace("\\n", "\n").replace("\\t", "\t")
        return fmt + "\n"

    def cmd_which(self, args, stdin):
        return "".join(f"/usr/bin/{a}\n" for a in args)

    cmd_whereis = cmd_which
    cmd_locate = cmd_which

    def cmd_openssl(self, args, stdin):
        if args and args[0] == "version":
            return "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n"
        return "openssl: error: no command specified\n"

    def cmd_ssh_keygen(self, args, stdin):
        path = self.resolve(self.home.rstrip("/") + "/.ssh/id_rsa")
        if not self.fs.exists(path):
            self.fs.add_file(path, b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(hash(b"key").to_bytes(8, "big") * 20) + b"\n-----END OPENSSH PRIVATE KEY-----\n", "600", self.username, self.username)
        return f"Generating public/private rsa key pair.\nYour identification has been saved in {path}.\nYour public key has been saved in {path}.pub.\n"

    def cmd_iptables(self, args, stdin):
        topo = getattr(self.persona, "topology", {}) or {}
        rules = topo.get("firewall", [])
        if not rules:
            return ("Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n"
                    "ACCEPT     tcp  --  anywhere             anywhere             tcp dpt:ssh\n")
        lines = ["Chain INPUT (policy ACCEPT)", "target     prot opt source               destination"]
        for r in rules:
            if r["chain"] != "INPUT":
                continue
            dport = f" tcp dpt:{r['dport']}" if r.get("dport") else ""
            lines.append(f"{r['action']:<10} {r['proto']:<4} --  {r['source']:<20} anywhere{dport}")
        lines.append("\nChain FORWARD (policy DROP)")
        return "\n".join(lines) + "\n"

    def cmd_nft(self, args, stdin):
        return "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n"

    def cmd_clear(self, args, stdin):
        return "\033[2J\033[H"

    # ---- common utilities attackers expect -------------------------------
    def cmd_sleep(self, args, stdin):
        return ""

    def cmd_true(self, args, stdin):
        return ""

    def cmd_false(self, args, stdin):
        return ""

    def cmd_seq(self, args, stdin):
        try:
            nums = [int(x) for x in args if not x.startswith("-")]
        except ValueError:
            return "seq: invalid argument\n"
        if not nums:
            return ""
        if len(nums) == 1:
            start, end, step = 1, nums[0], 1
        elif len(nums) == 2:
            start, end, step = nums[0], nums[1], 1
        else:
            start, end, step = nums[0], nums[1], nums[2]
        if step == 0:
            return "seq: invalid zero increment value\n"
        out, v = [], start
        while (step > 0 and v <= end) or (step < 0 and v >= end):
            out.append(str(v)); v += step
            if len(out) >= 1000:
                break
        return "\n".join(out) + ("\n" if out else "")

    def cmd_yes(self, args, stdin):
        return ("y\n" * 100)

    def cmd_tee(self, args, stdin):
        append = "-a" in args or "--append" in args
        files = [a for a in args if not a.startswith("-")]
        for f in files:
            p = self.resolve(f)
            if append and self.fs.isfile(p):
                self.fs.write(p, (self.fs.read(p) or b"") + stdin.encode())
            else:
                self.fs.write(p, stdin.encode())
        return stdin

    def cmd_sed(self, args, stdin):
        expr, files, inplace = None, [], False
        for a in args:
            if a == "-i":
                inplace = True
            elif a.startswith("-"):
                continue
            elif expr is None:
                expr = a
            else:
                files.append(a)
        text = self._text(files[0]) if files else stdin
        if text is None:
            return f"sed: can't read {files[0]}: No such file or directory\n"
        if not expr:
            return text
        m = re.match(r"s(.)(.*?)\1(.*?)\1(.*)", expr)
        if m:
            old, new = m.group(2), m.group(3)
            if not old or len(text)+text.count(old)*(len(new)-len(old)) > 65536:
                return "sed: substitution limit\n"
            text = text.replace(old, new)
        if inplace and files:
            self.fs.write(self.resolve(files[0]), text.encode())
        return text

    def cmd_awk(self, args, stdin):
        delim, prog, files = None, None, []
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-F"):
                delim = a[2:] if len(a) > 2 else (args[i + 1] if i + 1 < len(args) else None)
                i += 2 if len(a) == 2 else 1
                continue
            if a.startswith("-"):
                i += 1
                continue
            if prog is None:
                prog = a
            else:
                files.append(a)
            i += 1
        text = self._text(files[0]) if files else stdin
        if text is None:
            return f"awk: cannot open {files[0]} (No such file or directory)\n"
        if len(prog or "") > 256 or (prog or "").count(",") > 16:
            return "awk: expression limit\n"
        out, remaining = [], 65536
        for line in text.splitlines():
            fields = line.split(delim) if delim else line.split()
            if prog and "print" in prog:
                m = re.search(r"print\s+(.*)", prog)
                parts = []
                for e in (m.group(1) if m else "$0").split(","):
                    e = e.strip()
                    if e == "$0":
                        parts.append(line)
                    elif re.fullmatch(r"\$\d+", e):
                        idx = int(e[1:]) - 1
                        parts.append(fields[idx] if 0 <= idx < len(fields) else "")
                    else:
                        parts.append(e.strip("\"'"))
                remaining -= sum(map(len, parts))+len(parts)
                if remaining < 0:
                    return "awk: output limit\n"
                out.append(" ".join(parts))
            else:
                out.append(line)
        return "\n".join(out) + ("\n" if out else "")

    def cmd_cut(self, args, stdin):
        delim = "\t"
        fields_spec = "1"
        files = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-d" and i + 1 < len(args):
                delim = args[i + 1]; i += 2; continue
            if a.startswith("-d"):
                delim = a[2:]; i += 1; continue
            if a == "-f" and i + 1 < len(args):
                fields_spec = args[i + 1]; i += 2; continue
            if a.startswith("-f"):
                fields_spec = a[2:]; i += 1; continue
            if not a.startswith("-"):
                files.append(a)
            i += 1
        text = self._text(files[0]) if files else stdin
        if text is None:
            return f"cut: {files[0]}: No such file or directory\n"
        idxs = []
        for part in fields_spec.split(","):
            if "-" in part:
                lo, hi = part.split("-", 1)
                lo = int(lo) if lo else 1
                hi = int(hi) if hi else 99
                if lo < 1 or hi < lo or hi > 4096 or hi-lo+1+len(idxs) > 256:
                    return "cut: field limit\n"
                idxs.extend(range(lo - 1, hi))
            else:
                idxs.append(int(part) - 1)
        if len(idxs) > 256 or len(delim) > 16:
            return "cut: field limit\n"
        out, remaining = [], 65536
        for line in text.splitlines():
            parts = line.split(delim)
            chosen = [parts[j] for j in idxs if 0 <= j < len(parts)]
            remaining -= sum(map(len, chosen)) + len(chosen)*len(delim) + 1
            if remaining < 0:
                return "cut: output limit\n"
            out.append(delim.join(chosen))
        return "\n".join(out) + ("\n" if out else "")

    def cmd_tr(self, args, stdin):
        if len(args) < 2:
            return "tr: missing operand\n"
        a, b = args[0], args[1]
        if a == "[:lower:]" and b == "[:upper:]":
            return stdin.upper()
        if a == "[:upper:]" and b == "[:lower:]":
            return stdin.lower()
        if len(a) == len(b):
            return stdin.translate(str.maketrans(a, b))
        return stdin

    def cmd_xargs(self, args, stdin):
        cmdargs = [a for a in args if not a.startswith("-")]
        if not cmdargs:
            cmdargs = ["echo"]
        tokens = stdin.split()
        if self.depth > 2:
            return ""
        self.depth += 1
        try:
            return self._pipeline(" ".join(cmdargs) + " " + " ".join(tokens[:50]), "")
        finally:
            self.depth -= 1

    def cmd_diff(self, args, stdin):
        files = [a for a in args if not a.startswith("-")]
        if len(files) < 2:
            return "diff: missing operand\n"
        a, b = self._text(files[0]), self._text(files[1])
        if a is None or b is None:
            return "diff: No such file or directory\n"
        la, lb = a.splitlines(), b.splitlines()
        out = []
        for i in range(max(len(la), len(lb))):
            av = la[i] if i < len(la) else None
            bv = lb[i] if i < len(lb) else None
            if av != bv:
                if av is not None:
                    out.append(f"< {av}")
                if bv is not None:
                    out.append(f"> {bv}")
        return "\n".join(out) + ("\n" if out else "")

    def cmd_lsof(self, args, stdin):
        return ("COMMAND    PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
                "sshd       812 root    3u  IPv4  12345      0t0  TCP *:22 (LISTEN)\n"
                "nginx     1422 root    6u  IPv4  12346      0t0  TCP *:80 (LISTEN)\n"
                "mysqld    1555 mysql  10u  IPv4  12347      0t0  TCP *:3306 (LISTEN)\n")

    def cmd_lsblk(self, args, stdin):
        return ("NAME   MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS\n"
                "vda    252:0    0   120G  0 disk\n"
                "└─vda3 252:3    0   117G  0 part /\n"
                "vdb    252:16   0   500G  0 disk\n"
                "└─vdb1 252:17   0   500G  0 part /mnt/data\n")

    def cmd_dmesg(self, args, stdin):
        return ("[    0.000000] Linux version " + self.persona.kernel + " (buildd@lcy02-amd64-045)\n"
                "[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz root=/dev/vda3 ro\n"
                "[    2.142235] virtio_net virtio0 eth0: renamed from eth0\n"
                "[    3.412342] EXT4-fs (vda3): mounted filesystem with ordered data mode\n")

    def cmd_lspci(self, args, stdin):
        return ("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma]\n"
                "00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n"
                "00:04.0 SCSI storage controller: Red Hat, Inc. Virtio block device\n")

    def cmd_lsusb(self, args, stdin):
        return ("Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n"
                "Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd QEMU USB Tablet\n")

    cmd_pkill = lambda self, args, stdin: ""
    cmd_kill = lambda self, args, stdin: ""
    cmd_umount = lambda self, args, stdin: ""
    cmd_mkfifo = lambda self, args, stdin: ""

    def cmd_watch(self, args, stdin):
        cmd = " ".join(a for a in args if not a.startswith("-"))
        return self._pipeline(cmd, stdin) if cmd else ""

    def cmd_nmap(self, args, stdin):
        p = self.persona
        target = next((a for a in args if not a.startswith("-") and "/" not in a and
                       not a.isdigit()), None) or p.hosts[0]["ip"]
        ports = [s for s in p.services if s.get("protocol", "tcp") == "tcp"][:10]
        lines = ["Starting Nmap 7.94 ( https://nmap.org ) at " + time.strftime("%Y-%m-%d %H:%M UTC"),
                 f"Nmap scan report for {target}",
                 "Host is up (0.00042s latency).",
                 f"Not shown: {max(0, 1000 - len(ports))} closed tcp ports (reset)",
                 "PORT     STATE SERVICE"]
        for s in ports:
            lines.append(f"{s['port']}/tcp  open  {s['service']}")
        lines.append("Nmap done: 1 IP address (1 host up) scanned in 6.42 seconds")
        return "\n".join(lines) + "\n"

    def cmd_hydra(self, args, stdin):
        target = args[-1] if args else "10.10.10.10"
        return (f"Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak\n"
                f"[DATA] max 16 tasks per 1 server, overall 16 tasks, 14344399 login tries (l:1/p:14344399)\n"
                f"[DATA] attacking ssh://{target}:22/\n"
                f"[STATUS] 0.00 tries/min, 0 tries done, 14344399 to do, 16 active\n"
                f"1 of 1 target completed, 0 valid password found\n")

    def cmd_sqlmap(self, args, stdin):
        url = next((a for a in args if a.startswith("http") or a.startswith("-u")), "")
        return (f"        ___\n       __H__\n  ___ ___[.]_____ ___ ___  {{1.8.2#stable}}\n"
                f"|_ -| . [(]     | .'| . |\n|___|_  [.]_|_|_|__,|  _|\n"
                f"      |_|V...       |_|   https://sqlmap.org\n\n"
                f"[INFO] testing connection to the target URL\n"
                f"[INFO] testing if the target URL content is stable\n"
                f"[WARNING] GET parameter does not seem to be injectable\n"
                f"[CRITICAL] all tested parameters do not appear to be injectable. Try to increase --level/--risk\n")

    def cmd_nikto(self, args, stdin):
        host = args[-1] if args else self.persona.hosts[0]["ip"]
        return (f"- Nikto v2.5.0\n---------------------------------------------------------------------------\n"
                f"+ Target IP:          {host}\n+ Target Hostname:      {self.persona.hostname}\n"
                f"+ Target Port:         {args[-2] if len(args) > 1 and args[-2].isdigit() else 80}\n"
                f"+ Server:              {self.persona.http_server}\n"
                f"+ /robots.txt: Entry '/backup/' is returned but its contents differ\n"
                f"+ /admin/: Admin login page/section found.\n"
                f"+ 2 requests: 0 error(s) and 2 item(s) reported on remote host\n")

    def cmd_msfconsole(self, args, stdin):
        return ("       =[ metasploit v6.4.2-dev                          ]\n"
                "+ -- --=[ 2387 exploits - 1235 auxiliary - 412 post       ]\n"
                "+ -- --=[ 4177 payloads - 47 encoders - 11 nops           ]\n"
                "+ -- --=[ 9 evasion                                       ]\n\n"
                "msf6 > ")

    def cmd_tcpdump(self, args, stdin):
        iface = "eth0"
        return ("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\n"
                f"listening on {iface}, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
                "12:04:01.123456 IP 10.10.10.100.52222 > 10.10.10.10.22: Flags [S], seq 123456, win 64240\n"
                "12:04:01.123789 IP 10.10.10.10.22 > 10.10.10.100.52222: Flags [S.], seq 654321, ack 123457\n"
                "3 packets captured\n3 packets received by filter\n0 packets dropped by kernel\n")

    def cmd_getent(self, args, stdin):
        if args and args[0] == "passwd" and len(args) > 1:
            u = self.persona.user(args[1])
            if u:
                return f"{u['name']}:x:{u['uid']}:{u['gid']}:{u.get('desc','')}:{u['home']}:{u.get('shell','/bin/bash')}\n"
            return ""
        return self.cmd_cat(["/etc/passwd"], "")

    def cmd_systemd_analyze(self, args, stdin):
        return "Bootup is not yet finished. Please try again later.\n"


class PowerShell(VirtualShell):
    """Minimal PowerShell flavour sharing the same VFS."""

    def prompt(self) -> str:
        win = "C:" + self.cwd.replace("/", "\\")
        return f"PS {win}> "

    def _dispatch_ps(self, cmd: str, args: list[str], stdin: str) -> str:
        low = cmd.lower()
        alias = {
            "dir": "get_childitem", "ls": "get_childitem", "gci": "get_childitem",
            "get-childitem": "get_childitem",
            "type": "get_content", "cat": "get_content", "gc": "get_content",
            "get-content": "get_content",
            "ps": "get_process", "gps": "get_process", "get-process": "get_process",
            "tasklist": "get_process",
            "gsv": "get_service", "get-service": "get_service",
            "gpsvc": "get_service",
            "whoami": "whoami", "hostname": "hostname", "ipconfig": "ipconfig",
            "systeminfo": "systeminfo", "cd": "cd", "chdir": "cd", "pwd": "pwd",
            "exit": "exit", "cls": "clear", "clear": "clear",
            "get-childitem": "get_childitem",
            "get-scheduledtask": "get_scheduledtask", "schtasks": "schtasks",
            "get-aduser": "get_aduser", "get-adcomputer": "get_adcomputer",
            "nltest": "nltest", "reg": "reg", "vssadmin": "vssadmin",
            "get-mpcomputerstatus": "get_mp", "test-netconnection": "test_net",
            "get-ciminstance": "get_cim", "get-command": "get_command",
            "get-help": "get_help", "net": "net", "cmd": "cmd",
            "invoke-webrequest": "iwr", "iwr": "iwr", "curl": "iwr", "wget": "iwr",
            "powershell": "powershell", "pwsh": "powershell",
            "get-itemproperty": "get_itemproperty", "get-item": "get_childitem",
            "get-localuser": "net", "get-localgroup": "net",
            "query": "query", "quser": "query", "klist": "klist",
            "sc": "sc", "wmic": "wmic",
            "invoke-mimikatz": "mimikatz", "mimikatz": "mimikatz",
            "procdump": "procdump", "ntdsutil": "ntdsutil",
            "certutil": "certutil", "bitsadmin": "bitsadmin",
            "set-mppreference": "set_mp", "add-mppreference": "set_mp",
            "set-executionpolicy": "ok", "compress-archive": "compress",
            "get-filehash": "filehash", "icacls": "icacls",
            "get-localuser": "net", "get-localgroup": "net",
        }
        key = alias.get(low, low)
        fn = getattr(self, "ps_" + key, None)
        if fn is None:
            if low in ("exit", "logout"):
                return "__EXIT__"
            return f"{cmd} : The term '{cmd}' is not recognized as the name of a cmdlet, function, script file, or operable program.\n"
        try:
            return fn(args, stdin)
        except Exception as exc:
            return f"{cmd} : {exc}\n"

    def ps_get_childitem(self, args, stdin):
        path = args[0] if args and not args[0].startswith("-") else self.cwd
        p = self.resolve(path)
        if self.fs.isfile(p):
            e = self.fs.entries[p]
            return f"\n    Directory: C:\\{p.strip('/').replace('/', chr(92))}\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n-a----        {time.strftime('%m/%d/%Y %I:%M %p')}   {len(e.get('content', b'')):>7} {p.rsplit('/',1)[-1]}\n"
        entries = self.fs.listdir(p)
        out = [f"\n    Directory: C:\\{p.strip('/').replace('/', chr(92))}\n",
               "Mode                 LastWriteTime         Length Name",
               "----                 -------------         ------ ----"]
        for e in entries:
            mode = "d-----" if e["type"] == "dir" else "-a----"
            size = "" if e["type"] == "dir" else str(len(e.get("content", b"")))
            out.append(f"{mode}        {time.strftime('%m/%d/%Y %I:%M %p')}   {size:>7} {e['name']}")
        return "\n".join(out) + "\n"

    def ps_get_content(self, args, stdin):
        files = [a for a in args if not a.startswith("-")]
        out = []
        for f in files:
            text = self._text(f)
            if text is None:
                out.append(f"Get-Content : Cannot find path 'C:\\{self.resolve(f).strip('/')}' because it does not exist.")
            else:
                out.append(text)
        return "\n".join(out)

    def ps_get_process(self, args, stdin):
        return ("\nHandles  NPM(K)    PM(K)      WS(K)     CPU(s)     Id  SI ProcessName\n"
                "-------  ------    -----      -----     ------     --  -- -----------\n"
                "    512      32    41200      52000       2.12    812   0 svchost\n"
                "    612      40   102400     120000      12.44   1120   0 sqlservr\n"
                "   1024      64   240000     260000      88.10   1204   0 lsass\n")

    def ps_get_service(self, args, stdin):
        return ("\nStatus   Name               DisplayName\n"
                "------   ----               -----------\n"
                "Running  DNS                DNS Server\n"
                "Running  NTDS               Active Directory Domain Services\n"
                "Running  SQLSERVERAGENT     SQL Server Agent\n"
                "Running  WinRM              Windows Remote Management\n")

    def ps_whoami(self, args, stdin):
        dom = self.persona.domain.split(".")[0].upper()
        if args and args[0].lower() == "/priv":
            return ("PRIVILEGES INFORMATION\n----------------------\n\n"
                    "Privilege Name                Description                               State\n"
                    "============================= ========================================= ========\n"
                    "SeDebugPrivilege              Debug programs                            Enabled\n"
                    "SeBackupPrivilege             Back up files and directories             Enabled\n"
                    "SeRestorePrivilege            Restore files and directories             Enabled\n")
        return f"{dom}\\{self.username}\n"

    def ps_hostname(self, args, stdin):
        return self.persona.hostname + "\n"

    def ps_ipconfig(self, args, stdin):
        p = self.persona
        return (f"\nWindows IP Configuration\n\nEthernet adapter Ethernet0:\n\n"
                f"   Connection-specific DNS Suffix  . : {p.domain}\n"
                f"   IPv4 Address. . . . . . . . . . . : {p.hosts[0]['ip']}\n"
                f"   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
                f"   Default Gateway . . . . . . . . . : {p.hosts[0]['ip'].rsplit('.',1)[0]}.1\n\n"
                f"   DNS Servers . . . . . . . . . . . : {p.hosts[0]['ip']}\n"
                f"   Primary WINS Server . . . . . . . : {p.hosts[0]['ip']}\n")

    def ps_systeminfo(self, args, stdin):
        p = self.persona
        return (f"Host Name:                 {p.hostname}\nOS Name:                   {p.os_name}\n"
                f"OS Version:                {p.os_version}\nSystem Type:               x64-based PC\n"
                f"Domain:                    {p.domain}\nLogon Server:              \\\\DC01\n"
                f"Total Physical Memory:     8,192 MB\nAvailable Physical Memory: 2,144 MB\n")

    def ps_net(self, args, stdin):
        low = [a.lower() for a in args]
        if low and low[0] == "user":
            rows = ["User accounts for \\\\DC01", "", "-------------------------------------------------------------------------------",
                    "Administrator            Guest                    krbtgt",
                    "svc_backup               j.smith                  sqlsvc"]
            return "\n".join(rows) + "\n\nThe command completed successfully.\n"
        if low and low[0] in ("group", "localgroup"):
            return ("Alias name     Domain Admins\nComment        Designated administrators of the domain\n\nMembers\n"
                    "-------------------------------------------------------------------------------\nAdministrator\n\nThe command completed successfully.\n")
        if low and low[0] in ("use", "view"):
            return ("There are no entries in the list.\n")
        return "The syntax of this command is incorrect.\n"

    def ps_get_aduser(self, args, stdin):
        return ("\nDistinguishedName : CN=John Smith,OU=IT,DC=corp,DC=local\nEnabled           : True\n"
                "GivenName         : John\nName              : John Smith\nSamAccountName    : j.smith\n"
                "Surname           : Smith\nUserPrincipalName : j.smith@corp.local\n\n"
                "DistinguishedName : CN=Backup Service,OU=Service Accounts,DC=corp,DC=local\nEnabled           : True\n"
                "Name              : Backup Service\nSamAccountName    : svc_backup\n")

    def ps_get_adcomputer(self, args, stdin):
        return "\nDC01    Windows Server 2019    OperatingSystemVersion 10.0 (17763)\nFS01    Windows Server 2019\nSQL01   Windows Server 2019\nWS-JSMITH Windows 11 Pro\n"

    def ps_nltest(self, args, stdin):
        return "DC: \\\\DC01.corp.local\n[DC]   \\\\DC01.corp.local (192.168.20.10)\nThe command completed successfully\n"

    def ps_reg(self, args, stdin):
        low = [a.lower() for a in args]
        if low and low[0] == "save":
            key = args[1] if len(args) > 1 else "HKLM\\SAM"
            out = args[2] if len(args) > 2 else "C:\\temp\\sam.hiv"
            name = out.replace("\\", "/").split("/")[-1] or "sam.hiv"
            self.fs.add_file("/temp/" + name, b"REG" + hashlib.sha256(key.encode()).digest() * 4, "600")
            return "The operation completed successfully.\n"
        return ("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\n"
                "    ProductName    REG_SZ    Windows Server 2019 Standard\n"
                "    CurrentBuild    REG_SZ    17763\n")

    def ps_vssadmin(self, args, stdin):
        return ("vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n\n"
                "No items found that satisfy the query.\n")

    def ps_get_mp(self, args, stdin):
        return ("AMServiceEnabled           : True\nAntispywareEnabled         : True\n"
                "AntivirusEnabled           : True\nRealTimeProtectionEnabled  : True\n"
                "AntivirusSignatureVersion  : 1.411.118.0\n")

    def ps_test_net(self, args, stdin):
        host = next((a for a in args if not a.startswith("-")), "127.0.0.1")
        return (f"ComputerName           : {host}\nRemoteAddress          : 192.168.20.12\n"
                f"RemotePort             : 445\nTcpTestSucceeded       : True\n")

    def ps_iwr(self, args, stdin):
        return "StatusCode        : 200\nStatusDescription : OK\nContent           : <html><body>OK</body></html>\n"

    def ps_get_scheduledtask(self, args, stdin):
        return ("\nTaskPath                                       TaskName                          State\n"
                "--------                                       --------                          -----\n"
                "\\Microsoft\\Windows\\UpdateOrchestrator\\         Schedule Scan                     Ready\n"
                "\\Microsoft\\Windows\\Defrag\\                   ScheduledDefrag                   Ready\n"
                "\\Corp\\Backup\\                                 VeeamNightly                      Ready\n")

    ps_schtasks = ps_get_scheduledtask

    def ps_get_command(self, args, stdin):
        return "CommandType     Name                                               Version    Source\n-----------     ----                                               -------    ------\nCmdlet          Get-ADUser                                         1.0.0.0    ActiveDirectory\n"

    def ps_get_help(self, args, stdin):
        return "Get-Help: Use 'Get-Help <cmdlet>' for detailed help.\n"

    def ps_cmd(self, args, stdin):
        inner = " ".join(a for a in args if a.lower() != "/c")
        return self._pipeline(inner, stdin)

    def ps_powershell(self, args, stdin):
        return "PowerShell 5.1.17763.4131\n"

    def ps_get_itemproperty(self, args, stdin):
        return ("\nImagePath    REG_EXPAND_SZ    C:\\Program Files\\Veeam\\Backup and Replication\\BackupServer\\veeam.backup.shell.exe\n"
                "\nStart        REG_DWORD        0x2\n")

    def ps_query(self, args, stdin):
        return " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n Administrator         console             1  Active      .          12/12/2026 8:01 AM\n j.smith               rdp-tcp#3           2  Active      5          12/12/2026 9:14 AM\n"

    def ps_klist(self, args, stdin):
        return "Clients: j.smith @ WS-JSMITH\nServer: krbtgt/corp.local @ CORP.LOCAL\n"

    def ps_sc(self, args, stdin):
        return "SERVICE_NAME: WinRM\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        STATE              : 4  RUNNING\n"

    def ps_wmic(self, args, stdin):
        return "Node,IPAddress,Name\nDC01,192.168.20.10,DC01\n"

    def ps_mimikatz(self, args, stdin):
        rows = []
        for u in self.persona.users:
            nt = hashlib.md5((self.persona.id + u["name"]).encode()).hexdigest()
            sha = hashlib.sha1((self.persona.id + u["name"] + "s").encode()).hexdigest()
            rows.append(f"  * Username : {u['name']}\n  * Domain   : {self.persona.domain.split('.')[0].upper()}\n"
                        f"  * NTLM     : {nt}\n  * SHA1     : {sha}\n  * Password : {u['password']}")
        return ("mimikatz # sekurlsa::logonpasswords\n\nAuthentication Id : 0 ; 999 (00000000:000003e7)\n"
                "Session           : UndefinedLogonType from 0\n" + "\n\n".join(rows) + "\n")

    def ps_procdump(self, args, stdin):
        return ("ProcDump v11.0 - Sysinternals process dump utility\n"
                "Process: lsass.exe (812)\nDump 1 complete: 48 MB written to lsass.dmp\n")

    def ps_ntdsutil(self, args, stdin):
        self.fs.add_file("/ntds.dit", b"NTDS-DUMP" + hashlib.sha256(self.persona.id.encode()).digest(),
                         "600", "Administrator", "Administrators")
        return ("ntdsutil: activate instance ntds\nntdsutil: ifm\nifm: create full c:\\temp\\ntds\n"
                "Snapshot set {a1b2c3d4} generated successfully.\nCopying ...\nIFM media created successfully.\n")

    def ps_certutil(self, args, stdin):
        if "-urlcache" in (a.lower() for a in args):
            url = next((a for a in args if a.startswith("http")), "http://10.10.10.10/payload.exe")
            self.fs.add_file("/Users/Administrator/Downloads/payload.exe", b"MZ" + hashlib.sha256(url.encode()).digest() * 8, "600")
            return f"****  Online  ****\n  0000  ...\nCertUtil: -URLCache command completed successfully.\n"
        return "CertUtil: -dump command completed successfully.\n"

    def ps_bitsadmin(self, args, stdin):
        return ("DISPLAY: 'job1' TYPE: DOWNLOAD STATE: TRANSFERRED\n"
                "Transfer complete.\n")

    def ps_set_mp(self, args, stdin):
        return "The operation completed successfully.\n"

    def ps_ok(self, args, stdin):
        return ""

    def ps_compress(self, args, stdin):
        path = "C:\\Users\\Administrator\\Desktop\\backup.zip"
        self.fs.add_file("/Users/Administrator/Desktop/backup.zip",
                         b"PK\x03\x04" + hashlib.sha256(self.persona.id.encode()).digest() * 4)
        return f"Compressing... Created {path}\n"

    def ps_filehash(self, args, stdin):
        path = next((a for a in args if not a.startswith("-")), "")
        data = self.fs.read(self.resolve(path)) if path else b""
        return f"\nAlgorithm : SHA256\nHash      : {hashlib.sha256(data or b'fake').hexdigest()}\nPath      : {path}\n"

    def ps_icacls(self, args, stdin):
        path = next((a for a in args if not a.startswith("-")), "C:\\")
        return f"{path} BUILTIN\\Administrators:(F)\n         NT AUTHORITY\\SYSTEM:(F)\n\nSuccessfully processed 1 files.\n"

    def ps_get_cim(self, args, stdin):
        return "Caption                   : Microsoft Windows Server 2019 Standard\nVersion                   : 10.0.17763\n"

    def ps_cd(self, args, stdin):
        return self.cmd_cd(args, stdin)

    def ps_pwd(self, args, stdin):
        return "C:" + self.cwd.replace("/", "\\") + "\n"

    def ps_clear(self, args, stdin):
        return "\033[2J\033[H"

    def ps_exit(self, args, stdin):
        return "__EXIT__"
