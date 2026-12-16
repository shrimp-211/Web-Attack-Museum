"""Persona engine: consistent fictional environments, virtual filesystems and decoys."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path

from .util import rand_id, sha256_hex


def _norm(path: str) -> str:
    if not path:
        return "/"
    path = path.replace("\\", "/")
    if not path.startswith("/"):
        path = "/" + path
    parts = []
    for p in path.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return "/" + "/".join(parts)


def _join(base: str, name: str) -> str:
    return _norm((base.rstrip("/") + "/" + name) if base != "/" else "/" + name)


def _parent(path: str) -> str:
    path = _norm(path)
    if path == "/":
        return "/"
    return _norm(path.rsplit("/", 1)[0] or "/")


class VFS:
    """In-memory virtual filesystem. Never touches the host filesystem."""

    def __init__(self):
        self.entries: dict[str, dict] = {}
        self.add_dir("/", "755", "root", "root")

    def add_dir(self, path: str, mode: str = "755", owner: str = "root", group: str = "root",
                mtime: float | None = None):
        path = _norm(path)
        if len(path) > 1024 or path.count("/") > 32:
            raise ValueError("virtual path limit")
        if path not in self.entries and len(self.entries) >= 2048:
            raise ValueError("virtual entry limit")
        if path != "/" and _parent(path) not in self.entries:
            self.add_dir(_parent(path), mode="755", owner="root", group="root", mtime=mtime)
        if path not in self.entries:
            if len(self.entries) >= 2048:
                raise ValueError("virtual entry limit")
            self.entries[path] = {
                "type": "dir", "mode": mode, "owner": owner, "group": group,
                "mtime": mtime or time.time() - 86400 * 30, "lure_id": None,
            }
        return path

    def add_file(self, path: str, content, mode: str = "644", owner: str = "root",
                 group: str = "root", mtime: float | None = None, lure_id: str | None = None,
                 kind: str = "file"):
        path = _norm(path)
        self.add_dir(_parent(path), mtime=mtime)
        if isinstance(content, str):
            content = content.encode("utf-8")
        self._check_write(path, content)
        self.entries[path] = {
            "type": "file", "mode": mode, "owner": owner, "group": group,
            "mtime": mtime or time.time() - 86400 * 13, "content": content,
            "lure_id": lure_id, "kind": kind,
        }
        return path

    def exists(self, path: str) -> bool:
        return _norm(path) in self.entries

    def isdir(self, path: str) -> bool:
        e = self.entries.get(_norm(path))
        return bool(e and e["type"] == "dir")

    def isfile(self, path: str) -> bool:
        e = self.entries.get(_norm(path))
        return bool(e and e["type"] == "file")

    def read(self, path: str) -> bytes | None:
        e = self.entries.get(_norm(path))
        if not e or e["type"] != "file":
            return None
        return e["content"]

    def _check_write(self, path, content):
        if len(path) > 1024 or path.count("/") > 32 or (path not in self.entries and len(self.entries) >= 2048):
            raise ValueError("virtual entry limit")
        if len(content) > 1024*1024 or len(content)+sum(
                len(e.get("content", b"")) for p, e in list(self.entries.items()) if p != path) > 4*1024*1024:
            raise ValueError("virtual file quota")

    def write(self, path: str, content) -> None:
        path = _norm(path)
        if isinstance(content, str):
            content = content.encode("utf-8")
        if self.isdir(path):
            return
        e = self.entries.get(path)
        if e:
            self._check_write(path, content)
            e["content"] = content
            e["mtime"] = time.time()
        else:
            self.add_file(path, content)

    def rename(self, src: str, dst: str) -> bool:
        src, dst = _norm(src), _norm(dst)
        if (src not in self.entries or "/" in (src, dst)
                or len(dst) > 1024 or dst.count("/") > 32):
            return False
        self.entries[dst] = self.entries.pop(src)
        return True

    def remove(self, path: str) -> bool:
        path = _norm(path)
        if path not in self.entries or path == "/":
            return False
        if self.isdir(path):
            for p in list(self.entries):
                if p == path or p.startswith(path + "/"):
                    del self.entries[p]
        else:
            del self.entries[path]
        return True

    def listdir(self, path: str) -> list[dict]:
        path = _norm(path)
        if not self.isdir(path):
            return []
        prefix = "/" if path == "/" else path + "/"
        out = []
        for p, e in self.entries.items():
            if p == path or not p.startswith(prefix):
                continue
            rest = p[len(prefix):]
            if "/" in rest:
                continue
            item = dict(e)
            item["name"] = rest
            item["path"] = p
            out.append(item)
        out.sort(key=lambda x: (x["type"] != "dir", x["name"].lower()))
        return out

    def walk(self, path: str):
        path = _norm(path)
        for p in sorted(self.entries):
            if p == path or p.startswith(path.rstrip("/") + "/"):
                yield p, self.entries[p]

    def snapshot(self) -> dict[str, dict]:
        return {p: dict(e) for p, e in self.entries.items()}


@dataclass
class Decoy:
    lure_id: str
    persona_id: str
    path: str
    kind: str
    description: str
    credentials: list[dict] = field(default_factory=list)
    content: bytes = b""


@dataclass
class Persona:
    id: str
    name: str
    env_type: str
    hostname: str
    domain: str
    network: str
    os_name: str
    os_version: str
    kernel: str
    arch: str
    shell_mode: str
    motd: str
    ssh_banner: str
    http_server: str
    users: list[dict]
    hosts: list[dict]
    services: list[dict]
    dns: dict
    http_apps: list[dict]
    shares: list[dict]
    db: dict
    presence: dict
    fs: VFS
    topology: dict = field(default_factory=dict)
    decoys: list[Decoy] = field(default_factory=list)

    # ---- convenience -----------------------------------------------------
    @property
    def home_root(self) -> str:
        return "/Users" if self.shell_mode == "powershell" else "/home"

    @property
    def docroot(self) -> str:
        return "/inetpub/wwwroot" if self.shell_mode == "powershell" else "/var/www/html"

    def user(self, name: str) -> dict | None:
        for u in self.users:
            if u["name"].lower() == (name or "").lower():
                return u
        return None

    def service(self, port: int, proto: str = "tcp") -> dict | None:
        for s in self.services:
            if int(s["port"]) == int(port) and s.get("protocol", proto) == proto:
                return s
        return None

    def service_name(self, port: int, proto: str = "tcp") -> str:
        s = self.service(port, proto)
        return s["service"] if s else "unknown"

    def app_for(self, port: int) -> str:
        for a in self.http_apps:
            if int(a["port"]) == int(port):
                return a["app"]
        from .sim.apps import PORT_APP
        return PORT_APP.get(int(port), "generic")

    def login_creds(self) -> list[tuple[str, str]]:
        return [(u["name"], u["password"]) for u in self.users]

    def rotate_decoys(self) -> list[Decoy]:
        """Issue new lure IDs for all decoy files (new generation)."""
        nonce = rand_id("", 8)
        for d in self.decoys:
            old = d.lure_id
            new = "lur_" + sha256_hex((self.id + d.path + nonce).encode())[:12]
            e = self.fs.entries.get(d.path)
            if e:
                e["lure_id"] = new
                e["mtime"] = time.time()
            d.lure_id = new
            for c in d.credentials:
                c["lure_id"] = new
        return self.decoys


def _fake_shadow(pw: str, salt: str | None = None) -> str:
    salt = salt or rand_id("", 8)
    digest = hashlib.sha512((salt + pw).encode()).hexdigest()
    return "$6$" + salt + "$" + digest


def _seed(persona_id: str) -> random.Random:
    return random.Random(int(sha256_hex(persona_id.encode())[:12], 16))


def _build_topology(p: Persona) -> dict:
    """Fictional VLAN/route/ARP/DHCP/firewall model, consistent with the persona."""
    rnd = _seed(p.id + ":topo")
    gw = p.hosts[0]["ip"] if p.hosts else "10.10.10.1"
    net = p.network
    base = ".".join(net.split(".")[:3])
    macs = {}
    for h in p.hosts:
        hd = hashlib.sha1((p.id + h["hostname"]).encode()).hexdigest()
        macs[h["ip"]] = "00:16:3e:" + ":".join(hd[i:i + 2] for i in (0, 2, 4))
    vlans = [
        {"id": 10, "name": "LAN", "cidr": net, "gateway": gw,
         "description": "Primary corporate/home LAN"},
        {"id": 20, "name": "IOT", "cidr": f"{base}.128/25", "gateway": gw,
         "description": "IoT / camera segment"},
        {"id": 99, "name": "MGMT", "cidr": f"{base}.192/26", "gateway": gw,
         "description": "Management / backup network"},
    ]
    routes = [
        {"dst": "default", "via": gw, "dev": "eth0", "metric": 100, "proto": "dhcp"},
        {"dst": net, "via": "0.0.0.0", "dev": "eth0", "metric": 0, "proto": "kernel"},
        {"dst": "172.16.0.0/12", "via": gw, "dev": "eth0", "metric": 50, "proto": "static"},
    ]
    arp = [{"ip": h["ip"], "mac": macs[h["ip"]], "iface": "eth0",
            "state": "REACHABLE"} for h in p.hosts]
    leases = []
    for i, h in enumerate(p.hosts[1:], start=10):
        leases.append({"ip": h["ip"], "mac": macs[h["ip"]], "hostname": h["hostname"],
                       "expires": f"2026-12-{12 + (i % 7):02d} 08:{i % 60:02d}:00"})
    firewall = [
        {"chain": "INPUT", "action": "ACCEPT", "proto": "tcp", "dport": 22, "source": "any"},
        {"chain": "INPUT", "action": "ACCEPT", "proto": "tcp", "dport": 80, "source": "any"},
        {"chain": "INPUT", "action": "ACCEPT", "proto": "tcp", "dport": 443, "source": "any"},
        {"chain": "INPUT", "action": "ACCEPT", "proto": "tcp", "dport": 3306, "source": net},
        {"chain": "INPUT", "action": "DROP", "proto": "tcp", "dport": 23, "source": "any"},
        {"chain": "FORWARD", "action": "DROP", "proto": "any", "dport": None, "source": "any"},
    ]
    dns_zone = [{"name": k, "type": "A", "value": v, "ttl": 300}
                for k, v in p.dns.items()]
    return {"vlans": vlans, "routes": routes, "arp": arp, "dhcp_leases": leases,
            "firewall": firewall, "dns_zone": dns_zone, "gateway": gw,
            "mac_addresses": macs}


def _build_files(p: Persona, rnd: random.Random):
    now = time.time()
    fs = p.fs
    home_root = p.home_root
    docroot = p.docroot
    users = p.users
    admin = users[0]
    admin_home = f"{home_root}/{admin['name']}"
    last_week = now - 86400 * 6

    # Core system files
    fs.add_dir("/etc", mtime=now - 86400 * 90)
    fs.add_dir("/etc/ssh")
    fs.add_dir("/var/log", mtime=now - 86400 * 90)
    fs.add_dir("/var/tmp")
    fs.add_dir("/tmp", "1777")
    fs.add_dir("/opt/backup")
    fs.add_dir("/var/backups", mtime=now - 86400 * 60)
    fs.add_dir("/srv")
    fs.add_dir(docroot)
    fs.add_dir("/root", "700", "root", "root")

    pw_rows = []
    grp_rows = []
    shadow_rows = []
    gids = {}
    if not any(u["name"] == "root" for u in users):
        pw_rows.append("root:x:0:0:root:/root:/bin/bash")
        shadow_rows.append(f"root:{_fake_shadow('toor')}:19000:0:99999:7:::")
    for u in users:
        pw_rows.append(f"{u['name']}:x:{u['uid']}:{u['gid']}:{u.get('desc','')}:{u['home']}:{u.get('shell','/bin/bash')}")
        shadow_rows.append(f"{u['name']}:{_fake_shadow(u['password'])}:{int(18000 + u['uid'])}:0:99999:7:::")
        for g in u.get("groups", []):
            gids.setdefault(g, 1000 + len(gids))
    grp_rows.append("root:x:0:")
    for g, gid in gids.items():
        members = ",".join(u["name"] for u in users if g in u.get("groups", []))
        grp_rows.append(f"{g}:x:{gid}:{members}")

    fs.add_file("/etc/passwd", "\n".join(pw_rows) + "\n", mtime=now - 86400 * 30)
    fs.add_file("/etc/shadow", "\n".join(shadow_rows) + "\n", "640", "root", "shadow", mtime=now - 86400 * 30)
    fs.add_file("/etc/group", "\n".join(grp_rows) + "\n", mtime=now - 86400 * 30)
    fs.add_file("/etc/hostname", p.hostname + "\n")
    fs.add_file("/etc/hosts", "127.0.0.1\tlocalhost\n127.0.1.1\t%s\n\n# The following lines are desirable for IPv6 capable hosts\n::1     localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n" % p.hostname)
    fs.add_file("/etc/resolv.conf", f"nameserver {p.dns.get('__resolver__', p.hosts[0]['ip'])}\nsearch {p.domain}\n")
    fs.add_file("/etc/os-release", f'NAME="{p.os_name}"\nVERSION="{p.os_version}"\nID=ubuntu\nPRETTY_NAME="{p.os_name} {p.os_version}"\nVERSION_ID="22.04"\nHOME_URL="https://www.ubuntu.com/"\n')
    fs.add_file("/etc/issue", f"{p.os_name} {p.os_version} \\n \\l\n")
    fs.add_file("/etc/timezone", "Asia/Shanghai\n")
    fs.add_file("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\nX11Forwarding yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n", "600")

    topo = p.topology or {}
    eth_ip = p.hosts[1]["ip"] if len(p.hosts) > 1 else p.hosts[0]["ip"]
    fs.add_file("/etc/network/interfaces",
                "auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n"
                f"    address {eth_ip}/24\n    gateway {topo.get('gateway', p.hosts[0]['ip'])}\n"
                "    dns-nameservers 127.0.0.1\n")
    dhcp = [f"subnet {p.network} netmask 255.255.255.0 {{",
            f"  range {'.'.join(p.network.split('.')[:3])}.100 {'.'.join(p.network.split('.')[:3])}.200;",
            f"  option routers {topo.get('gateway', p.hosts[0]['ip'])};",
            "  option domain-name-servers 127.0.0.1;"]
    for l in topo.get("dhcp_leases", []):
        dhcp.append(f"  host {l['hostname']} {{ hardware ethernet {l['mac']}; fixed-address {l['ip']}; }}")
    dhcp.append("}")
    fs.add_file("/etc/dhcp/dhcpd.conf", "\n".join(dhcp) + "\n", "644")
    fw = []
    for r in topo.get("firewall", []):
        if r.get("dport"):
            fw.append(f"-A {r['chain']} -p {r['proto']} --dport {r['dport']} -s {r['source']} -j {r['action']}")
        else:
            fw.append(f"-A {r['chain']} -p {r['proto']} -s {r['source']} -j {r['action']}")
    fs.add_file("/etc/iptables/rules.v4", "\n".join(fw) + "\n", "640", "root", "root")

    auth_lines = []
    for i in range(70):
        ip = f"{rnd.randint(11,223)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}"
        user = rnd.choice(users)["name"]
        ts = now - rnd.randint(3600, 86400 * 12)
        day = time.strftime("%b %e %H:%M:%S", time.localtime(ts))
        if rnd.random() < 0.85:
            auth_lines.append(f"{day} {p.hostname} sshd[{rnd.randint(600,32000)}]: Failed password for {user} from {ip} port {rnd.randint(30000,65000)} ssh2")
        else:
            auth_lines.append(f"{day} {p.hostname} sshd[{rnd.randint(600,32000)}]: Accepted password for {user} from {ip} port {rnd.randint(30000,65000)} ssh2")
    fs.add_file("/var/log/auth.log", "\n".join(auth_lines) + "\n", "640", "syslog", "adm")
    fs.add_file("/var/log/syslog", f"{time.strftime('%b %e %H:%M:%S')} {p.hostname} systemd[1]: Started Daily apt download activities.\n", "640", "syslog", "adm")

    # Users' home directories
    for u in users:
        home = u["home"] if u["home"].startswith("/") else f"{home_root}/{u['name']}"
        fs.add_dir(home, "750" if u["name"] != admin["name"] else "755", u["name"], u["name"])
        fs.add_dir(f"{home}/.ssh", "700", u["name"], u["name"])
        fs.add_dir(f"{home}/Documents")
        fs.add_dir(f"{home}/Downloads")
        fs.add_dir(f"{home}/projects")
        fs.add_dir(f"{home}/.config")
        fs.add_dir(f"{home}/.docker")
        fs.add_file(f"{home}/.bash_history",
                    "\n".join([
                        "sudo apt update", "sudo apt upgrade -y", "docker ps",
                        "docker compose up -d", "cd ~/projects/website", "git pull",
                        f"ssh {p.hosts[0]['hostname']}", "cat /var/log/auth.log | tail -20",
                        "sudo systemctl restart nginx", "ls -la /var/backups",
                    ]) + "\n", "600", u["name"], u["name"], mtime=now - 7200)
        fs.add_file(f"{home}/.ssh/id_rsa",
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(rnd.randbytes(400)).decode() +
                    "\n-----END OPENSSH PRIVATE KEY-----\n", "600", u["name"], u["name"])
        fs.add_file(f"{home}/.ssh/id_rsa.pub",
                    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + base64.b64encode(rnd.randbytes(120)).decode() +
                    f" {u['name']}@{p.hostname}\n")
        fs.add_file(f"{home}/.ssh/config",
                    "Host nas-01\n    HostName 10.10.10.20\n    User backup\n    IdentityFile ~/.ssh/id_rsa\n\n"
                    "Host git.home.lan\n    HostName 10.10.10.10\n    User git\n", "600", u["name"], u["name"])
        fs.add_file(f"{home}/.ssh/known_hosts",
                    f"10.10.10.10 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ{rnd.randbytes(80).hex()}\n", "600", u["name"], u["name"])
        fs.add_file(f"{home}/.bashrc", "export PATH=$PATH:/usr/local/bin\nalias ll='ls -alF'\n")

    # Project directories with configs and fake source
    proj_root = f"{admin_home}/projects"
    projects = [
        ("website", "Internal company website", "php", "nginx"),
        ("homelab-ansible", "Homelab provisioning playbooks", "yaml", "ansible"),
        ("monitoring", "Prometheus/Grafana stack", "yaml", "docker"),
    ]
    if p.id == "P-CLOUD":
        projects = [
            ("platform-infra", "Terraform for Kubernetes platform", "hcl", "terraform"),
            ("gitlab-ci", "Shared CI templates", "yaml", "gitlab-ci"),
            ("argocd-apps", "GitOps application definitions", "yaml", "argocd"),
        ]
    if p.id == "P-IOT":
        projects = [("firmware", "ESPHome device firmware", "yaml", "esphome"),
                    ("automation", "Home Assistant automations", "yaml", "homeassistant")]
    for name, desc, kind, tool in projects:
        d = f"{proj_root}/{name}"
        fs.add_dir(d)
        fs.add_file(f"{d}/README.md", f"# {name}\n\n{desc}\n\nManaged with {tool}.\n")
        fs.add_file(f"{d}/.git/config", f'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = http://git.{p.domain}/admin/{name}.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n')
        if kind == "hcl":
            fs.add_file(f"{d}/main.tf", 'provider "aws" {\n  region = "cn-north-1"\n}\n\nresource "aws_s3_bucket" "artifacts" {\n  bucket = "corp-ci-artifacts"\n}\n')
        elif kind == "yaml":
            fs.add_file(f"{d}/docker-compose.yml", f"version: '3.8'\nservices:\n  app:\n    image: {p.hostname}/app:latest\n    environment:\n      DB_HOST: 127.0.0.1\n      DB_USER: gitea\n      DB_PASS: {p.db['users'][-1]['password']}\n")

    # Decoy: password file (multiple services, consistent with persona)
    db_user = p.db["users"][-1]
    db_pass = db_user["password"]
    user0 = users[0]
    passwords_txt = (
        "# Service passwords - rotate quarterly!\n"
        f"HomeRouter admin / {user0['password']}\n"
        f"NAS backup / {user0['password']}\n"
        f"MySQL {db_user['user']} / {db_pass}\n"
        f"Gitea admin / {user0['password']}\n"
        f"Grafana admin / {user0['password']}\n"
        f"SSH admin@{p.hostname} / {user0['password']}\n"
        f"VPN vpnuser / Vpn!{rnd.randint(1000,9999)}\n"
    )
    lure_pw = "lur_" + sha256_hex((p.id + "passwords.txt").encode())[:12]
    fs.add_file(f"{admin_home}/passwords.txt", passwords_txt, "600", admin["name"], admin["name"],
                lure_id=lure_pw, kind="credential_file")

    env_content = (
        "APP_ENV=production\nAPP_DEBUG=false\nAPP_URL=http://%s\n\n"
        "DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=%s\nDB_USERNAME=%s\nDB_PASSWORD=%s\n\n"
        "REDIS_HOST=127.0.0.1\nREDIS_PASSWORD=null\nREDIS_PORT=6379\n"
    ) % (p.domain, p.db["name"], db_user["user"], db_pass)
    lure_env = "lur_" + sha256_hex((p.id + ".env").encode())[:12]
    lure_env_db = "lur_" + sha256_hex((p.id + "database.env").encode())[:12]
    lure_php = "lur_" + sha256_hex((p.id + "config.php.bak").encode())[:12]
    fs.add_file(f"{docroot}/.env", env_content, "640", "www-data", "www-data", lure_id=lure_env, kind="credential_file")
    fs.add_file("/opt/backup/database.env", env_content, "600", lure_id=lure_env_db, kind="credential_file")

    # AWS / cloud credentials decoy
    aws_table = "".join(rnd.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    aws_secret = base64.b64encode(rnd.randbytes(30)).decode().rstrip("=")
    aws_content = f"[default]\naws_access_key_id = AKIA{aws_table}\naws_secret_access_key = {aws_secret}\nregion = cn-north-1\n"
    lure_aws = "lur_" + sha256_hex((p.id + "aws").encode())[:12]
    fs.add_file(f"{admin_home}/.aws/credentials", aws_content, "600", admin["name"], admin["name"],
                lure_id=lure_aws, kind="cloud_credential")
    fs.add_file(f"{admin_home}/.aws/config", "[default]\nregion = cn-north-1\noutput = json\n")

    # Docker registry creds
    docker_auth = base64.b64encode(f"admin:{user0['password']}".encode()).decode()
    fs.add_file(f"{admin_home}/.docker/config.json",
                json.dumps({"auths": {f"registry.{p.domain}": {"auth": docker_auth, "email": "admin@corp.local"}}}, indent=2) + "\n",
                "600", admin["name"], admin["name"])

    # VPN config
    fs.add_file(f"{admin_home}/Downloads/vpn_config.ovpn",
                f"client\ndev tun\nproto udp\nremote vpn.{p.domain} 1194\nresolv-retry infinite\nnobind\n"
                f"auth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\n{base64.b64encode(rnd.randbytes(120)).decode()}\n-----END CERTIFICATE-----\n</ca>\n")

    # MySQL config with credentials
    fs.add_file("/etc/mysql/debian.cnf",
                "[client]\nhost = localhost\nuser = debian-sys-maint\npassword = " + base64.b64encode(rnd.randbytes(12)).decode() + "\n",
                "600")
    fs.add_file("/root/.my.cnf", f"[client]\nuser=root\npassword={p.db['users'][0]['password']}\n", "600", "root", "root",
                lure_id="lur_" + sha256_hex((p.id + "mycnf").encode())[:12], kind="credential_file")

    # SQL dump with fake user hashes
    dump_rows = []
    for i in range(60):
        nm = rnd.choice(["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]) + str(rnd.randint(1, 99))
        dump_rows.append(f"INSERT INTO users VALUES ({1000+i},'{nm}','{_fake_shadow('pw'+str(i))}','{nm}@corp.local');")
    fs.add_file("/var/backups/mysql/all_databases.sql",
                f"-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: localhost    Database: {p.db['name']}\n--\n"
                f"CREATE DATABASE IF NOT EXISTS `{p.db['name']}`;\nUSE `{p.db['name']}`;\n" + "\n".join(dump_rows) + "\n",
                "600", lure_id="lur_" + sha256_hex((p.id + "sqldump").encode())[:12], kind="backup")

    # Web content
    fs.add_file(f"{docroot}/index.html",
                f"<!DOCTYPE html><html><head><title>{p.hostname}</title></head><body>\n"
                f"<h1>{p.hostname}</h1><p>{p.env_type}</p><p>Managed by {admin['name']}</p></body></html>\n")
    fs.add_file(f"{docroot}/robots.txt", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /.git/\n")
    fs.add_file(f"{docroot}/.git/config", f'[core]\n\tbare = false\n[remote "origin"]\n\turl = http://git.{p.domain}/web/site.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n')
    fs.add_file(f"{docroot}/config.php.bak",
                f"<?php\n$db_host = '127.0.0.1';\n$db_user = '{db_user['user']}';\n$db_pass = '{db_pass}';\n$db_name = '{p.db['name']}';\n",
                "640", lure_id=lure_php, kind="credential_file")
    fs.add_file(f"{docroot}/backup.zip", b"PK\x03\x04" + rnd.randbytes(2048) + b"PK\x05\x06" + b"\x00" * 18,
                "644", kind="backup", lure_id="lur_" + sha256_hex((p.id + "wwwzip").encode())[:12])

    # Windows-style shared folders / AD files
    if p.shell_mode == "powershell":
        fs.add_dir("/Shares", "755", "Administrator", "Domain Users")
        for share in p.shares:
            sp = "/Shares/" + share["name"]
            fs.add_dir(sp, "755", "Administrator", "Domain Users")
            fs.add_file(f"{sp}/README.txt", f"{share['comment']}\n")
            fs.add_file(f"{sp}/budget_2026.xlsx", b"PK\x03\x04" + rnd.randbytes(512))
        fs.add_file("/Users/Administrator/Desktop/passwords.txt",
                    f"Domain Admin: {users[0]['name']} / {users[0]['password']}\nSQL sa: sa / {p.db['users'][0]['password']}\n",
                    "600", "Administrator", "Administrators")
        fs.add_file("/Users/Administrator/Documents/veeam_config.xml",
                    f"<BackupServer><User>svc_backup</User><Password>{users[1]['password']}</Password></BackupServer>\n")

    # Persona-specific extra decoys
    if p.id == "P-CLOUD":
        fs.add_dir("/Users" if False else admin_home + "/.kube")
        fs.add_file(f"{admin_home}/.kube/config",
                    "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://k8s-master-01:6443\n    certificate-authority-data: " + base64.b64encode(rnd.randbytes(200)).decode() + "\n  name: kubernetes\nusers:\n- name: admin\n  user:\n    token: " + base64.urlsafe_b64encode(rnd.randbytes(32)).decode() + "\n",
                    "600", admin["name"], admin["name"], lure_id="lur_" + sha256_hex((p.id + "kube").encode())[:12], kind="cloud_credential")
        fs.add_file(f"{admin_home}/.vault-token", "hvs." + base64.urlsafe_b64encode(rnd.randbytes(24)).decode().rstrip("="),
                    "600", admin["name"], admin["name"], lure_id="lur_" + sha256_hex((p.id + "vault").encode())[:12], kind="cloud_credential")
        fs.add_file("/opt/backup/etcd-snapshot.db", b"ETCD" + rnd.randbytes(1024), "600")
    if p.id == "P-IOT":
        fs.add_file("/etc/config/wireless", "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'HomeIoT'\n\toption encryption 'psk2'\n\toption key '" + "".join(rnd.choice("abcdef0123456789") for _ in range(12)) + "'\n", "600")
        fs.add_file("/root/.ash_history", "uci show wireless\nwifi reload\nps\nlogread | tail -50\n", "600", "root", "root")
        fs.add_file("/etc/config/dhcp", "config dnsmasq\n\toption domainneeded '1'\n\toption local '/iot.lan/'\n\toption domain 'iot.lan'\n", "600")

    # Root history
    fs.add_file("/root/.bash_history",
                "cd /opt/backup\nls -la\ntar czf /var/backups/www-$(date +%F).tar.gz /var/www/html\nmysql -u root -p --all-databases > /var/backups/mysql/all_databases.sql\n"
                "docker ps --format '{{.Names}}\\t{{.Image}}'\nsystemctl status nginx\n", "600", "root", "root")

    # Build decoy registry from entries flagged with lure_id
    for path, e in fs.entries.items():
        if e.get("lure_id"):
            kind = e.get("kind", "file")
            desc = {
                "credential_file": "凭据/密码本文件",
                "cloud_credential": "云凭据/服务令牌",
                "backup": "备份文件",
            }.get(kind, "诱饵文件")
            creds = []
            content = e.get("content", b"")
            try:
                text = content.decode("utf-8", "ignore")
            except Exception:
                text = ""
            if path.endswith("passwords.txt"):
                creds = [{"username": db_user["user"], "password": db_pass, "service": "mysql", "host": "127.0.0.1", "lure_id": e["lure_id"]},
                         {"username": user0["name"], "password": user0["password"], "service": "ssh", "host": p.hostname, "lure_id": e["lure_id"]},
                         {"username": users[1]["name"], "password": users[1]["password"], "service": "ssh", "host": p.hostname, "lure_id": e["lure_id"]}]
            elif path.endswith(".my.cnf"):
                root_db = p.db["users"][0]
                creds = [{"username": root_db["user"], "password": root_db["password"], "service": "mysql", "host": "127.0.0.1", "lure_id": e["lure_id"]}]
            elif path.endswith(".env") or path.endswith("config.php.bak"):
                creds = [{"username": db_user["user"], "password": db_pass, "service": "mysql", "host": "127.0.0.1", "lure_id": e["lure_id"]}]
            elif path.endswith("config.json"):
                creds = [{"username": "admin", "password": user0["password"], "service": "docker-registry", "host": f"registry.{p.domain}", "lure_id": e["lure_id"]}]
            elif path.endswith(".credentials"):
                creds = [{"username": "AKIA" + aws_table, "password": aws_secret, "service": "aws", "host": "cn-north-1", "lure_id": e["lure_id"]}]
            elif path.endswith("vpn_config.ovpn"):
                creds = [{"username": "vpnuser", "password": "Vpn!2024", "service": "openvpn", "host": f"vpn.{p.domain}", "lure_id": e["lure_id"]}]
            elif path.endswith("veeam_config.xml"):
                creds = [{"username": "svc_backup", "password": users[1]["password"], "service": "smb", "host": "FS01", "lure_id": e["lure_id"]}]
            p.decoys.append(Decoy(e["lure_id"], p.id, path, kind, desc, creds, content[:4096]))
    return fs


def build_personas(config_path: Path | None = None) -> list[Persona]:
    if config_path is None:
        config_path = Path(__file__).resolve().parent.parent / "config" / "personas.json"
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    personas = []
    for item in raw:
        osd = item.get("os", {})
        p = Persona(
            id=item["id"], name=item["name"], env_type=item["env_type"],
            hostname=item["hostname"], domain=item["domain"], network=item["network"],
            os_name=osd.get("name", "Linux"), os_version=osd.get("version", ""),
            kernel=osd.get("kernel", ""), arch=osd.get("arch", "x86_64"),
            shell_mode=item.get("shell_mode", "posix"),
            motd=item.get("motd", ""), ssh_banner=item["ssh_banner"],
            http_server=item.get("http_server", "nginx"),
            users=item["users"], hosts=item["hosts"], services=item["services"],
            dns=item.get("dns", {}), http_apps=item.get("http_apps", []),
            shares=item.get("shares", []), db=item.get("db", {}),
            presence=item.get("presence", {}),
            fs=VFS(), decoys=[],
        )
        p.topology = _build_topology(p)
        _build_files(p, _seed(p.id))
        personas.append(p)
    return personas


class PersonaSet:
    def __init__(self, personas: list[Persona], pin: str | None = None):
        self.personas = personas
        self.pin = pin
        self.by_id = {p.id: p for p in personas}

    def for_ip(self, ip: str) -> Persona:
        if self.pin and self.pin in self.by_id:
            return self.by_id[self.pin]
        idx = int(sha256_hex(ip.encode())[:8], 16) % len(self.personas)
        return self.personas[idx]

    def get(self, pid: str) -> Persona | None:
        return self.by_id.get(pid)
