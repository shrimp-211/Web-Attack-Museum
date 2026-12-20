"""Rule-based analysis, ATT&CK mapping and periodic findings."""
from __future__ import annotations

import json
import logging
import threading
import time

from .util import now, rand_id

log = logging.getLogger("hp.analyzer")

# order matters: most specific first
ATTACK_RULES: list[tuple[tuple[str, ...], str]] = [
    (("mimikatz", "lsass", "procdump", "comsvcs.dll", "sekurlsa"), "T1003.001"),
    (("vssadmin delete", "wbadmin delete", "bcdedit", "wevtutil cl"), "T1490"),
    (("rm -rf", "shred ", "srm "), "T1485"),
    (("crontab", "schtasks", "at 0"), "T1053"),
    (("systemctl enable", "systemctl start", "service .* start", "sc create", "sc start"), "T1543"),
    (("useradd", "adduser", "net user ", "net localgroup", "passwd "), "T1136.001"),
    (("chmod +x", "chattr", "chown root"), "T1222.002"),
    (("sudo", "su -", "runas "), "T1548.003"),
    (("ssh ", "scp ", "smbclient", "net use", "psexec", "wmic /node"), "T1021"),
    (("wget ", "curl ", "certutil -urlcache", "bitsadmin", "invoke-webrequest", " iwr "), "T1105"),
    (("nc ", "ncat", "socat "), "T1095"),
    (("docker ps", "docker exec", "kubectl get", "kubectl exec"), "T1610"),
    (("tar ", "zip ", "7z ", "rar "), "T1560.001"),
    (("base64 -d", "base64 --decode", "certutil -decode"), "T1140"),
    (("powershell -enc", "-encodedcommand", "frombase64string"), "T1059.001"),
    (("python -c", "python3 -c", "perl -e"), "T1059.006"),
    (("get-aduser", "get-adcomputer", "nltest", "net group", "dsquery"), "T1087.002"),
    (("get-mpcomputerstatus", "windefend", "defender"), "T1518.001"),
    (("reg query", "reg add", "get-itemproperty hklm"), "T1012"),
    (("cat /etc/shadow", "cat /etc/passwd", "/etc/shadow", "/etc/gshadow"), "T1003.008"),
    (("/passwords.txt", "passwords.txt", ".env", "config.php.bak", "id_rsa", ".aws/credentials",
      "wp-config", ".kube/config", ".vault-token", ".docker/config.json", "all_databases.sql",
      "database.env", "vpn_config.ovpn", "debian.cnf", ".my.cnf"), "T1552.001"),
    (("find /", "locate ", "grep -r password", "grep -ri password"), "T1083"),
    (("history", ".bash_history", "psql -h", "mysql -"), "T1552"),
    (("ipconfig", "ifconfig", "ip a", "ip addr", "ifconfig -a"), "T1016"),
    (("netstat", "ss -", "ss -t", "arp -a", "route print", "ip route"), "T1016"),
    (("whoami", " id ", "id;"), "T1033"),
    (("uname", "hostname", "systeminfo", "cat /etc/os-release", "lsb_release"), "T1082"),
    (("ps aux", "ps -ef", "tasklist", "get-process", "top -"), "T1057"),
    (("net share", "smbclient -l", "net view"), "T1135"),
    (("reg save", "ntds.dit", "secretsdump"), "T1003.003"),
    (("psexec", "wmiexec", "atexec"), "T1021.002"),
    (("schtasks /create", "register-scheduledtask"), "T1053.005"),
    (("iptables -f", "iptables -x", "nft flush", "ufw disable"), "T1562.004"),
    (("history -c", "history -w", "unset histfile"), "T1070.003"),
    (("touch -r", "timestomp"), "T1070.006"),
    (("crontab -l", "crontab -e"), "T1053.003"),
    (("nmap", "masscan", "zmap"), "T1046"),
    (("hydra", "medusa", "patator"), "T1110.001"),
    (("hashcat", "john --", "johntheripper"), "T1110.002"),
    (("sqlmap", "nikto", "gobuster", "ffuf", "dirb", "wpscan"), "T1595.002"),
    (("msfconsole", "metasploit", "msfvenom"), "T1587.001"),
    (("env",), "T1082"),
    (("ls -la /", "ls /", "dir c:\\\\"), "T1083"),
]


def map_attack(cmd: str) -> str | None:
    low = " " + (cmd or "").lower() + " "
    for needles, attack in ATTACK_RULES:
        for n in needles:
            if n in low:
                return attack
    return None


class Analyzer:
    def __init__(self, core):
        self.core = core
        self.reader = core.reader
        self.bus = core.bus
        self.interval = max(1, int(core.settings.get("maintenance_interval", 30)))
        self._stop = threading.Event()
        self._thread = None
        self.last_run = 0
        self.findings_created = 0

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="hp-analyzer", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def _loop(self):
        while not self._stop.wait(self.interval):
            try:
                self.run_once()
                if not self._stop.is_set():
                    self.bus.purge()
            except Exception as exc:
                log.warning("analyzer error: %s", exc)

    # ---- helpers ---------------------------------------------------------
    def _exists(self, dedupe: str) -> bool:
        row = self.reader.one("SELECT 1 f FROM findings WHERE dedupe=?", (dedupe,))
        return row is not None

    def _finding(self, *, rule: str, severity: str, attack: str, source_ip: str,
                 campaign: str, detail: str, evidence: dict, dedupe_window: int = 3600):
        bucket = int(now() // dedupe_window)
        dedupe = f"{rule}|{campaign}|{source_ip}|{bucket}"
        if self._exists(dedupe):
            return
        self.bus.finding({
            "finding_id": rand_id("fnd_", 16), "campaign_id": campaign,
            "session_id": None, "source_ip": source_ip, "rule": rule,
            "severity": severity, "attack_id": attack, "created": now(),
            "evidence": evidence, "detail": detail, "dedupe": dedupe,
        })
        self.findings_created += 1

    # ---- rules -----------------------------------------------------------
    def run_once(self):
        t = now()
        self.last_run = t
        self._rule_port_scan(t)
        self._rule_bruteforce(t)
        self._rule_decoy_events(t)
        self._rule_uploads(t)
        self._rule_command_impact(t)
        self._rule_campaigns(t)

    def _rule_port_scan(self, t: float):
        rows = self.reader.q(
            """SELECT source_ip, campaign_id, COUNT(DISTINCT dest_port) ports, COUNT(*) conns
               FROM sessions WHERE started > ? GROUP BY source_ip, campaign_id
               HAVING ports >= 8 ORDER BY ports DESC LIMIT 50""", (t - 900,))
        for r in rows:
            sev = "high" if r["ports"] >= 20 else "medium"
            self._finding(rule="port_scan", severity=sev, attack="T1046",
                          source_ip=r["source_ip"], campaign=r["campaign_id"],
                          detail=f"15 分钟内扫描 {r['ports']} 个端口，共 {r['conns']} 个连接",
                          evidence={"ports": r["ports"], "connections": r["conns"],
                                    "window_seconds": 900},
                          dedupe_window=1800)

    def _rule_bruteforce(self, t: float):
        # Rate-limited connection floods are aggregated into PROBE events.
        rows = self.reader.q(
            """SELECT source_ip, campaign_id, service_id,
                      SUM(json_extract(data,'$.count')) n
               FROM events WHERE event_type='PROBE' AND ts > ?
                 AND CASE WHEN json_valid(data) THEN json_extract(data,'$.detail') END = 'rate_limited'
               GROUP BY source_ip, campaign_id, service_id
               HAVING n >= 100 ORDER BY n DESC LIMIT 30""", (t - 1800,))
        for r in rows:
            self._finding(rule="connection_flood", severity="high", attack="T1110",
                          source_ip=r["source_ip"], campaign=r["campaign_id"],
                          detail=f"对 {r['service_id']} 的连接被限流 {int(r['n'])} 次/30min",
                          evidence={"service": r["service_id"], "limited": int(r["n"]),
                                    "window_seconds": 1800},
                          dedupe_window=1800)
        rows = self.reader.q(
            """SELECT source_ip, campaign_id, service_id, COUNT(*) fails
               FROM events WHERE event_type='AUTH' AND ts > ?
                 AND CASE WHEN json_valid(data) THEN json_extract(data,'$.success') END = 0
               GROUP BY source_ip, campaign_id, service_id
               HAVING fails >= 5 ORDER BY fails DESC LIMIT 50""", (t - 900,))
        for r in rows:
            sev = "high" if r["fails"] >= 20 else "medium"
            self._finding(rule="brute_force", severity=sev, attack="T1110",
                          source_ip=r["source_ip"], campaign=r["campaign_id"],
                          detail=f"对 {r['service_id']} 的认证失败 {r['fails']} 次",
                          evidence={"service": r["service_id"], "failures": r["fails"],
                                    "window_seconds": 900},
                          dedupe_window=1800)

    def _rule_decoy_events(self, t: float):
        rows = self.reader.q(
            """SELECT source_ip, campaign_id, json_extract(data,'$.kind') kind,
                      COUNT(*) n, MAX(ts) last
               FROM events WHERE event_type='DECEPTION' AND ts > ? AND json_valid(data)
               GROUP BY source_ip, campaign_id, kind""", (t - 900,))
        for r in rows:
            if r["kind"] == "credential_reuse":
                self._finding(rule="honeytoken_credential_reuse", severity="critical",
                              attack="T1078", source_ip=r["source_ip"],
                              campaign=r["campaign_id"],
                              detail=f"诱饵凭据在其他服务中被使用 {r['n']} 次",
                              evidence={"count": r["n"]}, dedupe_window=3600)
            elif r["kind"] == "decoy_file":
                self._finding(rule="decoy_file_access", severity="medium",
                              attack="T1552.001", source_ip=r["source_ip"],
                              campaign=r["campaign_id"],
                              detail=f"诱饵文件被访问 {r['n']} 次",
                              evidence={"count": r["n"]}, dedupe_window=3600)

    def _rule_uploads(self, t: float):
        rows = self.reader.q(
            """SELECT u.upload_id, u.filename, u.source_ip, u.meta, s.campaign_id
               FROM uploads u LEFT JOIN sessions s ON s.session_id=u.session_id
               WHERE u.created > ? ORDER BY u.created DESC LIMIT 200""", (t - 900,))
        for r in rows:
            try:
                analysis = (json.loads(r["meta"] or "{}") or {}).get("analysis") or {}
            except Exception:
                continue
            if not isinstance(analysis, dict):
                continue
            if analysis.get("kind") == "wordlist":
                wl = analysis.get("wordlist")
                if not isinstance(wl, dict):
                    wl = {}
                self._finding(rule="password_dictionary_upload", severity="high",
                              attack="T1110.001", source_ip=r["source_ip"] or "",
                              campaign=r["campaign_id"] or "",
                              detail=f"上传密码本 {r['filename']}：{wl.get('entries', 0)} 条，"
                                     f"去重 {wl.get('unique', 0)}，平均长度 {wl.get('length_avg', 0)}",
                              evidence={"upload_id": r["upload_id"], "filename": r["filename"],
                                        "entries": wl.get("entries"), "unique": wl.get("unique"),
                                        "entropy": wl.get("entropy"),
                                        "formats": wl.get("formats")},
                              dedupe_window=3600)
            if analysis.get("risk_level") in ("high", "critical"):
                hashes = analysis.get("hashes")
                if not isinstance(hashes, dict):
                    hashes = {}
                self._finding(rule="malicious_sample_upload", severity="high",
                              attack="T1105", source_ip=r["source_ip"] or "",
                              campaign=r["campaign_id"] or "",
                              detail=f"上传可疑样本 {r['filename']}：{analysis.get('magic')}，"
                                     f"风险 {analysis.get('risk_level')}",
                              evidence={"upload_id": r["upload_id"], "sha256": hashes.get("sha256"),
                                        "magic": analysis.get("magic"), "indicators": analysis.get("indicators"),
                                        "entropy": analysis.get("entropy")},
                              dedupe_window=3600)
        rows = self.reader.q(
            """SELECT u.source_ip, s.campaign_id, COUNT(*) n, SUM(u.size) total
               FROM uploads u LEFT JOIN sessions s ON s.session_id = u.session_id
               WHERE u.created > ? GROUP BY u.source_ip, s.campaign_id""", (t - 900,))
        for r in rows:
            self._finding(rule="file_upload", severity="medium", attack="T1105",
                          source_ip=r["source_ip"] or "", campaign=r["campaign_id"] or "",
                          detail=f"上传 {r['n']} 个文件，共 {r['total']} 字节",
                          evidence={"count": r["n"], "bytes": r["total"]}, dedupe_window=3600)

    def _rule_command_impact(self, t: float):
        rows = self.reader.q(
            """SELECT s.source_ip, s.campaign_id, c.cmd, c.attack_id, c.ts
               FROM commands c LEFT JOIN sessions s ON s.session_id=c.session_id
               WHERE c.ts > ? AND c.attack_id IN ('T1485','T1490','T1003.001','T1003.003','T1003.008')
               ORDER BY c.ts DESC LIMIT 20""", (t - 900,))
        for r in rows:
            sev = "critical" if r["attack_id"] in ("T1485", "T1490", "T1003.001", "T1003.003") else "high"
            self._finding(rule="destructive_or_credential_command", severity=sev,
                          attack=r["attack_id"] or "T1059", source_ip=r["source_ip"] or "",
                          campaign=r["campaign_id"] or "",
                          detail=f"执行高危命令: {r['cmd'][:180]}",
                          evidence={"cmd": r["cmd"][:500], "attack_id": r["attack_id"]},
                          dedupe_window=1800)

    def _rule_campaigns(self, t: float):
        # Campaign-level summary: multi-service interaction within 24h
        rows = self.reader.q(
            """SELECT source_ip, campaign_id, COUNT(DISTINCT service_id) services,
                      COUNT(DISTINCT dest_port) ports, COUNT(*) n
               FROM sessions WHERE started > ?
               GROUP BY source_ip, campaign_id HAVING services >= 4""", (t - 86400,))
        for r in rows:
            self._finding(rule="multi_service_campaign", severity="info", attack="T1213",
                          source_ip=r["source_ip"], campaign=r["campaign_id"],
                          detail=f"同一来源在 24h 内访问 {r['services']} 类服务、{r['ports']} 个端口",
                          evidence={"services": r["services"], "ports": r["ports"],
                                    "sessions": r["n"]},
                          dedupe_window=86400)
