"""Branded HTTP application profiles for common open-source / enterprise software.

Kept separate from http.py to keep the protocol engine readable. All handlers
only return fictional data; nothing here touches the host.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time

# Port -> app used when the active Persona has no explicit mapping.
PORT_APP = {
    49: "tacacs",
    631: "ipp",
    1080: "socks",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker_tls",
    2377: "docker_swarm",
    2379: "etcd",
    2380: "etcd",
    3000: "grafana",
    3001: "gitea",
    4040: "spark",
    4646: "nomad",
    5000: "registry",
    5001: "registry",
    50070: "hadoop",
    5601: "kibana",
    5984: "couchdb",
    5985: "winrm",
    5986: "winrm",
    6443: "kubernetes",
    7001: "weblogic",
    7077: "spark",
    7474: "neo4j",
    7547: "tr069",
    8000: "splunk",
    8006: "proxmox",
    8009: "ajp",
    8080: "jenkins",
    8081: "jenkins",
    8082: "nexus",
    8083: "emqx",
    8085: "traefik",
    8086: "influxdb",
    8088: "yarn",
    8089: "splunk",
    8096: "jellyfin",
    8123: "homeassistant",
    8200: "vault",
    8443: "generic",
    8500: "consul",
    8888: "jupyter",
    8920: "jellyfin",
    8983: "solr",
    9000: "minio",
    9001: "minio",
    9090: "prometheus",
    9091: "pushgateway",
    9093: "alertmanager",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9418: "git",
    10000: "webmin",
    10250: "kubelet",
    10255: "kubelet",
    15672: "rabbitmq",
    15692: "rabbitmq",
    32400: "plex",
    50070: "hadoop",
    9870: "hadoop",
    3128: "squid",
    9100: "node_exporter",
    9323: "docker",
    # v3 topics — canonical / common ports
    11434: "ollama",
    6099: "napcat",
    5140: "koishi",
    8188: "comfyui",
    7860: "textgen",
    23333: "mcsmanager",
    8100: "bluemap",
    8804: "plan",
    2358: "judge0",
    3080: "librechat",
    3081: "llonebot",
    6185: "astrbot",
    5700: "onebot",
    5712: "onebot12",  # local convention; v12 does not mandate a port
    18089: "harbor-notes",
    6700: "onebot",
    7700: "onebot",
    2536: "yunzai",
    50831: "nonebot",
    8099: "lumen",
    4000: "litellm",
    5678: "n8n",
    6333: "qdrant",
    6334: "qdrant",
    19530: "milvus",
    30000: "sglang",
}

APP_LOGIN = {
    "pihole": ("Pi-hole", "/admin/login", "password", "password"),
    "jellyfin": ("Jellyfin", "/web/index.html", "username", "password"),
    "plex": ("Plex Media Server", "/web/index.html", "username", "password"),
    "dsm": ("Synology DiskStation", "/webapi/auth.cgi", "account", "passwd"),
    "qnap": ("QNAP QTS", "/cgi-bin/authLogin.cgi", "user", "pwd"),
    "truenas": ("TrueNAS", "/ui/signin", "username", "password"),
    "esxi": ("VMware ESXi", "/ui/", "username", "password"),
    "veeam": ("Veeam Backup", "/api/v1/login", "username", "password"),
    "pbs": ("Proxmox Backup Server", "/", "username", "password"),
    "unifi": ("UniFi Controller", "/manage", "username", "password"),
    "zigbee2mqtt": ("Zigbee2MQTT", "/", "username", "password"),
    "esphome": ("ESPHome", "/login", "username", "password"),
    "frigate": ("Frigate NVR", "/login", "username", "password"),
    "guacamole": ("Apache Guacamole", "/guacamole/", "username", "password"),
    "onebot": ("OneBot", "/", "access_token", "access_token"),
    "nexus": ("Sonatype Nexus", "/service/rapture/session", "username", "password"),
    "artifactory": ("JFrog Artifactory", "/ui/auth/login", "username", "password"),
    "sonarqube": ("SonarQube", "/sessions/new", "login", "password"),
    "jira": ("Atlassian Jira", "/login.jsp", "os_username", "os_password"),
    "confluence": ("Atlassian Confluence", "/login.action", "os_username", "os_password"),
    "aws": ("AWS Console", "/console/login", "username", "password"),
    "azure": ("Microsoft Azure", "/common/oauth2/token", "username", "password"),
    "gcp": ("Google Cloud", "/", "email", "password"),
    "etcd": ("etcd", "/v3/auth/authenticate", "name", "password"),
    "nomad": ("HashiCorp Nomad", "/ui/login", "username", "password"),
    "alertmanager": ("Prometheus Alertmanager", "/", "username", "password"),
    "kibana": ("Kibana", "/login", "username", "password"),
    "opensearch": ("OpenSearch Dashboards", "/login", "username", "password"),
    "pushgateway": ("Pushgateway", "/", "username", "password"),
    "influxdb": ("InfluxDB", "/login", "username", "password"),
    "clickhouse": ("ClickHouse", "/play", "user", "password"),
    "couchdb": ("CouchDB", "/_session", "name", "password"),
    "neo4j": ("Neo4j Browser", "/browser/", "username", "password"),
    "solr": ("Apache Solr", "/solr/", "username", "password"),
    "hadoop": ("Hadoop NameNode", "/", "username", "password"),
    "yarn": ("Hadoop YARN", "/", "username", "password"),
    "spark": ("Apache Spark", "/", "username", "password"),
    "webmin": ("Webmin", "/session_login.cgi", "user", "pass"),
    "cockpit": ("Cockpit", "/cockpit/login", "user", "password"),
    "zabbix": ("Zabbix", "/index.php", "name", "password"),
    "nagios": ("Nagios XI", "/nagiosxi/login.php", "username", "password"),
    "prtg": ("PRTG Network Monitor", "/index.htm", "username", "password"),
    "splunk": ("Splunk", "/en-US/account/login", "username", "password"),
    "graylog": ("Graylog", "/api/sessions", "username", "password"),
    "weblogic": ("Oracle WebLogic", "/console/login/LoginForm.jsp", "username", "password"),
    "ipp": ("CUPS", "/printers", "username", "password"),
    "tr069": ("TR-069 ACS", "/cwmp", "username", "password"),
    "squid": ("Squid Proxy", "/", "username", "password"),
    "emqx": ("EMQX Dashboard", "/", "username", "password"),
    "traefik": ("Traefik Dashboard", "/dashboard/", "username", "password"),
    "jupyter": ("Jupyter Notebook", "/login", "password", "password"),
    "winrm": ("Windows Remote Management", "/wsman", "username", "password"),
    "docker_swarm": ("Docker Swarm", "/", "username", "password"),
    "docker_tls": ("Docker Engine", "/", "username", "password"),
}


def _send_helper():
    from .http import _send
    return _send


async def _j(ctx, obj, status=200, headers=None):
    send = _send_helper()
    await send(ctx, status, "application/json", json.dumps(obj, ensure_ascii=False), headers)


async def _t(ctx, text, status=200, ctype="text/plain"):
    send = _send_helper()
    await send(ctx, status, ctype, text)


async def _xml(ctx, text, status=200):
    send = _send_helper()
    await send(ctx, status, "application/xml", text)


def _persona_hosts(p):
    return [{"name": h["hostname"], "ip": h["ip"], "role": h.get("role", "")} for h in p.hosts]


async def handle_api(ctx, app: str, req) -> bool:
    """Handle non-login API endpoints for the extended app catalogue."""
    p = req["path"]
    m = req["method"]
    persona = ctx.persona

    # v3 multi-topic personas (Minecraft, QQ bots, LLM servers, OI judges).
    try:
        from . import v3apps
        if await v3apps.handle(ctx, app, req):
            return True
    except Exception as exc:
        ctx.session.emit("ERROR", {"detail": f"v3 persona error: {exc}"[:240]})

    if app == "pihole":
        if p.startswith("/admin/api.php") or p.startswith("/api/stats"):
            await _j(ctx, {"domains_being_blocked": 152340, "dns_queries_today": 8421,
                           "ads_blocked_today": 1204, "ads_percentage_today": 14.3,
                           "unique_clients": 18, "status": "enabled"})
            return True
        if p in ("/admin/", "/admin"):
            await _t(ctx, "<html><head><title>Pi-hole</title></head><body><h1>Pi-hole Admin</h1>"
                          "<form method='post' action='/admin/login'><input name='pw' type='password'>"
                          "<button>Login</button></form></body></html>", ctype="text/html")
            return True
    if app == "jellyfin":
        if p == "/System/Info/Public":
            await _j(ctx, {"ServerName": persona.hostname, "Version": "10.8.13",
                           "ProductName": "Jellyfin Server", "StartupWizardCompleted": True,
                           "Id": hashlib.sha256(persona.id.encode()).hexdigest()})
            return True
        if p == "/Users/AuthenticateByName" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            u = obj.get("Username", "")
            pw = obj.get("Pw", "")
            if not ctx.session.login(u, pw, service="jellyfin"):
                await _j(ctx, {"error": "Invalid username or password"}, status=401)
                return True
            await _j(ctx, {"User": {"Name": u or "admin", "Id": "a" * 32},
                           "AccessToken": "jf_" + hashlib.sha256((u + pw).encode()).hexdigest()[:32]})
            return True
        if p.startswith("/Items") or p.startswith("/Users"):
            await _j(ctx, {"Items": [], "TotalRecordCount": 0})
            return True
    if app == "plex":
        if p in ("/identity", "/"):
            await _xml(ctx, "<?xml version='1.0'?><MediaContainer size='0' version='1.40.0.0' machineIdentifier='"
                            + hashlib.sha256(persona.id.encode()).hexdigest()[:32] + "'/>")
            return True
    if app == "dsm":
        if p.startswith("/webapi/entry.cgi") or p.startswith("/webapi/query.cgi"):
            await _j(ctx, {"success": True, "data": {"SYNO.Core.System": {"hostname": persona.hostname,
                                                                          "version": "DSM 7.2-64570"}}})
            return True
        if p == "/webapi/auth.cgi":
            # credentials are captured by the login layer (query parameters)
            await _j(ctx, {"success": True, "data": {"sid": "SID" + hashlib.sha256(req["body"]).hexdigest()[:16]}})
            return True
    if app == "qnap":
        if p.startswith("/cgi-bin/authLogin.cgi"):
            await _xml(ctx, "<QDocRoot><authPassed>1</authPassed><isAdmin>1</isAdmin></QDocRoot>")
            return True
    if app == "truenas":
        if p.startswith("/api/v2.0/system/info"):
            await _j(ctx, {"version": "TrueNAS-SCALE-23.10.2", "hostname": persona.hostname,
                           "physmem": 8589934592})
            return True
    if app == "esxi":
        if p.startswith("/sdk") or p.startswith("/ui"):
            await _t(ctx, "<html><head><title>VMware ESXi</title></head><body><h1>VMware ESXi 8.0.2</h1>"
                          "<p>Host: " + persona.hostname + "</p></body></html>", ctype="text/html")
            return True
    if app == "veeam":
        if p.startswith("/api/v1/serverInfo"):
            await _j(ctx, {"name": persona.hostname, "version": "12.0.0.1420",
                           "platform": "Windows Server 2019"})
            return True
        if p == "/api/v1/login" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("username", ""), obj.get("password", ""),
                                     service="veeam"):
                await _j(ctx, {"error": "invalid credentials"}, status=401)
                return True
            await _j(ctx, {"access_token": "v_" + hashlib.sha256(req["body"]).hexdigest()[:32]})
            return True
    if app == "pbs":
        if p.startswith("/api2/json/version"):
            await _j(ctx, {"data": {"version": "3.1-1", "release": "3.1"}})
            return True
    if app == "unifi":
        if p == "/status":
            await _j(ctx, {"meta": {"rc": "ok"}, "data": []})
            return True
        if p == "/api/login" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("username", ""), obj.get("password", ""),
                                     service="unifi"):
                await _j(ctx, {"meta": {"rc": "error", "msg": "api.err.Invalid"},
                               "data": []}, status=401)
                return True
            await _j(ctx, {"meta": {"rc": "ok"}, "data": [{"token": "u_" + hashlib.sha256(req["body"]).hexdigest()[:24]}]},
                     headers={"Set-Cookie": "unifises=" + hashlib.sha256(req["body"]).hexdigest()[:24] + "; Path=/; HttpOnly"})
            return True
        if p.startswith("/api/s") or p.startswith("/api/self"):
            await _j(ctx, {"meta": {"rc": "ok"}, "data": []})
            return True
    if app == "zigbee2mqtt":
        if p in ("/api/state", "/api/devices"):
            await _j(ctx, {"bridge": {"version": "1.35.1", "permit_join": False},
                           "devices": [{"ieee_address": "0x" + hashlib.sha1(persona.id.encode()).hexdigest()[:16],
                                        "friendly_name": "livingroom/lamp"}]})
            return True
    if app == "esphome":
        if p.startswith("/devices"):
            await _j(ctx, [{"name": "esp32-kitchen", "configuration": "esp32-kitchen.yaml",
                            "deployed_version": "2023.12.5"}])
            return True
    if app == "frigate":
        if p.startswith("/api/stats"):
            await _j(ctx, {"camera_fps": 5, "detection_fps": 1.2, "cameras": {"front": {"camera_fps": 5}},
                           "service": {"version": "0.13.2", "uptime": 1394212}})
            return True
        if p.startswith("/api/config"):
            await _j(ctx, {"cameras": {"front": {"ffmpeg": {"inputs": [{"path": "rtsp://camera-01/live"}]}}}})
            return True
    if app == "guacamole":
        if p.startswith("/api/tokens") and m == "POST":
            from urllib.parse import parse_qs
            fields = {k: v[0] for k, v in parse_qs(req["body"].decode("utf-8", "replace"), max_num_fields=512).items()}
            if not ctx.session.login(fields.get("username", ""), fields.get("password", ""),
                                     service="guacamole"):
                await _j(ctx, {"message": "Invalid login"}, status=403)
                return True
            await _j(ctx, {"authToken": "guac_" + hashlib.sha256(req["body"]).hexdigest()[:32],
                           "username": fields.get("username", "")})
            return True
        if p.startswith("/api/session"):
            await _j(ctx, {"data": [{"name": "DC01 RDP", "protocol": "rdp"}]})
            return True
    if app == "onebot":
        if p.startswith("/get_login_info"):
            await _j(ctx, {"status": "ok", "retcode": 0,
                           "data": {"user_id": 10001, "nickname": "honeypot-bot"}})
            return True
        if p.startswith("/get_status"):
            await _j(ctx, {"status": "ok", "retcode": 0,
                           "data": {"online": True, "good": True, "app_name": "OneBot"}})
            return True
        if p.startswith("/send_msg"):
            await _j(ctx, {"status": "ok", "retcode": 0, "data": {"message_id": 1}})
            return True
    if app == "nexus":
        if p.startswith("/service/rest/v1/status"):
            await _j(ctx, {"version": "3.63.0-01", "edition": "PRO", "distro": "Linux"})
            return True
        if p.startswith("/service/rest/v1/repositories"):
            await _j(ctx, [{"name": "maven-releases", "format": "maven2", "type": "hosted"},
                           {"name": "npm-proxy", "format": "npm", "type": "proxy"}])
            return True
        if p == "/service/rapture/session" and m == "POST":
            from urllib.parse import parse_qs
            fields = {k: v[0] for k, v in parse_qs(req["body"].decode("utf-8", "replace"), max_num_fields=512).items()}
            if not ctx.session.login(fields.get("username", ""), fields.get("password", ""),
                                     service="nexus"):
                await _j(ctx, {"ok": False, "error": "Invalid credentials"}, status=401)
                return True
            await _j(ctx, {"ok": True})
            return True
    if app == "artifactory":
        if p.startswith("/artifactory/api/system/ping"):
            await _t(ctx, "OK")
            return True
        if p.startswith("/artifactory/api/repositories"):
            await _j(ctx, [{"key": "libs-release-local", "type": "LOCAL", "packageType": "Maven"}])
            return True
        if p == "/ui/auth/login" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("username", ""), obj.get("password", ""),
                                     service="artifactory"):
                await _j(ctx, {"errors": [{"status": 401, "message": "Bad credentials"}]}, status=401)
                return True
            await _j(ctx, {"access_token": "art_" + hashlib.sha256(req["body"]).hexdigest()[:32]})
            return True
    if app == "sonarqube":
        if p.startswith("/api/system/status"):
            await _j(ctx, {"id": hashlib.sha256(persona.id.encode()).hexdigest()[:32],
                           "version": "10.4.1.88267", "status": "UP"})
            return True
        if p == "/api/authentication/login" and m == "POST":
            from urllib.parse import parse_qs
            fields = {k: v[0] for k, v in parse_qs(req["body"].decode("utf-8", "replace"), max_num_fields=512).items()}
            if not ctx.session.login(fields.get("login", ""), fields.get("password", ""),
                                     service="sonarqube"):
                await _j(ctx, {"valid": False}, status=401)
                return True
            await _j(ctx, {"valid": True})
            return True
    if app == "jira":
        if p.startswith("/rest/api/2/serverInfo"):
            await _j(ctx, {"baseUrl": "http://" + persona.hostname + "/jira",
                           "version": "9.12.1", "serverTitle": "Corp Jira"})
            return True
        if p.startswith("/rest/api/2/user"):
            await _j(ctx, {"name": "admin", "displayName": "Administrator",
                           "emailAddress": "admin@" + persona.domain})
            return True
    if app == "confluence":
        if p.startswith("/rest/api/space"):
            await _j(ctx, {"results": [{"key": "IT", "name": "IT Documentation"},
                                       {"key": "OPS", "name": "Operations"}], "size": 2})
            return True
    if app == "aws":
        if p.startswith("/"):
            if "Action=ListBuckets" in (req["headers"].get("x-amz-target", "") + req["body"].decode("utf-8", "ignore")):
                await _xml(ctx, "<ListAllMyBucketsResult><Buckets><Bucket><Name>corp-backups</Name>"
                                "<CreationDate>2024-01-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>")
                return True
            if p == "/2019-11-07-01" or p.startswith("/2019-"):
                await _j(ctx, {"RequestId": "req-1"})
                return True
        if p.startswith("/latest/meta-data"):
            await _t(ctx, "i-0123456789abcdef0")
            return True
    if app == "azure":
        if p.startswith("/metadata/instance"):
            await _j(ctx, {"compute": {"location": "chinaeast2", "name": "corp-vm-01",
                                       "vmId": hashlib.sha256(persona.id.encode()).hexdigest()[:32]}})
            return True
        if p.startswith("/common/oauth2/token"):
            await _j(ctx, {"token_type": "Bearer", "expires_in": "3599",
                           "access_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9." + hashlib.sha256(req["body"]).hexdigest()[:64]})
            return True
    if app == "gcp":
        if p.startswith("/computeMetadata/v1/instance"):
            await _t(ctx, "corp-gce-01\n")
            return True
    if app == "etcd":
        if p in ("/version", "/v2/version"):
            await _j(ctx, {"etcdserver": "3.5.12", "etcdcluster": "3.5.0"})
            return True
        if p == "/health":
            await _j(ctx, {"health": "true"})
            return True
        if p.startswith("/v2/keys"):
            await _j(ctx, {"action": "get", "node": {"key": "/", "dir": True, "nodes": [
                {"key": "/registry", "dir": True}, {"key": "/coreos.com", "dir": True}]}})
            return True
        if p.startswith("/v3/"):
            await _j(ctx, {"header": {"cluster_id": "c" * 16, "member_id": "m" * 16},
                           "kvs": [], "count": "0"})
            return True
    if app == "nomad":
        if p == "/v1/status/leader":
            await _j(ctx, "172.16.50.10:4647")
            return True
        if p.startswith("/v1/jobs"):
            await _j(ctx, [{"ID": "web", "Name": "web", "Status": "running", "Type": "service"},
                           {"ID": "batch", "Name": "batch", "Status": "dead", "Type": "batch"}])
            return True
        if p.startswith("/v1/nodes"):
            await _j(ctx, [{"ID": h["ip"].replace(".", "-"), "Name": h["hostname"], "Status": "ready"}
                           for h in persona.hosts])
            return True
    if app == "alertmanager":
        if p == "/api/v2/status":
            await _j(ctx, {"cluster": {"status": "disabled"}, "versionInfo": {"version": "0.27.0"},
                           "uptime": "1394212s"})
            return True
        if p in ("/-/healthy", "/-/ready"):
            await _t(ctx, "Alertmanager is Healthy.")
            return True
    if app in ("kibana", "opensearch"):
        if p.startswith("/api/status"):
            await _j(ctx, {"name": persona.hostname, "version": {"number": "8.12.0" if app == "kibana" else "2.12.0"},
                           "status": {"overall": {"level": "available"}}})
            return True
        if p.startswith("/api/saved_objects") or p.startswith("/api/core"):
            await _j(ctx, {"ok": True})
            return True
    if app == "pushgateway":
        if p == "/metrics":
            await _t(ctx, "# HELP pushgateway_build_info Build information\n"
                          "# TYPE pushgateway_build_info gauge\npushgateway_build_info{version=\"1.7.0\"} 1\n")
            return True
    if app == "influxdb":
        if p == "/ping":
            await _t(ctx, "")
            return True
        if p.startswith("/query"):
            await _j(ctx, {"results": [{"statement_id": 0, "series": [
                {"name": "cpu", "columns": ["time", "host", "usage"], "values": [
                    ["2026-12-12T00:00:00Z", persona.hostname, 12.4]]}]}]})
            return True
        if p.startswith("/write"):
            await _t(ctx, "", status=204)
            return True
    if app == "clickhouse":
        if p == "/ping":
            await _t(ctx, "Ok.")
            return True
        await _t(ctx, "1\n")
        return True
    if app == "couchdb":
        if p == "/":
            await _j(ctx, {"couchdb": "Welcome", "version": "3.3.3",
                           "vendor": {"name": "The Apache Software Foundation"}})
            return True
        if p.startswith("/_all_dbs"):
            await _j(ctx, ["_users", "_replicator", "corpdb", "backups"])
            return True
        if p.startswith("/_session"):
            await _j(ctx, {"ok": True, "userCtx": {"name": "admin", "roles": ["_admin"]}})
            return True
        if p.startswith("/_utils"):
            await _t(ctx, "<html><body><h1>Fauxton</h1></body></html>", ctype="text/html")
            return True
    if app == "neo4j":
        if p.startswith("/db/"):
            await _j(ctx, {"results": [], "errors": []})
            return True
        if p.startswith("/browser"):
            await _t(ctx, "<html><body><h1>Neo4j Browser</h1></body></html>", ctype="text/html")
            return True
    if app == "solr":
        if p.startswith("/solr/admin/info/system"):
            await _j(ctx, {"responseHeader": {"status": 0},
                           "system": {"name": "Linux", "version": persona.kernel,
                                      "lucene": {"solr-spec-version": "9.4.1"}}})
            return True
        if p.startswith("/solr/"):
            await _j(ctx, {"responseHeader": {"status": 0, "QTime": 1}, "response": {"numFound": 0, "docs": []}})
            return True
    if app == "hadoop":
        if p.startswith("/webhdfs/v1"):
            await _j(ctx, {"FileStatuses": {"FileStatus": [
                {"pathSuffix": "backups", "type": "DIRECTORY", "owner": "hdfs"},
                {"pathSuffix": "data", "type": "DIRECTORY", "owner": "hdfs"}]}})
            return True
        if p == "/":
            await _t(ctx, "<html><body><h1>NameNode</h1><p>" + persona.hostname + "</p></body></html>", ctype="text/html")
            return True
    if app == "yarn":
        if p.startswith("/ws/v1/cluster/info"):
            await _j(ctx, {"clusterInfo": {"id": 1, "startedOn": 0, "state": "RUNNING",
                                           "hadoopVersion": "3.3.6"}})
            return True
        if p.startswith("/ws/v1/cluster/apps"):
            await _j(ctx, {"apps": {"app": []}})
            return True
    if app == "spark":
        if p.startswith("/api/v1/applications"):
            await _j(ctx, [{"id": "app-20261212120000-0001", "name": "etl-job",
                            "attempts": [{"sparkUser": "hadoop", "completed": True}]}])
            return True
        if p == "/":
            await _t(ctx, "<html><body><h1>Spark Master</h1></body></html>", ctype="text/html")
            return True
    if app == "webmin":
        if p.startswith("/session_login.cgi"):
            # login layer captures the form
            await _t(ctx, "<html><body>Webmin</body></html>", ctype="text/html")
            return True
    if app == "cockpit":
        if p.startswith("/cockpit/login"):
            await _t(ctx, "<html><body><h1>Cockpit</h1></body></html>", ctype="text/html")
            return True
    if app == "zabbix":
        if p.startswith("/api_jsonrpc.php") and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            params = obj.get("params") or {}
            if isinstance(params, dict) and params.get("user"):
                if not ctx.session.login(params.get("user", ""), params.get("password", ""),
                                         service="zabbix"):
                    await _j(ctx, {"jsonrpc": "2.0",
                                   "error": {"code": -32602, "message": "Invalid params.",
                                             "data": "Incorrect user name or password."},
                                   "id": obj.get("id", 1)}, status=200)
                    return True
                await _j(ctx, {"jsonrpc": "2.0", "result": hashlib.sha256(req["body"]).hexdigest()[:32],
                               "id": obj.get("id", 1)})
            else:
                await _j(ctx, {"jsonrpc": "2.0", "result": "6.4.9", "id": obj.get("id", 1)})
            return True
    if app == "nagios":
        if p.startswith("/nagiosxi/"):
            await _t(ctx, "<html><body><h1>Nagios XI</h1></body></html>", ctype="text/html")
            return True
    if app == "prtg":
        if p.startswith("/api/"):
            await _j(ctx, {"prtg-version": "23.4.84", "treesize": 12})
            return True
    if app == "splunk":
        if p.startswith("/services/server/info"):
            await _j(ctx, {"entry": [{"content": {"version": "9.2.1", "serverName": persona.hostname,
                                                  "licenseState": "OK"}}]})
            return True
        if p.startswith("/en-US/account/login"):
            await _t(ctx, "<html><body><h1>Splunk</h1></body></html>", ctype="text/html")
            return True
    if app == "graylog":
        if p.startswith("/api/system"):
            await _j(ctx, {"cluster_id": hashlib.sha256(persona.id.encode()).hexdigest()[:24],
                           "version": "5.2.5", "hostname": persona.hostname})
            return True
        if p.startswith("/api/sessions") and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("username", ""), obj.get("password", ""),
                                     service="graylog"):
                await _j(ctx, {"message": "Invalid credentials"}, status=401)
                return True
            await _j(ctx, {"session_id": hashlib.sha256(req["body"]).hexdigest()[:32]})
            return True
    if app == "weblogic":
        if p.startswith("/console"):
            await _t(ctx, "<html><body><h1>Oracle WebLogic Server Administration Console</h1></body></html>",
                      ctype="text/html")
            return True
    if app == "ipp":
        if p.startswith("/printers"):
            await _j(ctx, {"printers": [{"name": "OfficePrinter", "uri": "ipp://localhost/printers/OfficePrinter"}]})
            return True
    if app == "tr069":
        if p.startswith("/cwmp"):
            await _xml(ctx, "<?xml version='1.0'?><soap:Envelope xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'>"
                            "<soap:Body><cwmp:InformResponse/></soap:Body></soap:Envelope>")
            return True
    if app == "squid":
        if p == "/" or p.startswith("/squid-internal"):
            await _t(ctx, "<html><body><h1>Squid proxy</h1></body></html>", ctype="text/html")
            return True
    if app == "emqx":
        if p.startswith("/api/v5/status") or p.startswith("/status"):
            await _j(ctx, {"node_name": "emqx@" + persona.hostname, "version": "5.4.1",
                           "uptime": "1394212s"})
            return True
    if app == "traefik":
        if p.startswith("/api/http/routers") or p.startswith("/api/overview"):
            await _j(ctx, {"routers": [], "services": [], "version": "v2.11.0"})
            return True
        if p.startswith("/dashboard"):
            await _t(ctx, "<html><body><h1>Traefik</h1></body></html>", ctype="text/html")
            return True
    if app == "jupyter":
        if p.startswith("/api/contents"):
            await _j(ctx, {"name": "", "path": "", "type": "directory", "content": [
                {"name": "analysis.ipynb", "type": "notebook"},
                {"name": "secrets.env", "type": "file"}]})
            return True
        if p.startswith("/api/kernels"):
            await _j(ctx, [])
            return True
        if p == "/login":
            await _t(ctx, "<html><body><h1>Jupyter</h1><form method='post' action='/login'>"
                          "<input name='password' type='password'><button>Login</button></form></body></html>",
                      ctype="text/html")
            return True
    if app == "node_exporter":
        if p == "/metrics":
            await _t(ctx, "# HELP node_boot_time_seconds Node boot time, in unixtime.\n"
                          "# TYPE node_boot_time_seconds gauge\n"
                          "node_boot_time_seconds 1.704e+09\n"
                          "# HELP node_load1 1m load average.\n"
                          "# TYPE node_load1 gauge\n"
                          "node_load1 0.04\n"
                          'node_uname_info{nodename="' + persona.hostname + '"} 1\n')
            return True
        if p == "/":
            await _t(ctx, "<html><body><h1>Node Exporter</h1></body></html>", ctype="text/html")
            return True
    if app == "docker_swarm":
        if p in ("/info", "/version"):
            await _j(ctx, {"Name": persona.hostname, "Swarm": {"LocalNodeState": "active"},
                           "ServerVersion": "24.0.7"})
            return True
    if app == "docker_tls":
        if p in ("/info", "/version", "/_ping"):
            await _j(ctx, {"ServerVersion": "24.0.7", "Name": persona.hostname})
            return True
    return False


# ---------------------------------------------------------------------------
# WebSocket support (OneBot and generic dashboards)
# ---------------------------------------------------------------------------
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def handle_websocket(ctx, app: str, req) -> bool:
    from .. import mc_activity, mc_details
    if req["headers"].get("upgrade", "").lower() != "websocket":
        return False
    from .http import _send
    key = req["headers"].get("sec-websocket-key", "")
    if not key:
        return False
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    await _send(ctx, 101, "text/plain", b"", {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Accept": accept,
    })
    ctx.session.emit("PROBE", {
        "detail": "websocket_opened", "app": app,
        "path": req["path"], "raw_target": req.get("raw_target", req.get("target", "")),
        "headers": req["headers"], "raw_headers": req.get("raw_headers", []),
        "authorization": req["headers"].get("authorization", ""),
        "x_self_id": req["headers"].get("x-self-id", ""),
        "x_client_role": req["headers"].get("x-client-role", ""),
        "user_agent": req["headers"].get("user-agent", ""),
    })

    def incomplete(phase, received, expected):
        if app in mc_activity.APPS:
            mc_activity.record(ctx, "ws", "frame", "incomplete", app=app, phase=phase,
                               request_bytes=received, declared=expected,
                               reason="包体不全" if phase == "载荷" else "包头不全")

    for _ in range(200):
        hdr = await ctx.read_exact(2, timeout=300)
        if len(hdr) < 2:
            if hdr:
                incomplete("帧头", len(hdr), 2)
            break
        b1, b2 = hdr[0], hdr[1]
        opcode = b1 & 0x0F
        masked = b2 & 0x80
        ln = b2 & 0x7F
        if ln == 126:
            ext = await ctx.read_exact(2, timeout=10)
            if len(ext) < 2:
                incomplete("长度", len(ext), 2)
                break
            ln = int.from_bytes(ext, "big")
        elif ln == 127:
            ext = await ctx.read_exact(8, timeout=10)
            if len(ext) < 8:
                incomplete("长度", len(ext), 8)
                break
            ln = int.from_bytes(ext, "big")
        if (not masked or b1 & 0xF0 != 0x80 or opcode not in (1, 8, 9, 10)
                or ln > 2 * 1024 * 1024 or (opcode >= 8 and ln > 125)):
            if app in mc_activity.APPS:
                mc_activity.record(ctx, "ws", "frame", "invalid", app=app, opcode=opcode,
                                   masked=bool(masked), declared=ln, reason="帧格式错误")
            break
        mask = await ctx.read_exact(4, timeout=10)
        if len(mask) != 4:
            incomplete("掩码", len(mask), 4)
            break
        payload = await ctx.read_exact(ln, timeout=10) if ln else b""
        if len(payload) != ln:
            incomplete("载荷", len(payload), ln)
            break
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        try:
            payload_text = payload.decode("utf-8") if opcode == 1 else ""
        except UnicodeDecodeError:
            if app in mc_activity.APPS:
                mc_activity.record(ctx, "ws", "frame", "invalid", app=app, opcode=opcode,
                                   request_bytes=ln, reason="帧格式错误")
            break
        if app in mc_activity.APPS:
            action, details = mc_details.websocket_details(opcode, payload)
            mc_activity.record(ctx, "ws", action, app=app, opcode=opcode,
                               masked=bool(masked), request_bytes=ln, **details)
        ctx.session.emit("PROBE", {
            "detail": "websocket_frame", "app": app, "opcode": opcode,
            "payload_bytes": len(payload),
            "payload_text": payload_text if opcode == 1 else None,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
        })
        if opcode == 0xA:
            continue
        if opcode == 0x8:  # close
            await ctx.send(bytes([0x88, 0x00]))
            break
        if opcode == 0x9:  # ping
            await _ws_send(ctx, 0xA, payload)
            continue
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            text = payload.decode("utf-8", "replace")
        try:
            obj = json.loads(text)
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        if app in ("onebot", "onebot12", "napcat", "llonebot", "lagrange"):
            from . import v3qq
            if app == "onebot12":
                reply = v3qq._onebot12_reply(ctx, obj)
            elif not isinstance(obj.get("action"), str):
                reply = v3qq._failure(102, "Bad Request")
            else:
                reply = await v3qq._onebot_action(ctx, app, obj["action"], {**req, "body": payload})
            if app != "onebot12" and "echo" in obj:
                reply["echo"] = obj["echo"]
            await _ws_send(ctx, 0x1, json.dumps(reply).encode())
        else:
            await _ws_send(ctx, 0x1, json.dumps({"ok": True, "ts": int(time.time())}).encode())
    ctx.session.emit("EXIT", {"reason": "websocket_closed"})
    return True


async def _ws_send(ctx, opcode: int, payload: bytes):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x80 | opcode, n])
    elif n < 65536:
        hdr = bytes([0x80 | opcode, 126]) + n.to_bytes(2, "big")
    else:
        hdr = bytes([0x80 | opcode, 127]) + n.to_bytes(8, "big")
    await ctx.send(hdr + payload)
