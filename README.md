# Web-Attack-Museum — Full-Port Hybrid Honeypot v2.7（工程实现版）

> **脱敏说明**：仓库中的 `203.0.113.10` 是 RFC 5737 文档示例地址，请替换为实际服务器 IP；
> 所有部署密码/密钥均为 `CHANGE_ME_*` 占位符或由环境变量提供，请勿提交真实凭据。
> `config/personas.json`、`real-services/dynamic/ssh/fake/**` 与 `real-services/backends/mssql/seed.sql`
> 中的账号/密钥是蜜罐诱饵专用的合成本地数据，不是真实凭据。证据数据、PCAP、日志、密钥与
> 运行配置不包含在仓库中（见 `.gitignore`）。本仓库沿用原仓库的 MPL-2.0 许可证（见 `LICENSE`）。

全端口混合高交互蜜罐与攻击链取证平台。按《设计方案》L0–L7 分层实现，在 2 vCPU /
1.6 GB 的服务器上采用「单进程 Python 引擎 + nftables 全端口接入 + SQLite/JSONL 证据链」
的轻量架构；真实运维服务固定在 **65530–65533**，应用级高保真后端固定在
**49（TACACS+）/ 1433（MSSQL/TDS）/ 1521（Oracle TNS）**，其余 1–65535 全部由蜜罐接管。

## 访客攻击观测站

[页面部署、统计口径和验证](visitor/README.md) · 展示 24 小时、7 天和 30 天的攻击告警、来源数量、趋势、类型、风险等级和活跃时段。
独立静态站点只读取延迟导出的聚合数据，默认不对外开放，管理控制台保持独立。

## 一、当前部署（示例地址 203.0.113.10）

| 用途 | 端口 | 说明 |
|---|---|---|
| 真实管理 SSH | 65530 | 独立 `ssh-admin.service`（密钥登录） |
| Web 控制台 | 65531 | 仅绑定 127.0.0.1，经 SSH 隧道访问 |
| 真实 Gitea | 65532 | Docker 容器，虚构仓库/`.env` 诱饵 |
| 真实 Grafana | 65533 | Docker 容器，虚构监控面板 |
| 高保真 TACACS+ | 49 | Docker 真实 `tac_plus` 后端，真实认证成功/失败 |
| 高保真 MSSQL/TDS | 1433 | Docker Babelfish/PostgreSQL 16，真实 TDS 登录与 SQL |
| 高保真 Oracle TNS | 1521 | Docker TNS listener，tnsping ACCEPT / ORA-12514 |
| 全端口 TCP | 1–65535（除上述 + 49/1433/1521 + 10101/2222/830/PASV） | nftables REDIRECT → 127.0.0.1:10101 |
| 全端口 UDP | 1–65535（除 65530–65533、68/546） | nftables TPROXY → 127.0.0.1:10102 |
| SSH / Telnet 模拟 | 22 / 2222 / 830 | 22 为迁移后由蜜罐接管；830 支持 NETCONF 子系统 |
| Prometheus | 127.0.0.1:9090 | 容器，抓取 11 个目标（含 hp-core/节点/真实服务/三个专用后端/blackbox/PG exporter） |
| Alertmanager | 127.0.0.1:9093 | 容器，扫描/爆破/磁盘/容器等告警 |
| node-exporter | 127.0.0.1:9100 | 容器，主机 CPU/内存/磁盘/网络 |
| hp-core 指标 | 127.0.0.1:9101，容器脚本另绑定 Docker 网关 | 会话/事件/凭据/诱饵/上传/容器资源 |
| PCAP | — | `/var/lib/hp-pcap/`，按小时/128MB 轮转，不覆盖旧文件 |

蜜罐核心 `hp-core` 以 **host-network Docker 容器**运行（`hp-core:2.3`，NET_ADMIN/
NET_RAW/NET_BIND_SERVICE、`nofile=65535`、512MB 内存/1.5 CPU 上限），systemd 的
`hp-core.service` 已停用；nftables（`hp-net`）与 PCAP（`hp-pcap`）仍由宿主机 systemd 管理。

## 二、目录

```
hp/
  persona.py        L0 Persona 引擎：4 套虚构环境、虚拟文件系统、诱饵注册
  dispatcher.py     L1/L2 全端口 TCP REDIRECT + UDP TPROXY、TLS 升级、会话调度
  router.py         未知端口协议识别、临时端口路由、识别记录
  ssh.py            SSH 高交互：假 Shell / exec / SFTP / NETCONF 子系统
  llm_unknown.py    未知协议的 LLM 分类与合成响应（OpenAI 兼容）
  llm_client.py     OpenAI /chat/completions 客户端（stdlib，模型列表/JSON mode）
  metrics.py        Prometheus 指标端点与容器资源采集
  real.py           真实服务容器日志 → REAL 事件
  sim/
    http.py         品牌化 Web 应用与登录/上传/WebShell/WebSocket
    apps.py         扩展应用目录（40+ 开源/企业软件 API 与登录页）
    ftp.py telnet.py mail.py db.py windows.py misc.py mqtt.py
    extra.py        SOCKS5/PPTP/Modbus/IEC104/DNP3/EtherNet-IP/TACACS+/
                    ZooKeeper/STOMP/Git/Cassandra/Bolt/SIP/TeamSpeak/AJP…
    udp.py          DNS/SNMP/NTP/DHCP/TFTP/RADIUS/SIP/CoAP/SSDP/mDNS
    generic.py      未知端口：启发式识别 → 临时路由 → LLM 分类 → LLM 合成响应 → 确定性画像
    sshproxy.py     未知端口识别为 SSH 后带 PROXY v1 头代理到本地 2222
  shell.py          虚拟 Shell（POSIX / PowerShell，含攻击工具模拟）
  creds.py          CBPI：AES-GCM 凭据、HMAC 指纹、蜜标复用匹配
  bus.py            统一事件、JSONL 哈希链、SQLite 索引
  analyzer.py       规则引擎（扫描/爆破/诱饵/上传/高危命令/ATT&CK）
  report.py         证据包（ZIP + manifest 哈希 + HTML 报告）
  reader.py         SQLite 只读查询、总览与 Prometheus 聚合
  web.py            本地控制台 HTTP 服务和认证
  console/          控制台 HTML、CSS 和 JavaScript，无需前端构建
  console_events.py 事件筛选与游标分页
  console_reports.py 证据包列表、打开和签名校验
scripts/            hp-net.sh（nft+TPROXY）、migrate-admin-ssh.sh、
                    install-real-services.sh、install-core-container.sh、
                    install-backends.sh、test-backends.sh
real-services/      Prometheus/Alertmanager/Blackbox 配置、Grafana 仪表盘
real-services/backends/  tacacs（真实 tac_plus）、mssql（Babelfish）、oracle（TNS）
systemd/            hp-net / hp-pcap（hp-core 已由容器接管）
tests/selftest.py   历史端到端回归（需服务器完整依赖，含 cryptography）
tests/test_*_local.py、tests/ops_ui.js  离线模拟器/分发/站点/后台检查
```

## 三、协议与端口覆盖

**基础服务**：SSH（含 SFTP/SCP 子系统）、Telnet、FTP、SMTP/SMTPS、POP3/POP3S、
IMAP/IMAPS、ManageSieve、HTTP/HTTPS、rsync、RTSP、AFP、IRC、Minecraft。

**Windows / 企业**：SMB2、RDP、LDAP/LDAPS/GC、Kerberos、MSRPC、WinRM、VNC、NetBIOS。

**数据库 / 消息**：MySQL/MariaDB、PostgreSQL、MSSQL、Oracle TNS、Redis/Sentinel、
Memcached、MongoDB、AMQP、Kafka、MQTT/MQTTS、STOMP、Cassandra、Neo4j Bolt。

**Web / 开源应用**（登录捕获 + API 伪装）：Gitea、GitLab、Jenkins、Grafana、Prometheus、
Alertmanager、Pushgateway、Kibana、Elasticsearch/OpenSearch、Vault、Vaultwarden、
Consul、Nomad、etcd、Docker Engine/Swarm/Registry、Kubernetes/kubelet、Harbor、
Argo CD、Portainer、Proxmox VE/PBS、MinIO、Nextcloud、Jellyfin、Plex、Pi-hole、
TrueNAS、Synology DSM、QNAP、VMware ESXi、Veeam、UniFi、Home Assistant、Zigbee2MQTT、
ESPHome、Frigate、Guacamole、OneBot（HTTP/WebSocket）、Nexus、Artifactory、SonarQube、
Jira、Confluence、Webmin、Cockpit、Zabbix、Nagios、PRTG、Splunk、Graylog、
InfluxDB、ClickHouse、CouchDB、Neo4j Browser、Solr、Hadoop/YARN/Spark、Jupyter、
AWS/Azure/GCP 元数据与登录接口、WordPress、Tomcat、phpMyAdmin、Adminer、OWA、
路由器/摄像头/NVR、Weblogic、CUPS/TR-069、Squid 等。

**ICS / 网络设备**：Modbus/TCP、IEC 60870-5-104、DNP3、EtherNet/IP、OPC UA TCP、
Siemens S7comm、DICOM、TACACS+、BGP、NETCONF（SSH 子系统）、SNMP、NTP、TFTP、DHCP、
RADIUS（含 1645/1646）、SIP（UDP/TCP/TLS）、CoAP、SSDP、WS-Discovery、mDNS、LLMNR、
NetBIOS-NS/DGM、SLP、IPMI、GELF、STUN（3478）、RTMP、NRPE、Zabbix trapper、
Graphite、StatsD、Collectd、SVN、CVS、MGCP、H.323、SCCP、NVR 私有端口、AMQPS、
XMPP over TLS 等。

**未知端口自动识别与临时重定向**（`router.py` + `generic.py`）：

1. 读取客户端首包（≤16B，0.8s 窗口），按 HTTP/SSH/TLS/SMB/RDP/PostgreSQL/Modbus/
   Redis/SMTP/IMAP/STOMP/SIP/RTSP/IRC/SOCKS5/MQTT/XMPP/LDAP/Git 等签名做启发式识别；
2. 命中本机已部署协议时，把“目标端口 → 协议”写入 **300 秒 TTL** 的临时映射，立即交给
   对应模拟器；SSH 走 `sshproxy.py`，携带 PROXY v1 头代理到本地 2222，保留来源 IP；
3. 后续连接若首包与旧映射冲突（端口被其他扫描器“污染”），以新首包为准即时覆盖映射，
   避免 SSH 客户端被错误地按 IMAP 处理；
4. 启发式失败时调用 LLM，把首包与**本机已部署协议列表**一起分类；分类属于已部署协议
   则自动重定向；不属于则让 LLM 生成协议响应/banner；LLM 不可用时回退确定性画像；
5. 每次识别写入 `protocol_detections` 表和 `PROBE / protocol_detected` 事件，控制台
   “监控”页展示当前映射、命中次数与最近识别；识别/生成均计入证据链。

**任意未注册端口**：最终回退按 `SHA256(persona:port)` 确定性选择 FTP/SMTP/POP3/IMAP/
IRC/VNC/RTSP/Telnet/SSH/横幅等画像，保证每个开放端口都有可观测响应并记录事件；
不做主机执行。

**全端口服务目录**：`config/port_catalog_raw.json` 来自 nmap-services（端口/协议/
服务名/频率），`hp/portcat.py` 为 1–65535 每个端口给出：
已分配服务、默认开源软件（如 80→nginx、22→OpenSSH、3306→MySQL/MariaDB、
6379→Redis）、协议与频率；未注册端口按 IANA well-known / user / dynamic 区间
诚实标记，不虚构服务。控制台“端口目录”页支持按端口/服务/软件搜索，并展示
近 24h 热门请求端口、实际协议、目录服务、默认软件、对应后端与常驻状态。

**专用高保真后端（49/1433/1521）**：这三个端口不再进入 hp-core 模拟器，而是由
`hp-real` Docker 网络中的独立容器提供；nftables 通过 `dedicated_app_ports` 明确排除，
Docker 直接发布原生端口，来源 IP 保留。容器日志由 `hp.real` 采集为 `origin=REAL`
事件，Prometheus/Blackbox/Postgres exporter 与 Grafana 全量监控。其余 1–65535
端口（除 65530–65533）仍全部由蜜罐接管。

## 四、真实服务层（L3）

65532/65533 运行真实服务，均使用独立 `hp-real` Docker 网络、命名卷、内存/CPU/PID
限制、`cap-drop ALL` + 最小能力、`no-new-privileges`；容器出站到 `eth0` 由 nftables
`hp_real` 表阻断，入站发布端口正常。

| 服务 | 端口 | 账号（虚构） | 说明 |
|---|---|---|---|
| Gitea 1.21 | 65532 | `sysadmin` / 由 `GITEA_PASS` 设置 | 3 个虚构仓库；`deploy/.env` 含与 Persona MySQL 一致的合成凭据 |
| Grafana 10.2.3 | 65533 | `sysadmin` / 由 `GRAFANA_PASS` 设置 | 虚构监控环境 |

容器 stdout 由 `hp.real` 采集为 `origin=REAL` 事件（Gitea 请求日志含来源 IP），进入统一
事件链/控制台。健康检查：`curl http://127.0.0.1:65532/api/v1/version`、
`curl http://127.0.0.1:65533/api/health`。

### 专用应用级高保真后端（49 / 1433 / 1521）

| 容器 | 端口 | 实现 | 说明 |
|---|---|---|---|
| `hp-tacacs` | 49/TCP | 真实 `tac_plus` F4.0.4.29a（kravietz fork） | 真实 TACACS+ 认证；4 个合成用户；syslog→stdout 后由 `hp.real` 解析 AUTH/CONNECT |
| `hp-mssql` | 1433/TCP | Babelfish for PostgreSQL 16.2（TDS 真实后端） | 真实 TDS 登录与 SQL；`master` 入口，`corpdb` 示例库（users/customers/secrets/notes） |
| `hp-oracle` | 1521/TCP | Python TNS listener（协议级高保真） | `tnsping`/`COMMAND=version` 返回 ACCEPT(2)；未知服务返回 REFUSE(4)/ORA-12514；登录后模拟交接 |

- 三个容器均位于 `hp-real` 网络，`cap-drop ALL`，内存/CPU/PID 限制，`no-new-privileges`；
  hp-core 的 `hp_real` nftables 规则阻断容器向 `eth0` 的出站。
- TACACS+ 合成账号：`admin`、`netops`、`svc_backup`、`readonly`，密码在
  `real-services/backends/tacacs/tac_plus.conf` 中为 `CHANGE_ME_*` 占位符，共享密钥同样为
  占位符；部署前请替换为自己的随机值，切勿复用示例值。
- MSSQL 账号：`hpsql`（安装/管理，密码来自 `MSSQL_SA_PASSWORD`）、
  `dbadmin`（corpdb owner，密码来自 `MSSQL_ADMIN_PASSWORD`）——`seed.sql` 仅保留
  `__MSSQL_ADMIN_PASSWORD__` 占位符，由 `setup.sh` 在运行时渲染；客户端连接数据库 `master`，
  再 `USE corpdb`。Babelfish 是 PostgreSQL 上的 TDS 兼容层，不是 Microsoft SQL Server。
- Oracle 为 **监听器级仿真**，不是真实 Oracle 数据库；真实 Oracle XE/Free 至少需要
  2GB 内存，当前 1.6GB 主机不具备条件。支持服务名 `ORCL/ORCLPDB1/XEPDB1/PROD/CORP`。
- 部署/验证：`scripts/install-backends.sh`、`scripts/test-backends.sh`。
- 日志：`docker logs -f hp-tacacs|hp-mssql|hp-oracle`；统一进入 REAL 事件链，
  `hp.real` 会过滤 172.31.250.0/24 的 exporter/健康检查噪声，只保留外部来源。

### 动态按需真实后端

- **定义**：`config/dyn_backends.json` 提供 **29 个真实服务定义**、**15 个端口→软件映射**；
  默认自动启用的 6 个是 SSH/HTTP/FTP/Redis/MQTT/Memcached，其余 23 个（PostgreSQL/
  MariaDB/MongoDB/Registry/Samba/LDAP/SMTP/DNS/CouchDB/Meilisearch/Qdrant/Typesense/
  Forgejo/Uptime Kuma/Zot/RabbitMQ/Portainer/CUPS/Homebridge/SFTPGo/FUXA/MediaMTX/
  SoftPLC）默认关闭自动启动，避免扫描流量触发大量镜像拉取；可在控制台/API 手动部署。
- **冷门项目目录**：`config/software_catalog.json` 汇总 **276 个开源项目**（网络 69、
  数据 76、ICS 66、Web/云原生 65），其中 **230 个已给出经验证的镜像/标签**；
  控制台“端口目录”页可搜索并点击“部署”按需启动，`/api/software/deploy` 同步提供 API。
- **首次请求拦截**：端口命中目录/协议检测且存在真实后端时，hp-core 先启动/复用容器，
  等待 TCP 就绪，再把客户端字节（已 peek 的前缀会重放）转发给真实服务；失败自动回退模拟器。
- **TTL/LRU/常驻**：非 pin 服务默认 1800s 空闲回收；最多同时 6 个；HTTP 后端常驻；
  SSH 真实后端限定 **22 端口**（高随机端口仍由高交互 SSH 模拟器处理，避免被扫描流量拖垮），
  其余高价值服务按需启动。控制台热门端口表展示实际协议、目录服务、后端与常驻状态。
- **拉取保护**：`dynamic_backends.auto_pull=false`，扫描触发的新端口不会自动拉取镜像；
  控制台“部署”按钮或 `/api/software/deploy` 是显式人工操作，允许拉取并启动。
- **真实 SSH 严格沙箱**：`hp-dyn-ssh` 使用独立 **internal 网络 `hp-ssh`**（无任何出站），
  根文件系统 **只读**；`/run`、`/tmp`、`/var/log`、`/home` 为受限 tmpfs（16m/16m/16m/32m）；
  `cap-drop ALL` + 仅 sshd 必需 capabilities；`no-new-privileges`；默认 seccomp。
  性能限制：**0.25 CPU、192MB 内存、192 PID、nofile=1024、nproc=128、
  fsize=8MB、core=0、blkio-weight=100**；端口仅 22。
- **每周重置**：SSH 后端 `reset_interval=604800` 秒；管理线程按容器实际启动时间计算，
  到期销毁并按需重建，tmpfs 与所有攻击者修改一并清空；主机凭据日志卷独立保留。
- **沙箱内虚构数据**：`/home/admin`、`/home/support`、`/home/svc_backup` 预置
  项目代码、`.env`、VPN 说明、客户/用户 SQL 备份、AWS 假凭据、备份脚本、
  `/srv/www/portal` 等；敏感文件权限 600，脚本 755，全部为合成数据。
  实测攻击者可读项目/说明，但无法访问外网（`Network is unreachable`）。
- **端口差集分析**：`/api/undeployed` 与“端口目录”页的“未部署端口与候选项目”会列出
  已分配但尚无真实后端定义的端口及候选软件。当前统计：已分配 **6507** 个端口，
  已覆盖 **35** 个，未部署 **6472** 个，其中 **215** 个在软件目录中有候选项目；
  剩余端口没有已知开源服务，只能使用高保真模拟/通用画像，不能虚构真实软件。
- **凭据**：动态 SSH/FTP 的 PAM 钩子把每次用户名/密码写入共享卷，`DynamicAuthCollector`
  以 `via=pam` 入库（当前已采集 5000+ 条真实尝试）；真实 TACACS+/MSSQL 日志只能提供
  用户名，记作 `username_only`；Oracle TNS/TLS Web 应用的加密认证无法在不做 MITM 时
  恢复明文密码。

### 新增的四个可选后端

在 **设置 → 动态后端策略** 中勾选服务，填写入口端口和回收时间，保存并重启 hp-core。
页面会标记待生效的更改。默认全部关闭，不会改写已有的 `dyn_backends.json`。
运维页支持按端口筛选，显示启用状态、连接数、空闲回收时间和剩余冷却秒数。

| 服务 | 镜像 | 默认 TCP 入口 → 容器端口 | 用途 |
|---|---|---|---|
| Caddy | `caddy:2-alpine` | 18090 → 8080 | 静态欢迎页 |
| Apache HTTP Server | `httpd:2.4-alpine` | 18091 → 80 | 静态默认站点 |
| NATS | `nats:2.12-alpine` | 4222 → 4222 | 服务端先发送 INFO，不开启持久化 |
| Valkey | `valkey/valkey:8.1-alpine` | 6380 → 6379 | 仅允许 PING、HELLO、GET、EXISTS，不持久化 |

启用前在隔离的 Linux Docker 主机上预拉取所选镜像。以下命令准备全部四个并进行独立冒烟测试。
测试使用随机命名的临时容器和 internal 网络，无宿主端口映射，不读取运行配置。

```bash
docker pull caddy:2-alpine
docker pull httpd:2.4-alpine
docker pull nats:2.12-alpine
docker pull valkey/valkey:8.1-alpine
python3 tests/smoke_profiles.py
```

默认测试从宿主机直连容器 IP，并再次检查同名网络下的容器能否复用。部分无根 Docker 环境将网桥放在独立的网络命名空间中。此时可以运行 `python3 tests/smoke_profiles.py --internal-probe`，通过同一内部网络中的临时容器检查四个后端的响应。该模式无法验证宿主机到容器的可达性，部署前仍需在目标环境运行默认测试。

新后端使用独立的 `hp-profile-<服务名>` internal 网络和只读根文件系统，无宿主目录挂载。
同一服务的多个入口共享一个容器，NATS 客户端可以彼此通信。仅用于隔离的实验环境，勿接入业务数据。
动态接入依赖现有 TCP 分发器和 Docker，启用后无需额外发布容器端口。
`dynamic_backends.enabled` 总开关和 `auto_pull` 继续有效，默认缺少镜像时回退模拟器。

也可以合并下面的片段到 `config/settings.json` 的 `dynamic_backends` 对象。完整默认值见
[配置模板](config/settings.template.json)。每项允许 1–16 个不同的端口，`ttl` 范围 60–604800 秒。
管理、保留、专用模拟、已有显式映射等端口发生冲突时，控制台拒绝保存。
自定义定义与内置名称冲突时，保留已有定义。手动修改配置后若校验失败，动态后端管理器会停用并记录启动错误。

```json
{
  "profiles": {
    "caddy": {"enabled": true, "ports": [18090, 18092], "ttl": 900},
    "nats": {"enabled": true, "ports": [4222], "ttl": 600}
  },
  "max_connections_per_service": 12,
  "failure_cooldown": 45
}
```

| 参数 | 默认值 | 含义 |
|---|---:|---|
| `acquire_timeout` | 25 | 客户端等待后端就绪的秒数，超时后后台启动工作可能继续 |
| `connect_timeout` | 6 | 代理建立 TCP 连接的超时秒数 |
| `proxy_idle_timeout` | 600 | 双向均无数据时的超时秒数 |
| `buffer_bytes` | 65536 | 每次转发读取的最大字节数 |
| `failure_cooldown` | 30 | 启动失败后暂停重试的秒数，0 关闭 |
| `sweep_interval` | 30 | 空闲回收检查间隔秒数 |
| `max_connections_per_service` | 0 | 每服务连接上限，含等待启动的连接，0 不单独限制 |

认证后的 `GET /api/backends/policy` 返回可编辑的 `config` 和版本 `revision`。
`POST` 使用 JSON 提交这两个字段，版本过期返回 409，参数错误返回 400。
该接口不接受镜像、命令、挂载和环境变量。运行状态可查询 `/api/backends`，
Prometheus 新增 `hp_dyn_backend_enabled`、`hp_dyn_backend_connections` 和 `hp_dyn_backend_retry_seconds`。
离线回归可执行 `python3 tests/test_backends_local.py`。

### 全量监控

- **Prometheus**（127.0.0.1:9090）抓取 11 个目标：prometheus、node-exporter、hp-core、
  hp-gitea、hp-grafana、alertmanager、hp-oracle、hp-mssql-postgres、
  hp-backends-tcp（tacacs/mssql/oracle 三个 TCP 探测）；全部目标为 `up` 时控制台
  “监控”页显示绿色。
- **hp-core** 在 9101 暴露 `hp_sessions_total / active / rejected / events_total /
  credentials_total / decoys_total / findings_total / uploads_total / uptime_seconds`
  以及 Docker 容器 CPU/内存指标。
- **node-exporter** 提供宿主机 CPU/内存/磁盘/文件系统/网络指标。
- **Alertmanager**（127.0.0.1:9093）接收扫描/爆破/磁盘/容器/目标宕机等告警。
- **blackbox-exporter**（127.0.0.1:9115）对 49/1433/1521 做 TCP 探测，
  输出 `probe_success` / `probe_duration_seconds`。
- **postgres-exporter**（127.0.0.1:9187）采集 Babelfish 的 PG 连接数、数据库大小、
  `pg_up` 等指标；hp-oracle 直接暴露 `hp_tns_*` 指标。
- hp-core 额外输出 `hp_backend_up{service=...}` 与
  `hp_real_auth_total{service,result}`（来自 REAL 认证事件）。
- **Grafana**（65533，真实容器）已自动配置 Prometheus 数据源（UID `prometheus`）和
  16 面板 `hp-overview` 仪表盘（含后端 TCP 探测、探测延迟、REAL 认证结果、容器 CPU、
  动态真实后端运行/常驻数、动态后端 Up）；
  控制台“监控”页提供直达链接。
- 临时隧道查看：`ssh -N -p 65530 -L 9090:127.0.0.1:9090 -L 9093:127.0.0.1:9093 ...`，
  或直接访问 `http://203.0.113.10:65533/`。

## 五、Persona 与诱饵

4 套环境：家庭实验室（Ubuntu）、企业 Windows 域、云原生 K8s、IoT 网关。按来源 IP 稳定
选型，同一攻击者始终看到一致的主机名/用户/服务/DNS/数据库。每个 Persona 生成：

- `/etc/passwd`、`shadow`、SSH 配置、历史命令、项目代码；
- `.env`、`config.php.bak`、`.my.cnf`、`database.env`、`id_rsa`、`.aws/credentials`、
  `.docker/config.json`、`vpn_config.ovpn`、SQL 备份、Kubeconfig、Vault Token 等；
- 每个凭据文件带唯一 `lure_id`；合成凭据注册到 CBPI，跨服务使用时触发
  `DECEPTION / credential_reuse`（蜜标命中）。

### 模拟登录随机成功/失败

每次交互式登录尝试都由 `Session.login()` 独立判定，而不是无条件放行：

- 默认成功率 **35%**（`settings.json → auth.success_probability`），可用
  `auth.per_service` 按服务覆盖，例如 `{"ssh": 0.5, "http": 0.2}`；
- 失败时返回各协议真实的认证错误：SSH `AUTH_FAILED`、Telnet `Login incorrect`、
  FTP `530 Login incorrect`、SMTP `535 5.7.8`、POP3 `-ERR [AUTH]`、
  IMAP `NO [AUTHENTICATIONFAILED]`、MySQL `1045 Access denied`、
  PostgreSQL `password authentication failed`、Redis `WRONGPASS`、
  AMQP `403 ACCESS_REFUSED`、HTTP 应用 `401/403`、SOCKS5 `0x01`、
  MQTT CONNACK `0x04`、LDAP `invalidCredentials(49)`、VNC `SecurityResult=1` 等；
- 成功后才进入虚拟 Shell、SFTP、Web 仪表盘、数据库查询等后续交互；
- Web 仪表盘 cookie 由服务端令牌校验，未登录直接访问 `/dashboard` 会跳回登录页；
- **同一来源 IP + 同一服务只允许一个密码**（`auth.single_password_per_ip_service`，
  默认开启）：首次出现的非空密码写入 `auth_bindings`（SQLite 持久化），成为该
  IP+服务唯一可评估的密码；后续不同密码直接失败，AUTH 事件标记
  `auth_decision=password_locked`、`password_lock=locked`。相同密码继续按成功率判定；
  蜜标凭据可绕过锁定，以保留凭据复用检测。
- 诱饵/蜜标凭据默认**始终成功**（`auth.honeytoken_always_succeeds`），保证凭据复用
  事件可被捕获；
- 控制台“设置 → 模拟登录策略”可调整成功率、按服务覆盖、单密码锁定与蜜标策略，
  保存后立即生效；
- 每次 AUTH 事件记录 `auth_decision`（`random_success` / `random_failure` / `never` /
  `always` / `honeytoken` / `empty_password` / `password_locked`）、
  `password_lock` 与 `auth_probability`，便于分析。
- **凭据记录**：所有模拟协议的登录尝试（含失败、空密码、蜜标）都进入 CBPI
  `credentials` 表并加密保存，控制台“凭据”页按来源 IP、服务、用户名、类型、
  时间展示，密码加密全量保存，控制台按权限查看并写审计。动态真实后端通过 PAM 钩子把
  SSH/FTP 的用户名和密码写入共享卷，`DynamicAuthCollector` 再入库；真实
  TACACS+/MSSQL 日志只能提供用户名，记录为 `username_only`；Oracle TNS
  加密认证与 TLS Web 应用无法从网络层恢复明文密码。

## 六、事件、分析、取证

- 事件：`CONNECT/PROBE/AUTH/FILE/EXEC/UPLOAD/DECEPTION/IMPACT/EXFILTRATION/EXIT`，
  字段含 session/campaign/flow/persona/service/confidence/evidence_hash 等。
- SYN 全端口观测：`hp.synwatch` 用 AF_PACKET 捕获 SYN-only 半开扫描，按来源每分钟
  聚合为 `RECON / syn_scan` 事件（不依赖完成三次握手）。
- 诱饵轮换：控制台“诱饵”页可一键为全部 Persona 生成新一代 `lure_id`，新凭据重新
  加密注册，旧记录保留用于取证。
- JSONL 每个事件带 `prev_hash` + `hash`（SHA-256 链），SQLite 建索引。
- 规则引擎：端口扫描、暴力破解、诱饵文件访问、凭据复用、上传、高危命令（rm -rf、
  vssadmin、mimikatz、ntdsutil、Redis 写 Webshell 等）、多服务 Campaign、ATT&CK 映射。
- 证据包：ZIP（manifest 哈希、events.jsonl、findings、完整凭据、诱饵、上传样本分析、
  攻击图谱、行为差异、进程树、asciinema 回放、AI 摘要、PCAP 索引、HTML），
  **Ed25519 签名**可通过 `/api/integrity` 校验。
- 凭据：AES-GCM 加密全量存储，控制台授权查看写审计日志；支持安全销毁。
- 样本分析：密码本统计（条目/去重/长度/字符集/复杂度/格式/熵）与文件静态度量
  （magic/哈希/熵/strings/可疑特征），不执行样本。
- 分析：规则引擎 + 行为差异 + 攻击图谱 + 可选 OpenAI 兼容分析（默认离线摘要；
  在 `ai.env` 设置 `OPENAI_API_KEY` 后调用 `/chat/completions`，结构化 JSON、
  证据引用/置信度）。模型可用 `OPENAI_MODEL`/`HP_AI_MODEL` 覆盖，默认
  `gpt-4o-mini`。LLM 只读取脱敏摘要，不能控制主机，失败自动回退离线摘要。
- **未知端口 LLM 自动响应**：对未注册端口的客户端首包（≤256B），调用
  OpenAI 兼容 `/chat/completions` 生成协议响应/banner；输出 JSON 校验、响应字节上限 2KB、
  按 Persona+端口+前缀缓存（内存 + SQLite，重启后可复用）、全局 10 次/分与 500 次/天
  限流、6s 超时；无 API key 时使用本地启发式并标记 `provider=heuristic`。每次生成
  记录到 `llm_unknown` 表、`DECEPTION/AI_ANALYSIS` 事件与证据包 `llm_unknown.json`，
  控制台 AI 页可查。
- **控制台“设置”页**：配置 OpenAI 兼容 Base URL、API Key、JSON mode、`api-key` 头、
  是否对无首包连接生成 banner；调用 `/models` 获取模型列表并选择/手填模型；保存写入
  `config/ai.env`（0600）并**运行时立即生效**，API Key 不回显。
  默认只对“客户端先发包”的未知端口请求调用；设置 `allow_server_first: true`
  可让无首包连接也生成 banner（会增加延迟与调用量）。示例配置见
  `config/ai.env.example`：支持 OpenAI、DeepSeek、Qwen、vLLM 等兼容端点
  （`OPENAI_BASE_URL` / `OPENAI_API_KEY` / `OPENAI_MODEL`）。

### Minecraft 活动记录

登录管理控制台后打开 **Minecraft**。可查最近 1 小时、24 小时、7 天或 30 天。时间线按时间倒序显示。每条活动都有会话内序号，第二条起显示上一步和间隔。展开详情可看全部字段。点击会话 ID 会保留时间范围并解除其他筛选，方便回看这个会话的其他活动。

| 通道 | 记录示例 |
|---|---|
| Java 版、Java 代理 | 状态查询、登录、转移意图、旧版请求格式、协议号比较、地址类型与编码、主机名段数、端口匹配、FML 标记、状态请求与 Ping 等待时间、登录名称字节数与编码、附加字段长度、白名单拒绝、异常发生阶段 |
| 基岩版 | 探测、连接协商、魔数、协议号、填充长度、地址族、MTU、对端通知、确认与否认数据报、游戏数据报、响应包 ID |
| Query | 挑战、基本与完整查询、校验拒绝、填充检查、同会话前置步骤及间隔 |
| RCON | 重复认证、认证状态改变、最长连续认证拒绝、未认证命令、23 类命令、命令序号、参数数量、命名空间、选择器标记、空回复、回复分片数 |
| 管理面板 | Pterodactyl、Pelican、Wings、Crafty、MCSManager、Multicraft、AMP、MineOS。区分文件读取、上传、修改、删除、压缩、备份恢复、任务执行、电源操作和实例配置等请求。部分实例路由还记录是否匹配模拟实例、Paper 或 Forge、模拟状态和人数 |
| 地图与统计 | Dynmap、BlueMap、Plan 的地图配置、世界状态、增量请求、地图维度、纹理、瓦片、玩家列表、标记与图表请求 |
| WebSocket | 协议升级、认证消息、资源和日志订阅、控制台输入、电源请求、Ping、Pong、关闭码、说明字节数、帧头和载荷中断 |

#### 快捷筛选

选中快捷筛选会立即查询，可叠加通道、应用、动作、结果、命令分类、来源 IP、端口、协议号和会话 ID。在“更多筛选”中可按服务端、握手意图、模组标记、基岩版包类别、维度、文件类别、电源动作、HTTP 方法和响应码、处理阶段、结果原因、结束原因缩小范围。

| `focus` | 查询范围 |
|---|---|
| `summary` | 仅会话汇总，查看动作种类数、首末活动跨度、最长间隔、异常和拒绝条数、已计字节、结束原因 |
| `anomaly` | 格式异常、未完成、处理错误 |
| `unresolved` | 模拟器尝试匹配实例但没有找到 |
| `repeat` | 同一会话、通道和应用内连续出现同类动作，从第二条起计入 |
| `prior` | 同一 UDP 会话内未观察到对应的挑战响应或前一步协商响应 |
| `mismatch` | Java 协议号与模拟值不同，或声明端口与接收端口不同 |
| `reauth` | 同一 RCON 会话内第二次及之后的认证 |
| `control` | 控制台、电源、重装等请求 |
| `file` | 文件和备份请求 |

#### 统计口径和隐私

- **一次会话可以产生多条活动，活动条数不能当成攻击次数。** 会话结束后生成一条汇总，汇总中的活动条数不含汇总本身。混合 HTTP 会话按最后的 MC 通道和应用标注汇总。异常和拒绝分开统计。
- 面板和地图按请求路径分类，未实现的操作也可能收到请求。结合响应码和模拟登录结果判断处理结果。基岩版按首字节识别包类别。UDP 前置步骤只关联同一会话内已观察到的响应，丢包或来源端口变化也可能使步骤缺失。以上记录不代表有真实服务器执行了操作。
- 等待时间为服务端等待后续包的时长。首末活动跨度不含最后的空闲等待。已计字节只累加各条记录提供的长度，其中 HTTP 按正文计，不能用来计算链路总流量。RCON 参数按空白分隔估算。新增正文分类最多解析 16 KiB 的结构化消息，超限保留基础元数据。
- 升级并重启 hp-core 后，模拟器通过原有事件总线写入 `MC_ACTIVITY`，沿用 JSONL 哈希链、SQLite 与保留策略。首次创建部分索引时，大库请预留建索引时间。不会回填历史日志或采集旁路真实服务器的游戏进程数据。旧记录没有的新字段不会按否定值参与筛选。
- 活动详情只保留固定分类、数值及布尔字段，不保存文件路径、玩家名称、命令原文或消息正文。原始取证日志保留原有策略，可能含敏感信息。管理接口会返回来源 IP 与会话 ID，仅限授权人员访问，禁止向访客站点转发。

#### 只读接口

`GET /api/minecraft?hours=24&focus=file&status=404&limit=50` 使用现有控制台鉴权。可选枚举参数及其允许值见响应 `labels`，其中 `fields` 是详情字段字典。其他参数包括 `ip`、`port`、`version`、`session`、`status`（100 至 599）。每页 1 至 100 条。取下一页时保持筛选，将返回的 `next` 作为 `before`，并带上原 `until` 毫秒时间戳。无下一页时 `next` 为 null。参数无效返回 400，查询超时或数据库不可用返回 503。

在项目根目录运行 `python tests/test_mc_activity_local.py -v`，使用内存模拟器、临时数据库和回环 HTTP 服务测试。

### Minecraft 及网络协议扩展

以下端口由现有分发器模拟，不需要启动新的进程。已显式映射到其他后端的新 TCP 端口优先使用原映射。新独立端口的应用层模拟器只记分类和计数，独立 PCAP 采集仍受部署策略控制。

| 协议 | 入口 | 实现范围 |
|---|---|---|
| Minecraft 管理协议 MSMP | TCP 25585 | 本项目约定的明文 WebSocket 模拟入口。支持单条 JSON-RPC 2.0 文本消息、方法发现、模拟服务器状态和空玩家列表。拒绝其他方法和浏览器 Origin。没有真实认证、写操作、通知、分片或批处理。禁止转发到真实服务器或发送真实令牌 |
| Minecraft Classic | TCP 25566 | 识别首包、协议版本和 CPE 标记，返回模拟断开消息，不进入游戏世界 |
| PROXY v1 / v2 | TCP 25577 | Java 代理握手前可选一个代理头。只记录格式、地址族、长度与识别结果。会话归属与限流始终使用连接对端。该既有端口的原始取证策略不变 |
| Minecraft LAN | UDP 4445 | 被动解析已送达的公告，记录 MOTD 长度、声明端口。不会加入组播或主动广播 |
| Beanstalkd | TCP 11300 | 固定队列列表和统计，只读 |
| Gearman | TCP 4730 | 版本、状态、工作进程列表和最多 1024 字节二进制回显，无作业执行 |
| Semtech UDP v2 | UDP 1700 | 识别网关上行统计、轮询和发送确认。仅对识别成功的上行或轮询返回 4 字节确认，无设备控制 |
| NetFlow v5 / v9、IPFIX | UDP 2055 / 4739 | 校验导出报文结构，统计记录或集合数量，不解析流内容、不回复 |

### 通用事件与会话详情

新事件在哈希链中包含 `context`，SQLite 通过自动增加可空列 `events.context_json` 保存同一份摘要。原有事件及哈希无需重写。所有通过 EventBus 发出的事件都会附带分类和可用的结果、方向、长度等元数据。通过 Session 产生的事件还会记录前一事件 ID、相对时间、间隔和收发字节变化。独立导入的真实服务日志不推测会话关系。

- 会话详情显示事件分类、结果分布、首次收发时间、最长间隔、收发次数、结束原因。计数以应用层读写为准，SSH 只统计认证后通道数据。TCP 读取次数不等于网络包数，计数不含 TLS 封装，FTP 包含已完成的数据连接收发量。
- 使用共用 HTTP 处理器的请求会生成关联的 `HTTP_RESULT`，包含状态码、正文长度、截断标记、处理时间和连接复用状态。原始请求 ID 存在 `parent_event_id`。
- 事件列表增加服务、协议、端口、来源类型和阶段筛选。会话详情按入库顺序每页 250 条，`/api/session` 通过 `next` 和 `after` 翻页。该接口与 `/api/events` 的 `data` 最多预览 4096 个字符，`truncated` 为 1 时应从授权取证流程获取完整内容。原始记录仍可能含敏感信息。

### 事件检索与翻页

在控制台「事件」页选择全部时间、最近 1 小时、24 小时、7 天或 30 天，按回车或点击「查询 / 刷新」。每页显示 100 条，较窄屏幕会按记录分组显示。翻页期间保持首次查询的时间窗口和入库上限。再次查询会纳入新写入的事件，包括补录的历史事件。防护摘要仍实时读取。

鉴权接口示例为 `GET /api/events?type=GUARD&origin=SYSTEM&hours=24&limit=100`。

- 支持 `ip`、`port`、`service`、`type`、`origin`、`protocol`、`phase` 精确匹配。`hours` 可取 1 至 720 的整数，省略时查询全部时间。`limit` 默认 200，最多返回 2000 条。
- `events` 按事件时间和 SQLite 行号倒序排列。请求下一页时保留原筛选条件，同时传回 `snapshot`，将响应中的 `next` 作为 `before`。两者均按字符串进行 URL 编码。`next` 为 null 表示已到底。
- `snapshot` 只记录时间和行号上限，不长期锁定数据库。记录清理、数据库替换或重建后应重新查询。参数错误返回 400，结果超出内存预算返回 413，查询暂不可用返回 503。

## 七、访问控制台

服务端仅监听 `127.0.0.1:65531`。本机建立隧道：

```bash
# 在本机建立 SSH 隧道（替换为实际服务器 IP/用户）
ssh -N -L 65531:127.0.0.1:65531 -p 65530 root@203.0.113.10
# 浏览器打开 http://127.0.0.1:65531/ ，在登录表单输入 settings.json 的 web.token
```

Token 保存在 `/opt/honeypot/config/settings.json`。控制台含总览、会话时间线、事件检索、
**凭据记录（所有请求的 IP/服务/账号/密码，加密全量保存、授权查看）**、诱饵触发、分析发现、
Campaign、攻击图谱/行为差异/进程树、上传样本分析、Persona/网络拓扑、模拟器评级、
**全端口服务目录（1–65535 服务/默认软件/热门端口/后端/常驻/未部署差集/276 个冷门项目搜索与按需部署）**、真实服务状态、
跨实例关联候选、AI 分析、完整性校验、**LLM 设置（URL/Key/模型列表/模型选择）**、
**模拟登录策略（成功率/按服务覆盖/单密码/蜜标）**、全量监控与动态协议路由、证据包下载。

“真实服务与运维”页为**只读**视图：动态后端定义/状态/常驻与最近使用、运行中容器、最近 20 条操作时间与名称。`/api/backends` 只输出白名单字段，不返回环境变量、命令或凭据；`/api/real` 在 Docker 不可用时返回 503，不伪装成空列表。页面支持筛选、手动刷新、15 秒自动刷新、超时/错误保留旧快照。

> 2026-12-15 本地增量见第十三节；远端没有执行部署或重启，SSH 只读检查结果不稳定，部署状态仍以现场核实为准。

### 控制台和监控升级说明

- 升级时一并更新整个 `hp/` 目录。启动时读取 `hp/console/` 并计算脚本 SHA-256，页面只允许执行对应的脚本，登录页禁止脚本。反向代理请保留 CSP 响应头和页面内容，不要注入脚本或改写 HTML。凭据页一次只显示一条已授权查看的明文，30 秒后、切换控制台页面或隐藏标签页时重新遮蔽。此措施只影响页面显示，仍需严格控制原始事件与证据包的访问权限。
- 首次启动会创建组合索引，替换旧的来源和类型单列索引。大库请预留索引、临时文件和 WAL 所需磁盘空间及维护时间。索引会增加写入成本，不改写原有事件或 JSONL 哈希链。
- 总览页每 15 秒刷新，`/api/overview` 的 `series`、汇总与排行来自同一只读事务，`as_of` 为查询时的 Unix 秒数。控制台进程内缓存 5 秒，`/api/series` 仍支持单独查询。更新失败时页面保留旧数据并显示提示。
- Prometheus 单独读取必要的统计信息。`hp_metrics_db_up` 为 0 时，本轮不输出依赖数据库的计数，进程和队列指标仍可用。更新并重新加载 `real-services/alerts.yml` 后，持续 2 分钟读库失败会触发 `HoneypotMetricsDatabaseUnavailable`。
- 证据列表、下载和验签统一检查文件名及文件类型。只允许普通文件，拒绝符号链接。下载与验签分别对打开后的文件核对文件身份，下载不代表已通过签名校验。

在项目根目录进行离线验证，使用临时数据库和合成记录。

```bash
python3 tests/test_console_local.py -v
python3 tests/test_ops_local.py       # 需要 Node.js
python3 tests/console_browser.py      # 可选，需要 Playwright 和 Chromium
python3 tests/bench_console.py
```

基准脚本使用 10 万条事件和 4 万条会话，跳过首次预热后取 7 次中位数。可传入另一份检出目录进行对比，例如 `python3 tests/bench_console.py ../baseline`。测量范围包括监控文本渲染（模拟后端探测）、未缓存总览及趋势查询、按类型读取 101 条预览的 SQL。批量写入仅测 SQLite，不包含事件哈希和日志写入，结果不能直接推算生产吞吐量。

### 运行稳定性与回归验证

- `python3 -m hp --test-port 80` 只在 `127.0.0.1` 的随机端口模拟目标 TCP 端口 80，实际地址见启动日志。测试使用临时配置和数据，不启动全端口转发、后台采集、动态容器、外部模型或管理控制台。按 Ctrl+C 退出后清理临时数据。
- 关闭时先停止接入，再结束会话并排空写入队列。单条格式错误的记录计入写入失败和防护摘要。同批有效记录仍可保存。数据库锁、磁盘故障等批次错误仍会触发回滚和短暂限流。定期清理使用独立事务，保留天数为 0 时不清理。
- 重启时从最近的完整 JSONL 记录继续写入。上一行因异常退出而截断时，保留原始字节并将新记录另起一行。完整性校验仍会报告检查范围内的损坏。启动时会为 `findings.dedupe` 建立索引，已有重复记录不会被删除。
- 控制台在读取失败时提供提示。点击“重新加载当前页”只重新读取页面数据，避免重复执行写操作。监控渲染失败时返回 HTTP 503，5 秒后允许再次刷新。

在项目根目录运行以下命令。完整测试依赖 Paramiko、cryptography、Flask、Node.js 和 Nginx。浏览器测试还需 Playwright 和 Chromium。

```bash
for test in tests/test_*_local.py; do python3 "$test" || exit 1; done
python3 tests/selftest.py
python3 tests/console_browser.py
```

本地脚本覆盖写入中断、并发关闭、异常数据、监控恢复、回环协议和控制台接口。浏览器测试在桌面和手机宽度检查全部导航页、接口故障恢复、分页、证据包下载和签名校验。测试使用临时数据库，模拟 Docker 和 Prometheus 状态接口以及凭据显示值。真实容器另用[第四节的冒烟测试](#新增的四个可选后端)验证。以上检查不涉及生产流量重定向、抓包或外部模型服务。

## 八、部署与迁移

```bash
tar xzf hp2.tar.gz -C /tmp   # 或 git clone <repo-url> /tmp/hp2
PUBLIC_IP=203.0.113.10 bash /tmp/hp2/install.sh --selftest
# 部署前通过环境变量提供真实密码（不要写入仓库）：
export GITEA_PASS='...' GRAFANA_PASS='...'
export MSSQL_SA_PASSWORD='...' MSSQL_ADMIN_PASSWORD='...'
bash /opt/honeypot/scripts/install-real-services.sh    # Gitea/Grafana + 监控栈
bash /opt/honeypot/scripts/install-backends.sh         # TACACS+/MSSQL/Oracle
bash /opt/honeypot/scripts/install-core-container.sh   # 以容器运行 hp-core
# 已有主机同步新源码后，可执行增量脚本更新保留策略/PCAP/hp-net/hp-core/Lumen：
bash /opt/honeypot/scripts/deploy-full-retention.sh
```

管理 SSH 迁移（Ubuntu 24.04 使用 `ssh.socket`，直接改 `Port` 无效）：

```bash
/opt/honeypot/scripts/migrate-admin-ssh.sh --prepare
# 从第二个终端验证 ssh -p 65530 root@server
/opt/honeypot/scripts/migrate-admin-ssh.sh --finalize   # 从 65530 会话执行
# 失败自动尝试恢复 22；回滚：--rollback
```

> 注意：`ssh.service` 的 `RuntimeDirectory=/run/sshd` 在停止时会被删除。脚本已在
> finalize 中重建 `/run/sshd` 并做 65530 banner 自检；`ssh-admin.service` 也通过
> drop-in 声明 RuntimeDirectory，重启/开机自动创建。若误操作导致 65530 无 banner，
> 可经云控制台 VNC 或云助手执行：
> `mkdir -p /run/sshd && chmod 755 /run/sshd && systemctl restart ssh-admin`

## 九、运维

```bash
docker ps --format '{{.Names}} {{.Status}}'          # hp-core + 监控 + 真实服务 + 专用后端
docker logs -f hp-core                               # 蜜罐核心日志
docker logs -f hp-tacacs                             # TACACS+ 真实认证日志
docker logs -f hp-mssql                              # Babelfish TDS/SQL 日志
docker logs -f hp-oracle                             # TNS JSONL 事件
docker restart hp-core                               # 重启核心（保留数据卷）
systemctl status hp-net hp-pcap ssh-admin            # nftables / PCAP / 管理 SSH
/opt/honeypot/venv/bin/python /opt/honeypot/tests/selftest.py  # 使用临时数据和回环监听
bash /opt/honeypot/scripts/install-backends.sh       # 重建/部署 49/1433/1521 后端
bash /opt/honeypot/scripts/test-backends.sh          # 后端认证/查询/tnsping 冒烟
bash /opt/honeypot/scripts/install-core-container.sh # 重建并重启 hp-core
bash /opt/honeypot/uninstall.sh [--purge]
```

`hp-core` 容器使用 host 网络并限制 512MB / 1.5 CPU / 1024 PID / `nofile=65535`；
日志按 50MB×3 轮转。配置与数据通过 `/opt/honeypot/config`、`/var/lib/honeypot`、
`/var/lib/hp-pcap` 挂载，重建镜像不会丢事件/凭据/证据。

限流：全局 500 会话、单 IP 100 会话、单 IP 240 连接/分钟、**单 IP+单端口 30 连接/分钟**
（防止 SSH/FTP 爆破刷爆事件），空闲 180s 回收。被限流的连接按 IP+端口每分钟聚合为
`PROBE / rate_limited` 事件并带次数，分析器对高次数生成 `connection_flood` 发现。
`retention_days=0` 表示不主动清理已保存的证据。队列压力、存储不足、协议限额、服务异常都会造成采集缺口。历史证据不会因触发以下保护而被主动删除。

### 资源预算与过载恢复

以下默认值来自 `config/settings.template.json` 的 `limits`。已有配置会合并缺省字段，修改后重启 hp-core 生效。建议先在隔离环境用实际流量样本测量内存和写入速度。

| 配置 | 默认值 | 触发后的行为 |
|---|---:|---|
| `global_sessions` / `per_ip_sessions` | 500 / 100 | 限制活动会话和单个来源的并发数 |
| `per_ip_rate` / `per_ip_port_rate` | 240 / 30 | 限制每分钟同来源及同来源同端口新会话数 |
| `rate_keys` | 16384 | 两张限速表各自的键数上限，最小 128。满时拒绝新键，定期回收过期键 |
| `session_seconds` | 900 | 限制连接寿命，最小 10 秒 |
| `session_bytes` / `session_events` | 8388608 / 4096 | 收发总量或事件数达到阈值后停止后续交互，可能包含最后一个数据块和结束摘要 |
| `udp_per_second` | 1500 | 全局 UDP 令牌桶，每秒补充，允许一秒的突发量 |
| `max_http_body` | 1048576 | 同时检查定长与分块正文。旧值 0 或负数回退到 1 MiB，最大 4 MiB，超限返回 413 |
| `queue_items` / `queue_bytes` | 8192 / 33554432 | 同时限制条数和估计内存，最小分别为 16 和 65536。任一达到 80% 时暂停新会话，压力下降后恢复 |
| `guard_interval` | 10 | 防护摘要写入间隔，单位秒，限制在 1 至 300 之间 |
| `min_free_bytes` | 536870912 | 约每秒检查日志和 SQLite 所在分区，任一低于保留量时暂停接入和写入。0 会关闭该项检查 |

- 队列满或单条记录过大时拒绝写入。写入批次出错后暂停约 2 秒。低磁盘或写入故障期间可能丢弃已排队记录。丢失的原文不可恢复，系统单独保留防护摘要。队列内存估算不含 SQLite、网络缓存等其他开销。
- 共享 HTTP 模拟器设置 30 秒读请求期限、32 KiB 请求头、最多 100 个请求头字段和 1024 个分块解析步骤。大于 64 KiB 的正文及分块请求与 SMTP DATA、FTP 上传共用 8 个处理名额。TLS 模拟入口要求 TLS 1.2 或更高版本。透传后端及独立容器还需设置自己的请求限制。
- SSH 每个监听口最多 24 个工作连接，SFTP 每连接最多 32 个句柄。虚拟文件系统每份最多 2048 个条目、4 MiB 内容、单文件 1 MiB。模拟 Shell 限制命令长度、管道和读写量，grep 和 sed 仅做字面量匹配与替换。超过 64 KiB 的上传保留大小和哈希等信息，跳过同步内容分析。真实容器采集器跳过超过 65536 个字符的日志行。
- 主机 `hp-pcap.service` 需要同步安装 `scripts/pcap_guard.py`，使用 systemd 环境变量 `HP_PCAP_INTERFACE`（默认 eth0）和 `HP_PCAP_MIN_FREE_BYTES`（默认 1 GiB，最小 128 MiB）。启动前及运行中每半秒检查可用空间，不足即停，由 systemd 每 30 秒重试。轮询无法保证预留空间，建议单独分区、配额及外部归档。容器日志、真实后端、其他主机写入也需独立限额。
- 核心指标默认绑定 `metrics_host=127.0.0.1`。标准 Docker 安装脚本还会绑定默认 bridge 网关供内置 Prometheus 采集。外部监控需配置专用管理地址和网络访问控制。在后台的「取证 → 系统状态」查看队列估算、暂停状态、丢弃、写入失败和 UDP 限流，指标包括 `hp_storage_low`、`hp_admission_paused`、`hp_events_dropped_total`、`hp_writer_failures_total`、`hp_udp_throttled_total`。更新告警规则后重新加载 Prometheus。

### 防护摘要

在管理后台「事件」中选择「防护摘要」并点击查询。上方可展开当前全局待写入记录，下方展示已写入的 `GUARD` 事件。时间列表示生成摘要的时间，活动列给出实际首次及末次观察时间、原因、计量单位和次数。同一组只涉及一个已知端口时显示该端口，混合或未知端口显示为空。

- 包括并发与频率限制、会话超限、MC 异常及模拟拒绝、消息大小限制、控制台认证拒绝、日志丢弃和存储暂停与恢复等。普通记录仍按现有策略保留。不同保护措施可能作用于同一次交互，摘要计数不代表攻击次数，不进入访客页告警统计。
- 普通写入失败时，摘要中的 `types` 给出受影响记录的类型分布。未知事件类型归入 `OTHER`，非事件写入归入 `OTHER_WRITE`。摘要只使用固定的原因和传输协议分组，不保存 IP、用户名、令牌、请求地址或正文。
- 摘要通过独立的内存计数器汇总，不占用普通队列。由同一写入线程写入哈希链和 SQLite，正常停止时尝试立即写出。磁盘不足或写入暂停时保留计数，恢复后重试。阻塞期间每分钟最多向标准错误输出一次待写入快照，退出时另尝试输出最后一份。快照是累计值，不能相加。若进程崩溃、主机断电或一直无法写入，尚在内存中的摘要仍可能丢失。
- 鉴权接口 `GET /api/guards` 仅读内存，已保存的历史可通过 `GET /api/events?type=GUARD&origin=SYSTEM` 查询。Prometheus 指标 `hp_guard_pending` 表示待写入观察计数，`hp_guard_observations_total` 表示本进程累计观察计数。测试命令为 `python tests/test_guard_log_local.py -v`。

### 管理后台与证据校验

- 保持控制台绑定回环，仅通过管理隧道访问。网页表单使用 8 小时随机会话，最多 128 个，重启或点击退出后失效。每个对端 60 秒内 30 次令牌验证失败后暂时限流，已有有效会话可以继续访问。接口可用 `X-Token` 或 Bearer 请求头。默认禁用 URL 登录，旧集成仅可显式启用 `web.allow_query_login` 使用根路径，URL 有泄漏令牌的风险。
- HTTPS 反向代理需要保留原始 Host，并启用 `web.secure_cookie`。管理写入检查同源，带正文的 API 请求使用 JSON 对象。每个控制台最多 12 个工作连接，指标端点每个地址最多 4 个。套接字空闲期限 10 秒，总连接期限 90 秒。
- 通用查询限制结果条数和估计内存。大报告超过 2048 个会话或 16 MiB 累计查询预算会失败，请缩小活动组。下载按块传输。完整性页只校验最近两个日志文件中最多 8 MiB、20000 条记录，页面标出检查范围。签名校验依赖本机公钥，同时核对清单内各文件摘要。历史签名须妥善保留对应公钥。原始日志、抓包和证据包可能含敏感信息，应限制访问、加密归档，禁止挂到访客站点。
- `HP_ATTACH_DOCKER=0 bash /opt/honeypot/scripts/install-core-container.sh` 可关闭向核心容器挂载 Docker 套接字。此模式会失去动态容器、Docker 日志与部分运维功能。兼容模式默认保留挂载，核心具有高权限，建议放在与生产网络隔离的专用主机中。PCAP 在核心容器内只读。

本地运行 `python tests/test_guards_local.py -v` 可检查限额、恢复、鉴权与校验。测试使用临时目录、模拟数据和回环连接，不启动真实抓包。

## 十、安全边界

- Shell 命令只在内存虚拟文件系统解释，**不在宿主机执行**；上传仅隔离存储 + SHA-256。
- 凭据原件加密全量保存，控制台授权查看写审计；蜜标无外部回连。
- 模拟服务不向真实第三方网络发起连接（curl/wget/ssh 等均为模拟输出）。
- 真实运维服务固定在 65530–65533；专用高保真后端固定在 49/1433/1521，均由
  nftables `dedicated_app_ports` 排除并隔离在 `hp-real` Docker 网络。

## 十一、差距与后续

- 已部署真实 Gitea/Grafana，以及 49/1433/1521 专用高保真后端（真实 TACACS+、
  Babelfish TDS、TNS listener）；Jellyfin/Nextcloud/Minecraft/GitLab 等仍为应用级模拟
  （1.6 GB 资源限制）。
- ClickHouse/NATS/MinIO/Zeek/Tetragon/eBPF 未部署；保留 JSONL/SQLite/PCAP/容器日志路径。
- Windows 后渗透为 PowerShell 子集 + 常见工具输出；AD/Kerberos 为协议级模拟。
- 完整恶意文件沙箱、每攻击者动态容器编排仍为后续阶段；模拟服务已统一运行在 hp-core 容器。
- MSSQL 使用 Babelfish/PostgreSQL 真实 TDS 后端（TSQL 子集，非 Microsoft SQL Server；
  未启用 TDS TLS）；TACACS+ 为真实 `tac_plus` 守护进程；Oracle 仅为 TNS 监听器级仿真，
  不提供真实数据库认证/TTC（真实 Oracle XE/Free 需 ≥2GB 内存）。
  其余主要交互式协议已接入随机登录成败。
- LLM 真实 API Key 需在控制台“设置”页填写；未配置时自动回退本地启发式/确定性画像。
- 云厂商可能额外封禁 445/135/5900 等敏感端口（本环境实测：445/135/5900 不可达，
  139/1433/1521/2049/3389 等可达）；这不影响蜜罐本身，属于上游策略。若必须模拟
  445/135/5900，可在安全组/云防火墙确认放行，或改用同一协议栈的其他可达端口。

## 十二、参考的开源蜜罐项目

实现时参考了以下项目的协议/端口覆盖与交互模型（未直接叠加运行，以保持统一 Persona、
加密凭据与事件链）：

- [Cowrie](https://github.com/cowrie/cowrie) — SSH/Telnet/SFTP 高交互
- [Dionaea](https://github.com/DinoTools/dionaea) — FTP/TFTP/SMB/MSSQL/MySQL/SIP/MQTT 等
- [Heralding](https://github.com/johnnykv/heralding) — 多协议凭据捕获
- [OpenCanary](https://github.com/thinkst/opencanary) — 服务端口模拟
- [HoneyPy](https://github.com/foospidy/HoneyPy) — 插件式多协议
- [qeeqbox/honeypots](https://github.com/qeeqbox/honeypots) — 数据库/服务覆盖
- [Beelzebub](https://github.com/beelzebub-labs/beelzebub) — 多协议欺骗框架
- [ConPot](https://github.com/mushorg/conpot) — ICS/Modbus 等
- [T-Pot](https://github.com/telekom-security/tpotce) — 多蜜罐编排参考

## 十三、2026-12-15 本地增量与核查边界

- **采集与保留**  在资源预算内保存原始事件。当前版本的限额、超载行为、协议例外及证据访问边界见上文。历史版本的无限正文、阻塞式队列和 URL 登录默认值已更改。
- **专题模拟器与新增端点**：MC 握手/Query/RCON/Bedrock 及面板路由；QQ OneBot v11 HTTP/WebSocket、v12 本地约定端口 5712 的只读元动作与面板；AI 的 Ollama/OpenAI 兼容/SSE/embedding/向量库/面板模拟，新增 vLLM/OpenAI 路由 `/tokenize`、`/detokenize`、`/pooling`、`/score`、`/rerank`、`/v1/responses`（含可选 SSE）。模型 API 响应中的模型名仍只回显本地固定样例 ID，请求中的真实模型名保留在事件里。
- **路由**：`hp/dispatcher.py` 在通用动态后端前调用 `hp/sim/http.py:special_app()`，专用端口及共享端口的匹配路径（含上述新增 vLLM 路径）进入模拟器；其余 HTTP 请求仍将完整原前缀回放给真实后端。已有 `port_map` 若占用 6333/7700 等新专题模拟端口，不再优先抢占该模拟器；共享 3000/443 等的非匹配路径维持原后端路由。
- **Harbor Notes 18089 与合成靶场**：无真实漏洞的发布复核互动场景（`/review` 等）以及合成练习靶场 `/range`、`/range/login`、`/range/ping`、`/range/file`。靶场只匹配合成标记并返回固定假 flag 与假文件内容，不执行真实 SQL/命令/文件操作，所有输入与 POST 请求体保留在 `DECEPTION` 事件与原始 HTTP 事件中。非 GET/HEAD 对未知路径为 405；详见 `real-services/labs/README.md`。
- **真实 Lumen**：普通 Flask 个人站，`deploy.sh` 默认发布 `127.0.0.1:8099`，可用 `PUBLISH_ADDR=0.0.0.0` 对外发布（`8099` 已加入 `reserved_ports`，避免被 nftables 重定向到模拟器）；与模拟站隔离。`hp/real.py` 收集 `hp-lumen` 完整结构化字段并转发原始行。日志、归档、变量和本地验证见 `real-services/personal/README.md`。
- **管理后台**：“真实服务与运维”只读页（动态后端、容器、最近审计）及鉴权/错误处理/快照字段白名单测试。登录带 `?token=` 的页面请求改为 302 后重定向，减少令牌留在地址栏；响应头增加防嵌入和禁止引荐来源。
- **历史漏洞靶场**：停用自动启动；只读 `real-services/labs/verify.py` 检查清单与配置，可选 `--docker` 核查当前 Docker 上下文。`hp/labpolicy.py` 阻止已知历史定义启动/常驻/部署，不清理既有容器。
- **本地回归命令**（项目根目录，带 Flask 的 Python 3.12）：
  ```powershell
  $py='python'
  & $py -I -B tests\test_v3_local.py
  & $py -I -B tests\test_dispatch_local.py
  & $py -I -B tests\test_lumen_local.py
  & $py -I -B tests\test_ops_local.py   # 同时用 Node 检查并执行运维页脚本
  ```
  以上均在 2026-12-15 通过。既有 `tests/selftest.py` 需要 `cryptography` 等完整依赖，本机缺少该模块而未能启动。
- **部署与未验证项**：远端服务器当前根分区 100% 满（`/dev/vda3` 40G 用满）、内存约 1.6GB 且负载约 35+，管理 SSH 65530 频繁在 banner 阶段超时；全量保留开启后更需先评估磁盘空间。在磁盘和 SSH 恢复前，本轮改动仅完成本地验证，未同步到 `/opt/honeypot`、未重建 `hp-core`、未部署 `hp-lumen`、未更新远端 `settings.json`/systemd，不能视为已部署。
