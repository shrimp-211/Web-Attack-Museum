# 方案逐项核对与补齐状态（v2.1 → v2.7）

图例：✅ 完成　◐ 部分　○ 未实现（环境受限）　— 不适用

| 方案章节 | 要求 | 状态 | 现有实现 / 缺口 | 本轮处理 |
|---|---|---|---|---|
| 1.1 目标 | 全端口/高交互/环境一致性/攻击链/诱饵/凭据/分析/SDK | ✅ | L0-L7 已落地 | — |
| 2.1 L1 全端口 | TCP/UDP 1-65535 接入、Banner、探测识别、快速响应、流量分类 | ✅ | nft REDIRECT/TPROXY；任意端口确定性画像；未知端口启发式/LLM 识别 + 300s 临时重定向 | 已完成 |
| 2.1 L1 SYN 扫描 | SYN-only 扫描单独识别 | ✅ | `hp.synwatch` AF_PACKET 捕获 SYN-only，按来源/分钟聚合 RECON 事件 | 已完成 |
| 2.1 L2 调度 | 会话/配额/容器动态启动/复用/熔断 | ◐ | 会话与限流、故障隔离；hp-core 已容器化（host 网络，512MB/1.5CPU/nofile=65535）；无每攻击者动态容器 | 真实服务用固定容器（L3） |
| 2.1 L3 真实服务 | Gitea/Minecraft/Jellyfin/Pi-hole/Vaultwarden/Nextcloud/HA/GitLab/Grafana/Prometheus | ◐ | 部署 **Gitea(65532)+Grafana(65533)**，以及 **TACACS+(49)+MSSQL/Babelfish(1433)+Oracle TNS(1521)** 专用容器；其余高保真模拟 | Docker 隔离 + 日志入库 + 监控 |
| 2.1 L4 协议模拟 | 列出的全部协议 | ✅ | 40+ 模拟器；本轮补 OPC UA/S7/DICOM/RTSP/STUN/… | — |
| 2.1 L5 诱饵 | 动态文件、蜜标、生命周期、跨服务 | ◐ | 静态 Persona 生成 + 蜜标复用/触发 + 一键诱饵轮换；无按行为自适应 | 部分完成 |
| 2.1 L6 取证 | 事件、进程树、文件、网络、凭据、横向、图谱、回放、差异、跨实例 | ✅ | 统一事件/哈希链/规则/ATT&CK + 图谱/差异/进程树/回放/跨实例指纹候选 | 已完成 |
| 2.1 L7 存储 | NATS/ClickHouse/MinIO/对象锁/签名 | ◐ | JSONL+SQLite+ZIP+哈希链 + Ed25519 签名/完整性 API；无 NATS/CH/MinIO/对象锁 | 重型组件受 1.6GB 限制 |
| 3.1 Persona | 环境、主机、用户、文件、数据库、拓扑、生命周期 | ✅ | 4 套 Persona + VFS/用户/服务/DNS/DB + 拓扑 + API | 已完成 |
| 3.2 一致性 | 跨服务主机名/用户/凭据一致 | ✅ | 统一 Persona 模板；真实 Gitea `.env` 与 Persona DB 凭据一致 | — |
| 3.3 虚拟网络 | VLAN/路由/ARP/DHCP/防火墙/资产清单 | ✅ | topology（VLAN/路由/ARP/DHCP/firewall/DNS zone）+ shell 输出 | 已完成 |
| 4.1 Linux | SSH/Telnet/FTP/HTTP/DNS/NTP/SFTP/SCP | ✅ | 含 SFTP 子系统；交互式登录默认按 35% 概率随机成功/失败；同 IP+服务绑定首个密码 | 已完成 |
| 4.2 Windows/AD | AD/LDAP/Kerberos/SMB/RDP/PS/CMD/WinRM | ◐ | LDAP bind/search、Kerberos preauth error、SMB2 握手、RDP cookie、PowerShell 子集/工具输出 | SMB 共享枚举仍为缺口 |
| 4.3 文件共享/NAS | DSM/QNAP/TrueNAS/SMB/NFS/rsync/iSCSI/AFP | ◐ | 协议与登录页；无完整 NAS 文件树 API | 文档标注 |
| 4.4 虚拟化/备份 | Proxmox/ESXi/PBS/Veeam | ◐ | HTTP 版本/登录/API 模拟 | — |
| 4.5 云原生 | AWS/Azure/K8s/Docker/Harbor/Argo/Vault/Consul | ✅ | HTTP 应用/API 模拟 | — |
| 4.6 CI/CD | GitLab/Jenkins/Gitea/Nexus/Artifactory/Sonar/Jira | ◐ | 登录/API 模拟；无真实构建 | — |
| 4.7 数据库/消息 | MySQL/PG/MSSQL/Oracle/Redis/Mongo/ES/Rabbit/Kafka | ✅ | 模拟器握手/查询/认证捕获；1433 已接 Babelfish/PostgreSQL 真实 TDS 后端 | 已完成 |
| 4.8 IoT | HA/UniFi/路由器/NVR/MQTT/CoAP/RTSP | ✅ | 应用页 + MQTT + UDP | — |
| 4.9 Web 自托管 | Gitea/Vaultwarden/Jellyfin/Pi-hole/Minecraft/OneBot | ◐ | 应用模拟；真实 Gitea 本轮上线 | — |
| 4.10 邮件/语音 | SMTP/IMAP/POP3/Sieve/SIP | ✅ | 含附件邮件落盘 | — |
| 4.11 TACACS+ | TACACS+ 认证/授权/计费 | ✅ | 49 端口真实 `tac_plus` 容器，合成用户与 syslog 认证事件 | 已完成 |
| 5 端口表 | 表中全部常见端口 | ✅ | 已覆盖；49/1433/1521 为专用高保真后端；445/135/5900 被上游封禁 | — |
| 6.1 SSH/Telnet Shell | 命令/文件/进程/会话 | ✅ | 虚拟 Shell + SFTP + 命令事件 | — |
| 6.2 WebShell | 文件管理/命令/上传 | ✅ | `/shell.php` 模拟 | — |
| 6.3 Windows 后渗透 | PS/CMD/注册表/服务/计划任务/Defender | ◐ | PowerShell 子集 + mimikatz/procdump 输出 | 本轮增强 |
| 6.4 DB 攻击 | 查询/枚举/导出/提权 | ◐ | 查询/INTO OUTFILE/Redis 写 Webshell 检测 | — |
| 6.5 勒索行为 | 批量文件/重命名/删除 | ◐ | 命令映射 IMPACT/ATT&CK；虚拟文件系统不落盘 | — |
| 6.6 数据窃取 | 读取/导出/外传模拟 | ◐ | EXFILTRATION 事件 + 命令检测 | — |
| 7 CBPI | 密码本诱饵/上传分析/加密/关系图/审计 | ✅ | 加密凭据/HMAC/蜜标/脱敏/审计 + 密码本统计 + 攻击图谱关系 | 已完成 |
| 8 动态欺骗 | 动态文件/Canary/自适应/生命周期 | ◐ | 静态生成 + 蜜标触发 + 诱饵轮换 API/UI | 自适应仍为缺口 |
| 9 攻击链 | 事件模型/关联/图谱/回放/差异/跨实例 | ✅ | 事件/会话/Campaign/ATT&CK/图谱/进程树/差异/回放/跨实例候选 | 已完成（真实跨实例需多实例部署） |
| 10 分析引擎 | 规则/关联/LLM | ✅ | 规则/关联 + 可选 OpenAI 兼容分析（无 key 时离线摘要） + 未知端口 LLM 自动响应 | 已完成 |
| 11 文件样本 | 类型/哈希/静态/沙箱 | ✅ | 上传隔离+哈希+类型/熵/strings/可疑特征；不执行样本 | 静态分析完成，沙箱为后续 |
| 12 取证完整性 | 独立存储/哈希链/签名/丢包监控 | ◐ | 哈希链/事件计数/Ed25519 签名/完整性 API；无对象锁/独立存储节点 | 1.6GB 环境取舍 |
| 13 技术栈 | nft/Go/NATS/ClickHouse/MinIO/Zeek/Tetragon | ◐ | nft/Python/SQLite/JSONL/tcpdump | 1.6GB 环境取舍；导出接口预留 |
| 14 SDK | 元数据/健康/评级/插件 | ✅ | Simulator 元数据/评级/健康 API + 插件加载器 | 已完成 |
| 15 管理平台 | 总览/攻击链/凭据/取证/AI/Persona/模拟器 | ✅ | 总览/会话/事件/凭据/诱饵/分析/图谱/样本/Persona/模拟器/真实服务/AI/完整性/取证/设置/监控/动态路由 | 已完成 |
| 16 证据包 | 时间线/PCAP/回放/样本/哈希/签名/AI | ✅ | ZIP+manifest+HTML+签名+回放+进程树+图谱+AI | 已完成 |
| 17 M1-M12 | 里程碑 | ◐ | M1/M2/M4/M5/M6/M7/M9/M10/M11 部分 | 本轮推进 M7/M10/M11/M12 基础能力 |
| 18 优先级 | P0/P1/P2 | ◐ | P0 大部分完成；P1/P2 部分 | — |
| 19 重点方向 | 虚拟企业/动态欺骗/攻击链 | ◐ | 统一环境+诱饵+事件 | 图谱/差异/AI 补齐 |

## 本轮新增（v2.2）

1. 密码本上传分析：条目/去重/长度/字符集/复杂度/格式/熵/指纹，落库并进入报告。
2. 文件样本分析：magic/MIME/哈希/熵/strings/可疑特征（PE/ELF/脚本/Base64/PowerShell 等），不执行。
3. 攻击图谱、进程树、行为差异、终端回放（asciinema cast）。
4. 证据包 Ed25519 签名 + 完整性校验 API。
5. 可选 OpenAI 兼容分析（`/chat/completions`，结构化 JSON，证据引用/置信度；
   无 key 时离线摘要）。
6. Simulator SDK 元数据/完整度评级（S0-S3）/健康 API。
7. Persona 网络拓扑（VLAN/路由/ARP/DHCP/防火墙）与 Persona 管理页。
8. 真实服务：Gitea(65532)、Grafana(65533) Docker 隔离 + 日志采集为 REAL 事件。
9. 管理台新增：图谱/差异、样本、Persona、模拟器、AI、完整性。
10. **未知端口 LLM 自动响应**：OpenAI 兼容 `/chat/completions` 生成协议响应，
    缓存（SQLite 持久化）/限速/字节校验/全程记录；无 key 时本地启发式回退。
11. **控制台 LLM 设置**：Base URL、API Key、JSON mode、api-key 头、自动获取模型列表、
    选择/手填模型、无首包 banner 开关；保存到 `ai.env` 并运行时生效。
12. **SYN-only 扫描观测** 与 **诱饵轮换 API/UI**。

## 本轮新增（v2.3 / v2.4）

13. **未知端口协议自动识别**：启发式签名（HTTP/SSH/TLS/SMB/RDP/PostgreSQL/Modbus/
    Redis/SMTP/IMAP/STOMP/SIP/RTSP/IRC/SOCKS5/MQTT/XMPP/LDAP/Git 等）命中后写入
    300 秒临时端口映射并交给对应模拟器；SSH 用 PROXY v1 代理到本地 2222。
14. **映射污染自愈**：动态端口即使已映射为 server-first 协议，也短读首包；发现新协议
    证据时立即覆盖旧映射并记录新识别，避免 SSH 被误当 IMAP。
15. **LLM 协议分类**：启发式失败时把首包与已部署协议列表交给 OpenAI 兼容模型分类；
    属于已部署协议则自动重定向，不属于则生成合成响应；全程记录 `protocol_detections`。
16. **模拟登录随机成败**：`Session.login()` 按 `auth.success_probability`（默认 35%）
    独立判定；支持 `per_service` 覆盖、诱饵凭据始终成功、空密码失败；协议返回真实
    认证错误；Web 仪表盘需登录 cookie；控制台“设置”页可调。
17. **容器化 hp-core**：host 网络 Docker 容器（NET_ADMIN/NET_RAW/NET_BIND_SERVICE，
    `nofile=65535`），修复全端口扫描下 `Too many open files`；配置/数据/PCAP 挂载持久化。
18. **全量监控栈**：Prometheus、Alertmanager、node-exporter、Grafana 数据源/仪表盘与
    hp-core 9101 指标；11 个抓取目标全部 `up`（含 3 个专用后端 TCP 探测）。

## 本轮新增（v2.5）

19. **49/TACACS+ 真实后端**：Docker 内 kravietz/tac_plus，真实认证成功/失败；BusyBox
    syslogd 将 `/dev/log` 认证日志转发到 stdout，hp.real 解析为 REAL AUTH。
20. **1433/MSSQL 真实 TDS 后端**：Babelfish for PostgreSQL 16.2，真实 TDS 登录与 SQL；
    `master` + `corpdb` 示例库（users/customers/secrets/notes），合成账号
    `hpsql`、`dbadmin`；postgres-exporter 监控。
21. **1521/Oracle TNS 高保真容器**：CONNECT 解析、`COMMAND=version` ACCEPT、
    已知服务 ACCEPT、未知服务 REFUSE/ORA-12514、JSONL 事件与 `hp_tns_*` 指标。
22. **正确端口 + 端口切换**：`dedicated_app_ports=[49,1433,1521]`，nftables 排除，
    Docker 原生端口发布，来源 IP 保留；hp.real 过滤 172.31.250.0/24 的内部噪声。
23. **全量后端监控**：blackbox TCP 探测、Prometheus 新 job、Grafana 14 面板
    （后端探测/延迟/REAL 认证/容器 CPU）、Alertmanager 后端宕机/慢/认证失败突增规则；
    `hp_backend_up`、`hp_real_auth_total` 指标。
24. **部署与验证脚本**：`install-backends.sh`、`test-backends.sh`；三个后端的真实
    认证/查询/tnsping 冒烟测试通过。
25. **同一 IP + 同一服务单密码绑定**：首次非空密码写入 `auth_bindings` 并持久化，
    后续不同密码直接 `password_locked`；相同密码继续按成功率判定；控制台可开关，
    蜜标凭据保留绕过；selftest 新增 6 项校验（75/75）。
26. **全端口服务目录**：从 nmap-services 生成 21,078 条端口/协议/服务/频率记录，
    覆盖 6,520 个已分配端口；`hp/portcat.py` 为 1–65535 每个端口给出服务、
    默认开源软件或 IANA 区间说明；新增“端口目录”控制台页与 `/api/ports`，
    展示近 24h 热门端口、实际协议、目录服务、默认软件、后端与常驻状态。
27. **凭据记录增强**：所有模拟登录尝试继续进入 CBPI；动态真实 SSH/FTP 通过 PAM
    `pam_exec expose_authtok` 写入共享卷并由 `DynamicAuthCollector` 入库；
    真实 TACACS+/MSSQL 日志请求记录为 `username_only`。加密认证（Oracle TNS、
    TLS Web 应用）无法在不做 MITM 的情况下恢复明文密码。
28. **动态真实后端框架**：按端口目录/探测协议首次请求启动真实服务容器，TTL 保留、
    LRU/内存上限、显式 pin 常驻；首批 SSH（仅 22）/HTTP/FTP/Redis/MQTT/PostgreSQL/
    MariaDB/Memcached/MongoDB/Registry/Samba/LDAP/SMTP/DNS/CouchDB/Meilisearch/Qdrant/
    Typesense/Forgejo/Uptime Kuma/Zot/RabbitMQ/Portainer/CUPS/Homebridge/SFTPGo/
    FUXA/MediaMTX/SoftPLC 共 29 个定义、15 个端口映射；默认自动启用 6 个，
    其余手动部署，扫描触发不自动拉镜像。
29. **冷门开源项目目录**：4 个检索子代理完成 276 个项目（网络 69、数据 76、ICS 66、
    Web 65），230 个有经验证镜像；`config/software_catalog.json`、控制台搜索/部署按钮、
    `/api/software` 与 `/api/software/deploy`，可对已验证镜像按需拉取/启动。
30. **未部署端口差集**：`/api/undeployed` 与“端口目录”页列出已分配但无真实后端定义的
    端口及候选项目；当前 6507 个已分配端口、35 个已覆盖、6472 个未部署、215 个有候选。
31. **动态凭据采集**：SSH/FTP PAM `pam_exec expose_authtok` 写入共享卷，
    `DynamicAuthCollector` 入库；实测已采集 5000+ 条完整用户名/密码；真实 TACACS+/MSSQL
    记录 username_only，加密 Oracle/TLS Web 无法恢复明文。
32. **真实 SSH 严格沙箱**：internal `hp-ssh` 网络、只读根、受限 tmpfs、cap-drop/
    no-new-privileges；0.25 CPU、192MB、192 PID、nofile/nproc/fsize/core/blkio 限制；
    端口 22；每周 `reset_interval=604800` 自动销毁重建；沙箱内预置项目代码、.env、
    VPN/客户/备份/AWS 假数据，敏感文件 600；实测无出站、登录与数据读取正常。

## 仍受环境限制/不适用

- NATS/ClickHouse/MinIO/对象锁：1.6GB 内存不适合部署，当前以 JSONL+SQLite+ZIP 替代；保留导出接口。
- Zeek/Tetragon/eBPF：需额外内核组件与内存；PCAP 已覆盖原始流量，容器日志覆盖真实服务。
- 完整 AD/Exchange/Windows 域：协议级模拟，不运行真实域控。
- 完整恶意文件沙箱：仅静态分析，不执行样本。
- 动态容器编排（每攻击者一个 Persona 容器）：当前为固定真实服务 + 模拟 Persona。
- MSSQL 为 Babelfish/PostgreSQL TDS 兼容后端，不是 Microsoft SQL Server，TSQL 为
  子集且未启用 TDS TLS；Oracle 仅为监听器级仿真，不提供真实数据库认证/TTC；
  TACACS+ 为真实 `tac_plus` 守护进程。
- LLM 真实 API Key 需在控制台“设置”页填写；未配置时分类/生成自动回退本地启发式，
  本轮使用本地模拟端点完成端到端验证后已清除临时配置。
- 65,535 个端口逐一运行独立真实服务在 1.6GB 主机上不可行；当前 6507 个已分配端口中
  35 个有真实后端定义，6472 个未部署（其中 215 个有候选项目），其余无已知开源服务。
  动态后端按需启动、最多 6 个并发，冷门镜像首次拉取/配置失败会回退模拟器。
- 276 个软件条目的镜像/标签由检索代理给出，未经逐一安全审计；自动拉取第三方镜像
  存在供应链风险，建议仅在同一隔离网络使用并固定 digest。
- 上游未放行 445/135/5900（按用户要求不处理）；不影响其余全端口覆盖。

## 2026-12-15 全量保留与新增端点（本地已完成，待部署）

- 专用/共享 HTTP 路由先做路径选择，再决定模拟器或真实后端；普通 HTTP 请求仍原样回放给已有后端。OneBot v12 是本地约定端口 5712 的只读模拟，不宣称是标准默认端口。
- Harbor Notes（18089）保留只读发布复核场景，并新增合成练习靶场 `/range`、`/range/login`、`/range/ping`、`/range/file`（固定假 flag/假文件，不执行真实 SQL、命令或文件操作）；真实 Lumen 与其隔离。
- **全量保留**：`retention_days=0` 不清理事件，队列满时阻塞不丢事件，命令输出/IMPACT/EXFILTRATION 命令不再截断，SQL/Redis/查询/面板命令体全量记录。所有 HTTP 请求记录原始目标/查询串/原始头/完整正文（text+base64，`max_http_body=0`），WebSocket 记录握手头与帧载荷，UDP 记录完整载荷，基于 Ctx 的 TCP 模拟器逐块记录双向字节流 `raw_stream`，MC 记录握手/登录/Query 原始包，OneBot 记录完整参数/响应，AI 记录完整 prompt/messages/body。凭据仍 AES-GCM 加密存储，同时原始请求日志中保留提交值。
- Lumen 记录完整原始请求（头/查询串/正文）、完整 SQLite 与 JSONL 审计 detail、异常消息与堆栈；自定义时间戳归档轮转不删除旧段。`hp-lumen` 收集器转发完整字段和原始行，不裁剪、不限流丢弃，并保留容器日志每一行；证据包输出全部事件/会话及 `credentials_full.json` 完整凭据。
- 新增 AI 路由：`/tokenize`、`/detokenize`、`/pooling`、`/score`、`/rerank`、`/v1/responses`（含可选 SSE），共享端口 8000 的路径选择已同步。模型 API 响应仍只回显本地固定样例 ID。
- PCAP 按小时/128MB 切分但不覆盖旧文件；容器日志转发与保留需配合磁盘监控。
- 历史漏洞实验室保持禁用清单、只读检查和运行时禁启。
- 本地测试通过：`test_v3_local.py`、`test_dispatch_local.py`、`test_lumen_local.py`、`test_ops_local.py`（含 Node 脚本检查）。`tests/selftest.py` 因本机缺少 `cryptography` 未能启动。
- 远端服务器根分区已 100% 满、内存余量很小、负载高且管理 SSH 不稳定；尚未同步代码/配置或部署新版本，需先现场核实并释放非证据类空间。
