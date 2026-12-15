# 蜜罐靶场 Docker 隔离部署设计（Vulnerable Lab Range）

> 日期：2026-12-13  
> 目标主机：2 vCPU / 1.6 GB RAM / 21 GB disk（阿里云 ECS）  
> 现有平台：hp2 v2.7，hp-core 以 host-network 容器运行，nftables 接管 1-65535 全端口  
> 范围：研究 + 部署设计。本文不包含对任何服务器的连接、部署或漏洞利用。

---

## 0. 方法与证据边界

- 本次共执行 39 条不同的 WebSearch（英文 + 中文），覆盖主流与冷门靶场、镜像维护状态、资源占用、Docker 隔离与监控。
- 对 Docker Hub / GitHub 的 WebFetch 在当前执行环境被域名安全校验拦截：`hub.docker.com`、`github.com`、`raw.githubusercontent.com`、`deepwiki.com`、`owasp.org` 均返回 “Unable to verify if domain ... is safe to fetch”。因此镜像 tag、压缩大小、最后更新时间主要来自搜索索引、项目 README 与社区部署文档。
- 所有 `ram_mb` / `disk_mb` 均为 **空闲估算 + 上限建议**，不是目标机实测值；上线前必须用 `docker stats --no-stream` 在 idle 与 10 并发两种状态下复核。
- 镜像 tag 会浮动。部署时必须 `docker manifest inspect` 校验架构，并按 `RepoDigest` 固定；不要在生产路径直接使用未固定的 `latest`。
- 维护状态截至 2026-12。OWASP 项目、Vulhub、crAPI 等仍在更新；bWAPP、Hackazon、XVWA、PentesterLab 免费镜像等已明显停滞。

---

## 1. 执行摘要与选型

### 1.1 结论

推荐 **10 个应用**，全部为真实 Docker 容器，全部只挂在 `hp-lab` 内部网络，**不为任何靶场应用发布 host port**。外部访问只能经过 hp-core 的既有全端口入口，由 hp-core 按“外部端口 -> 127.0.0.1:1908x -> hp-lab-gw -> 容器 alias”转发。

推荐清单：

| 档位 | 应用 | 镜像 |
|---|---|---|
| P0 常驻 | DVWA | `vulnerables/web-dvwa:latest` |
| P0 常驻 | bWAPP | `raesene/bwapp:latest` |
| P0 常驻 | sqli-labs | `acgpiano/sqli-labs:latest` |
| P0 常驻 | xss-labs | `hominsu/xss-labs:latest` |
| P0 常驻 | upload-labs | `c0ny1/upload-labs:latest` |
| P0/P1/P2 常驻 | DSVW | `dsvw:local`（本地 build） |
| P1 按需 | OWASP Juice Shop | `bkimminich/juice-shop:latest` |
| P1 按需 | OWASP WebGoat + WebWolf | `webgoat/webgoat:latest` |
| P2 按需 | Apache Struts2 S2-045 | `vulhub/struts2:2.3.30` |
| P2 按需 | OWASP WrongSecrets | `jeroenwillemsen/wrongsecrets:latest-no-vault` |

资源结果：

- 已安装镜像合计约 **4.0 GB disk**（不含 writable layer/DB/日志），加 gateway 与 writable 数据约 **4.5 GB**，落在 5 GB 预算内。
- 全部 10 个同时 idle 约 **1.68 GB RAM**，不能在 1.6 GB 主机上同时运行。
- 采用三档 profile 分时启动：P0 峰值约 **562 MB**，P1 约 **652 MB**，P2 约 **662 MB**（均含 32 MB gateway）。任何时刻最多 6 个应用，满足约 700 MB 的 lab 预算。

### 1.2 三个关键工程判断

1. **不要把 lab 端口加入 `dedicated_app_ports`。**  
   现有 hp2 的 `dedicated_app_ports=[49,1433,1521]` 会被 nftables 排除并让 Docker 直接发布原生端口，来源 IP 保留。如果把 3000/8080/8081 加进去，会绕过 hp-core 的会话记录、协议识别和统一事件链，而且 Docker 发布端口会直接暴露在 host。正确做法是：**nftables 继续把所有这些端口 REDIRECT 给 hp-core，由 hp-core 在 dispatcher 内转发到 `127.0.0.1:1908x` 的 lab gateway**。

2. **1.6 GB RAM 是真正的瓶颈，不是磁盘。**  
   现有 hp-core（512 MB limit）、Grafana（256 MB limit）、Prometheus（192 MB limit）、Gitea（320 MB limit）、Alertmanager/node-exporter/blackbox 等实际占用合计约 0.8-1.1 GB。再加 630 MB lab，最坏情况会超过 1.6 GB。建议二选一：升级到 2 GB ECS；或在 P1/P2 运行时临时停掉 Grafana、降低 Prometheus 保留/抓取，并加 1 GB swap 作为 OOM 缓冲。详见第 4 节。

3. **监控不要引入 cAdvisor。**  
   现有 node-exporter 已覆盖主机指标，hp-core 的 `docker stats --no-stream` 已采集所有容器内存/CPU 并暴露在 9101。cAdvisor 会额外吃 50-90 MB，通常还需要 privileged 或 Docker socket，在 1.6 GB 蜜罐主机上性价比很低。用 hp-core 内置 probe + 现有 Prometheus/Alertmanager 即可；cAdvisor 只作为可选方案记录。

### 1.3 选型原则

- 镜像有明确 amd64 支持；ECS 为 amd64，RailsGoat 等仅 amd64 的镜像可用。
- 单容器优先；需要 DB sidecar 的应用只有在预算允许时才选。
- 不选需要 `privileged`、Docker socket、hostPath、kernel module、Kubernetes 集群的应用。
- 不选启动超过 3 分钟或 idle 超过 500 MB 的应用作为常驻。
- 优先能用 HTTP 健康检查、能 `cap_drop ALL`、能 `read_only` 的应用。
- 维护状态是加分项，不是硬门槛；但长期未更新的镜像必须固定 digest、内部镜像仓库留存并扫描。

### 1.4 明确不选及原因

| 应用 | 不选原因 |
|---|---|
| Vulfocus | 平台必须挂 `/var/run/docker.sock`，由 Web 端创建容器；等于把 Docker 控制面暴露给靶场，直接违反隔离目标。 |
| Kubernetes Goat | 不是单容器应用，需要 kind/k3s、kubectl、Helm、privileged pod、hostPath/containerd socket；在 1.6 GB 主机上不可行。 |
| CI/CD Goat | 9 个服务（Gitea、Jenkins、GitLab、LocalStack、DinD、CTFd 等），需要 privileged/DinD，启动约 5 分钟，最低按 3 GB 级规划。 |
| Metasploitable3 | 无官方 Docker 镜像，是 Vagrant/Packer VM；官方要求约 4.5 GB RAM、65 GB disk。 |
| crAPI | 8 个服务，官方最低 2 GB RAM，单服务 memory limit 合计已约 1.4 GB；超出 700 MB lab 预算。 |
| Security Shepherd | Web 容器之外还要 MariaDB + MongoDB，官方部署建议约 2 GB RAM / 20 GB disk。 |
| Mutillidae | 维护良好，但 MySQL + LDAP 多容器，约 220 MB + 900 MB disk；预算内不如 DVWA/bWAPP 划算。 |
| NodeGoat | 需要 MongoDB sidecar；Node + Mongo 约 250 MB，增加攻击面和启动复杂度。 |
| RailsGoat | 约 400 MB RSS、509 MB 压缩镜像、需要 DB 初始化；对 1.6 GB 主机偏重。 |
| Hackazon | 项目废弃多年，历史上大量暴露实例被入侵；仅作为“负面对照”记录。 |
| XVWA | 无维护、功能与 DVWA 高度重叠。 |
| PentesterLab 免费镜像 | 镜像老旧；当前 PentesterLab 主要是订阅制平台，不是自托管镜像。 |
| log4j CVE-2021-44228 | JNDI 利用需要容器回连攻击者的 LDAP/HTTP listener；no-egress 下无法完成利用链，只能做 header/log 检测。 |
| Vulhub | 不是单一镜像，而是约 332 个 per-CVE compose 环境集合；只能按需挑单个环境，不能整体部署。 |

---

## 2. 候选应用清单

### 2.1 镜像、端口、资源、依赖、默认凭据

RAM/disk 单位 MB；disk 为本地展开后的估算，不是 registry 压缩大小；“档位”为推荐 profile，`-` 表示未选。

| # | 应用 | 镜像:tag | 端口 | RAM | CPU idle | 磁盘 | 依赖 | 默认凭据 | 档位 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | DVWA | `vulnerables/web-dvwa:latest` | 80/tcp | 150 | 0.01-0.03 | 700 | 内置 MySQL | `admin / password` | P0 |
| 2 | DVWA 官方版 | `ghcr.io/digininja/dvwa:latest` | 80/tcp（官方 host 4280） | 180 | 0.01-0.03 | 800 | `mariadb:10.11` sidecar | `admin / password` | - |
| 3 | OWASP Juice Shop | `bkimminich/juice-shop:latest` | 3000/tcp | 200 | 0.01-0.03 | 500 | 无（SQLite） | `admin@juice-sh.op / admin123`（seed） | P1 |
| 4 | OWASP WebGoat | `webgoat/webgoat:latest` | 8080/tcp, 9090/tcp | 350 | 0.02-0.06 | 600 | 无（H2） | 无，需注册 | P1 |
| 5 | bWAPP | `raesene/bwapp:latest` | 80/tcp | 130 | 0.01-0.03 | 400 | 内置 MySQL | `bee / bug` | P0 |
| 6 | Mutillidae II | `webpwnized/mutillidae:www` | 80/tcp, 81/tcp, 82/tcp, 389/tcp | 220 | 0.02-0.05 | 900 | `webpwnized/mutillidae:database` + LDAP sidecar | `admin / adminpass` | - |
| 7 | sqli-labs | `acgpiano/sqli-labs:latest` | 80/tcp | 130 | 0.01-0.03 | 550 | 内置 MySQL | 无 | P0 |
| 8 | xss-labs | `hominsu/xss-labs:latest` | 80/tcp | 40 | <0.01 | 120 | 无 | 无 | P0 |
| 9 | upload-labs | `c0ny1/upload-labs:latest` | 80/tcp | 50 | <0.01 | 200 | 无 | 无 | P0 |
| 10 | Vulhub 集合 | `vulhub/vulhub`（repo；单环境如 `vulhub/struts2:2.3.30`） | 按环境 | 300 | 0.02-0.08 | 400 | 按 CVE | 按环境 | - |
| 11 | Vulfocus | `vulfocus/vulfocus:latest` | 80/tcp | 300 | 0.02-0.05 | 700 | 必须挂 Docker socket | `admin / admin` | - |
| 12 | OWASP NodeGoat | `rbrayner/nodegoat:latest` | 4000/tcp | 250 | 0.01-0.03 | 1000 | `mongo:4.4` | `admin / Admin_123` | - |
| 13 | OWASP RailsGoat | `owasp/railsgoat:main` | 3000/tcp | 400 | 0.03-0.08 | 1500 | MySQL/PostgreSQL + Ruby | seed 用户，见 `db/seeds.rb` | - |
| 14 | OWASP WrongSecrets | `jeroenwillemsen/wrongsecrets:latest-no-vault` | 8080/tcp, 8090/tcp | 300 | 0.02-0.06 | 500 | 无（no-vault） | 无，challenge flags | P2 |
| 15 | Kubernetes Goat | `madhuakula/kubernetes-goat`（manifests） | 多端口 | 1500 | 0.10-0.30 | 3000 | kind/k8s、privileged、hostPath | 无 | - |
| 16 | CI/CD Goat | `cider-security-research/cicd-goat`（compose） | 8000/8080/3000/4000 | 3000 | 0.20-0.50 | 6000 | 9 services、DinD、LocalStack | 首次启动设置 | - |
| 17 | OWASP crAPI | `owasp/crapi`（compose） | 8888/tcp, 8443/tcp | 1800 | 0.10-0.30 | 2500 | 8 services（PG、Mongo、MailHog 等） | 注册；seed 见 README | - |
| 18 | Hackazon | `mdeous/docker-hackazon:latest` | 80/tcp | 180 | 0.01-0.03 | 600 | 内置 MySQL | `admin / password`；`test_user / 123456` | - |
| 19 | XVWA | `tuxotron/xvwa:latest` | 80/tcp | 120 | 0.01-0.03 | 450 | 内置 MySQL | 无 | - |
| 20 | DSVW | `dsvw:local`（build `stamparm/DSVW`） | 65412/tcp | 30 | <0.01 | 80 | 无（Python 3 + lxml） | 无 | P0/P1/P2 |
| 21 | Security Shepherd | `owasp/securityshepherd:latest` | 8080/tcp, 8443/tcp | 1200 | 0.05-0.15 | 1500 | MariaDB + MongoDB | `admin / password` | - |
| 22 | PentesterLab | `pentesterlab/web_for_pentester:latest` | 80/tcp, 443/tcp | 100 | 0.01-0.02 | 350 | 内置 LAMP | 无 | - |
| 23 | Metasploitable3 | `rapid7/metasploitable3`（Vagrant VM） | 多端口 | 4500 | 0.20-0.50 | 65000 | VirtualBox/libvirt、Packer、Vagrant | `vagrant / vagrant` | - |
| 24 | Log4Shell lab | `ghcr.io/christophetd/log4shell-vulnerable-app:latest` | 8080/tcp | 300 | 0.02-0.06 | 300 | 无（Spring Boot）；可选 LDAP listener | 无 | - |
| 25 | Struts2 S2-045 | `vulhub/struts2:2.3.30` | 8080/tcp | 300 | 0.02-0.06 | 350 | 无（Tomcat/Java） | 无 | P2 |

CPU idle 为单核占用估算（单位 core），不含扫描/爆破时的上冲；实际 `cpus` limit 建议 0.25-0.75，Java/Node 启动峰值可到 0.5-1.0。

### 2.2 启动、架构、健康端点、维护状态、暴露面

| # | 启动 | 架构 | 健康端点 | 维护状态 | 仅内网 | 备注 |
|---|---|---|---|---|---|---|
| 1 | 20-40s | amd64 | `/login.php` | 社区 legacy，长期未更新 | 是 | 单容器最省资源；DB 需首次 `/setup.php` 初始化 |
| 2 | 30-60s | amd64 | `/login.php` | 官方维护，活跃 | 是 | 双容器，推荐作为 DVWA 的维护替代 |
| 3 | 20-40s | amd64/arm64 | `/rest/admin/application-version` | 活跃，v20.x（2026-10 报道 v20.4.0） | 是 | distroless、非 root UID 65532、无 shell |
| 4 | 30-60s | amd64 | `/WebGoat/login`、`/WebWolf/login` | OWASP 活跃 | 是 | JVM，30-60s；H2 写入需 tmpfs/volume |
| 5 | 20-40s | amd64 | `/bWAPP/login.php`，回退 `/` | 已归档，最后更新 4+ 年 | 是 | 152.4 MB 压缩；PHP 5 旧栈 |
| 6 | 60-120s | amd64 | `/`（DB 初始化后） | 活跃，2.12.8，2026-09 重建 | 是 | 多容器，DB/LDAP；预算偏高 |
| 7 | 20-40s | amd64 | `/` | 社区镜像，更新停滞 | 是 | 75+ 关；首次访问初始化 DB |
| 8 | 10-20s | amd64/arm64/386 | `/` | 第三方，更新不明确 | 是 | 也可用 `php:8.2-apache` 挂源码自建 |
| 9 | 10-20s | amd64 | `/` | 官方 GitHub 活跃，镜像一般 | 是 | 纯 PHP；无 DB；上传目录可写 |
| 10 | 30-120s | 按环境 | 按环境 | Vulhub 活跃，约 332 环境 | 是 | 不是单一镜像；单环境按需 compose |
| 11 | 30-60s | amd64 | `/` | 平台活跃，但不适合本主机 | 否 | 需 Docker socket，禁止部署 |
| 12 | 30-60s | amd64/arm64 | `/` | 上游活跃；镜像第三方 | 是 | Mongo sidecar；seed 需 db-reset |
| 13 | 60-120s | amd64 only | `/` | 2026 年恢复活跃，近期有提交 | 是 | 509 MB 压缩；DB 初始化慢 |
| 14 | 30-60s | amd64/arm64 | `/` | OWASP 活跃，1.14.x | 是 | JVM；K8s manifest 请求 1Gi，idle 约 300 MB |
| 15 | 5-10min | amd64 | 集群内 | 活跃 | 否 | 需真实 K8s/privileged，禁止 |
| 16 | 3-5min | amd64/arm64 部分 | `http://localhost:8000/` | 低维护/归档风险 | 否 | DinD/privileged，禁止 |
| 17 | 3-5min | amd64 | `http://localhost:8888/` | OWASP 活跃 | 是（需 2 GB+） | 8 服务；只适合阶段二/独立主机 |
| 18 | 20-40s | amd64 | `/` | 项目废弃 | 是 | 历史上真实暴露被入侵案例多 |
| 19 | 20-40s | amd64 | `/xvwa/` | 无维护 | 是 | `/xvwa/setup` 初始化 |
| 20 | <10s | 任意（Python） | `/` | 维护零散 | 是 | 无官方镜像；本地 build；极轻 |
| 21 | 2-3min | amd64 | `https://:8443/`（自签） | OWASP flagship，维护一般 | 是（需 2 GB+） | MariaDB + MongoDB；重 |
| 22 | 20-40s | amd64 | `/` | 免费镜像老旧，商业平台为主 | 是 | 仅作历史对照 |
| 23 | 10-30min build | amd64 VM | 无 | Rapid7 维护，但仅 VM | 否 | 4.5 GB RAM / 65 GB disk |
| 24 | 20-40s | amd64 | `/`（GET 可能 404/405，用 TCP 探活） | demo 镜像，低维护 | 是（利用受限） | 无 egress 时 JNDI 回调失败 |
| 25 | 20-40s | amd64 | `/` | Vulhub 镜像老但稳定 | 是 | OGNL RCE 不需要回连，适合隔离演示 |

### 2.3 逐项说明

**DVWA。** `vulnerables/web-dvwa` 是单容器 LAMP，端口 80，默认 `admin/password`，首次访问需点 “Create / Reset Database”。它是最省资源的经典选择，但属于社区 legacy 镜像，维护停滞。若更看重维护性，替换为 `ghcr.io/digininja/dvwa:latest` + `mariadb:10.11`，端口改为 4280，预算增加约 100 MB RAM / 300 MB disk。

**Juice Shop。** 官方推荐最低 256 MB RAM，idle 实测约 175-200 MB；当前镜像 distroless、非 root UID 65532、约 113.5 MB 压缩。默认安全模式会禁用部分 RCE/DoS 挑战，**不要设置 `SAFETY_MODE=disabled`**，否则一条内存炸弹挑战就能打爆 1.6 GB 主机。distroless 无 shell，Docker healthcheck 无法在容器内执行，必须用 gateway 外部探活。

**WebGoat。** 8080 是 WebGoat，9090 是 WebWolf，二者都需要注册账号，无默认密码。JVM 启动 30-60s，idle RSS 约 300-350 MB；容器 limit 建议 512 MB，`-Xmx384m`。H2 数据写在 `/home/webgoat/.webgoat`，只读 rootfs 时用 tmpfs 或 named volume。

**bWAPP。** 默认 `bee/bug`，内置 MySQL，PHP 5 旧栈。镜像 152.4 MB 压缩、最后更新 4+ 年，维护者已归档。它是“老而稳定”的典型，但 supply chain 风险高于 OWASP 官方镜像；必须固定 digest 并内部留存。

**Mutillidae。** `webpwnized/mutillidae` 维护良好（2.12.8，2026-09 重建），但 compose 带 MySQL、LDAP、phpMyAdmin/phpLDAPadmin，端口 80/81/82/389，资源与攻击面都偏大。适合作为阶段二应用，不适合 700 MB 常驻。

**sqli-labs / xss-labs / upload-labs。** 三者都是轻量 PHP 靶场，适合常驻。sqli-labs 与 bWAPP 都内置 MySQL，注意 writable volume；xss-labs 与 upload-labs 无 DB，最容易做到 read-only + tmpfs。xss-labs 没有单一官方镜像，`hominsu/xss-labs` 是多架构第三方镜像，建议同时保留“源码 + `php:8.2-apache` 自建”的备选。

**Vulhub / Vulfocus。** Vulhub 是约 332 个 per-CVE compose 环境的集合，不是单一镜像；只能按需挑单个环境（例如 `vulhub/struts2:2.3.30`）。Vulfocus 是平台，必须挂 Docker socket 并由 Web 创建容器，**明确禁止**部署在蜜罐主机。

**NodeGoat / RailsGoat。** NodeGoat 需要 MongoDB；RailsGoat 需要 DB 初始化、镜像约 509 MB 压缩、仅 amd64。两者都适合“有 2 GB 以上空闲内存时再开”的阶段二。

**WrongSecrets。** 选 `latest-no-vault` 变体，避免 Vault 依赖；8080 主应用，8090 是 Challenge 60 所需 MCP server。K8s manifest 请求 1 Gi 是保守值，idle 约 300 MB；JVM，只适合 P2 按需。

**Kubernetes Goat / CI/CD Goat。** 两者都不是“普通 Docker 应用”。Kubernetes Goat 需要真实 API server、scheduler、kubelet、CNI，且包含 privileged pod、hostPath、containerd socket；CI/CD Goat 需要 DinD/privileged 和 9 个服务。它们只能放在独立的一次性集群/主机，不能进本蜜罐。

**crAPI / Security Shepherd。** 功能价值高，但都是 2 GB 级。crAPI 的 compose 默认只绑定 `127.0.0.1:8888`，单服务 memory limit 合计约 1.4 GB；Security Shepherd 还要 MariaDB + MongoDB。若未来升级到 2 GB 或独立 lab 主机，可作为阶段二优先项。

**Hackazon / XVWA / PentesterLab。** 都已完成历史使命。Hackazon 的废弃镜像和真实暴露被入侵案例值得作为风险教材，但不建议再引入。

**log4j。** `ghcr.io/christophetd/log4shell-vulnerable-app` 是简单 Spring Boot demo，端口 8080。关键限制：JNDI 利用要求目标容器主动连接攻击者的 LDAP/HTTP 服务；在 no-egress 网络中这条链走不通。可以保留用于“检测请求头中的 `${jndi:...}`”和日志分析，但不要指望完整 RCE 演示。若必须演示，需在 lab 内部另起一个受控 LDAP listener，并只允许该容器访问它。

**Struts2 S2-045（CVE-2017-5638）。** `vulhub/struts2:2.3.30`，8080，OGNL RCE 通过 `Content-Type` 直接触发，不需要回连，因此在 no-egress 下仍可完整演示，是 Java 漏洞场景的最佳选择。该环境对应 CVE-2017-5638，Vulhub 的 `struts2/s2-045` 与 `struts2/s2-046` 均可复现。

**DSVW。** 单文件 Python，端口 65412，无官方预构建镜像；从 `stamparm/DSVW` 固定 commit 本地 build，Dockerfile 以非 root 用户运行。它是预算内的“填充项”，让 P0/P1/P2 都有一个始终可用的极轻目标。

---

## 3. 隔离与网络设计

### 3.1 威胁模型

| 资产 | 威胁 | 控制 |
|---|---|---|
| 公网入口 / hp-core | 扫描、 exploit、DDoS | 既有 nftables + hp-core 限速；lab 不直接绑定公网端口 |
| hp-core 的 Docker socket | 容器逃逸后控制 Docker | lab/gateway 绝不挂 socket；hp-core 自身最小权限；考虑 socket proxy |
| hp-real 服务（Gitea/Grafana/Prometheus） | lab 横向移动 | lab 与 hp-real 不同 subnet；DOCKER-USER 阻断 |
| 云元数据 / 内网 | SSRF、凭据窃取 | 阻断 169.254.169.254 与 RFC1918；无实例角色 |
| 宿主机内核 | 容器逃逸 | 补丁、seccomp、cap_drop、no-new-privileges、只读 rootfs、userns 可选 |
| 日志/证据链 | 凭据与 payload 泄漏 | 加密、访问控制、保留期、脱敏 |

核心原则：**lab 是“故意可被攻陷”的区域，不是可信区域**。设计目标不是阻止应用被 RCE，而是让 RCE 之后拿不到 Docker、拿不到内网、拿不到真实数据、拿不到宿主机文件。

### 3.2 拓扑

```text
Internet
   |
   | 只开放蜜罐既有端口（80/443/以及 hp-core 接管的全部端口）
   v
nftables（1-65535 REDIRECT -> 127.0.0.1:10101）
   |
   v
hp-core（host network，512 MB limit）
   |  lab_app_ports: 3000/8080/8081/... -> 127.0.0.1:1908x
   |  PROXY v1（保留原始 src/dst）
   v
hp-lab-gw（bridge，容器内监听 19080-19090；host 仅绑定 127.0.0.1:19080-19090）
   |  静态 allowlist，无动态 upstream，无 CONNECT
   +-- hp-lab-dvwa  (internal, dvwa.lab:80)
   +-- hp-lab-juice (internal, juice.lab:3000)
   +-- hp-lab-goat  (internal, webgoat.lab:8080)
   +-- ... 每个应用一个 internal network
```

关键点：

- 外部看到的仍然是 hp-core 的既有全端口行为；lab 只是 hp-core 的一个“真实后端”。
- lab 应用 **没有任何 `ports:`**，Docker 不为它们创建 host publish 规则。
- 只有 gateway 发布 `127.0.0.1:19080-19090`，且该端口只被 host 上的 hp-core 使用。
- gateway 不挂 Docker socket，不挂 host root，不 privileged，`cap_drop ALL`。
- hp-core 已有 `/var/run/docker.sock:rw`，这是平台既有高风险点；lab 的任何容器都不能再加 socket。

### 3.3 网络分段

- 新建 `hp-lab` 地址空间 `172.31.251.0/24`，与现有 `hp-real` 的 `172.31.250.0/24` 分离。
- 每个应用一个 internal bridge，例如：
  - `hp-lab-dvwa` `172.31.251.0/28`
  - `hp-lab-juice` `172.31.251.16/28`
  - `hp-lab-goat` `172.31.251.32/28`
  - `hp-lab-sqli` `172.31.251.48/28`
  - `hp-lab-xss` `172.31.251.64/28`
  - `hp-lab-upload` `172.31.251.80/28`
  - `hp-lab-bwapp` `172.31.251.96/28`
  - `hp-lab-struts` `172.31.251.112/28`
  - `hp-lab-wrongsecrets` `172.31.251.128/28`
  - `hp-lab-dsvw` `172.31.251.144/28`
- 每个网络 `internal: true`，没有默认网关；容器之间默认不能跨网段。
- gateway 加入所有 10 个网络；它是唯一的跨网络成员。
- 每个应用配置 alias：`dvwa.lab`、`juice.lab`、`webgoat.lab`、`sqli.lab`、`xss.lab`、`upload.lab`、`bwapp.lab`、`struts.lab`、`wrongsecrets.lab`、`dsvw.lab`。
- 应用之间不共享 alias，也不加入同一个网络；一个应用被 RCE 后无法直接访问另一个应用。
- `enable_ipv6: false`，避免 IPv6 绕过。
- 每个服务设置 `dns: [127.0.0.1]`，让外部 DNS 查询失败；Docker 内建 DNS 仍可解析同网络的 service/alias。部署时用 `getent hosts example.com` 和 `getent hosts dvwa.lab` 分别验证“外网失败、内网成功”。

注意：`internal: true` 只保证没有路由，不保证 DNS 查询不发出。不同 Docker 版本对 internal network 的外部 DNS 转发行为不完全一致，因此需要 `dns: 127.0.0.1` + DOCKER-USER 53 端口阻断双保险。

### 3.4 hp-core 路由集成（关键）

#### 为什么不直接发布端口

现有 `dedicated_app_ports` 的语义是“nftables 排除，Docker 原生发布，来源 IP 保留”。这对 49/1433/1521 是合理的，因为它们是专用协议后端。但对 lab：

- 会绕过 hp-core 的会话、事件、凭据、协议识别和 PCAP；
- Docker publish 默认写 `0.0.0.0`，直接暴露在公网；
- 端口冲突（Grafana 已占用 `127.0.0.1:3000`）；
- 无法按 profile 动态启停；
- 攻击者可以直接访问 Docker 发布端口，绕过蜜罐的速率限制。

因此 lab 端口必须保持在 nftables REDIRECT 范围内。

#### 建议的新配置

在 `config/settings.json` 增加 `lab_app_ports`（不要复用 `dedicated_app_ports`）：

```json
{
  "lab_app_ports": {
    "3000":  {"app": "juice",        "gw": 19080, "profile": "modern"},
    "8080":  {"app": "webgoat",      "gw": 19081, "profile": "modern"},
    "9090":  {"app": "webgoat",      "gw": 19082, "profile": "modern"},
    "8081":  {"app": "dvwa",         "gw": 19083, "profile": "core"},
    "8082":  {"app": "sqli",         "gw": 19084, "profile": "core"},
    "8083":  {"app": "xss",          "gw": 19085, "profile": "core"},
    "8084":  {"app": "upload",       "gw": 19086, "profile": "core"},
    "8085":  {"app": "bwapp",        "gw": 19087, "profile": "core"},
    "8086":  {"app": "struts",       "gw": 19088, "profile": "java"},
    "8087":  {"app": "wrongsecrets", "gw": 19089, "profile": "java"},
    "65412": {"app": "dsvw",         "gw": 19090, "profile": "always"}
  }
}
```

dispatcher 的处理顺序：

1. 连接进入 hp-core，读取 `SO_ORIGINAL_DST` 得到外部目标端口。
2. 若端口在 `lab_app_ports` 且对应 profile 处于 active：
   - 连接 `127.0.0.1:<gw>`；
   - 发送 PROXY v1 头：`PROXY TCP4 <src> <dst> <sport> <dport>\r\n`；
   - 双向 splice，记录 `LAB_ROUTE` 事件（app、profile、src、dst、时长、字节数）。
3. 若 gateway 连接失败或对应 profile 未 active：
   - 回退到原有模拟器，保持蜜罐行为连续；
   - 记录 `LAB_FALLBACK` 事件，避免攻击者看出“后端未启动”。
4. 不对 lab 流量做 TLS 终止以外的协议改写；lab 应用全部是 HTTP，TLS 由 hp-core 既有逻辑处理。

必须确认 hp-net 的 REDIRECT 规则只匹配外部入口（例如 `iifname "eth0"`），不会把 hp-core 发往 `127.0.0.1:1908x` 的回环连接再次重定向；验收时检查无环路、无自连接、无端口递归。

#### 端口映射表

| 外部端口（hp-core 接管） | profile | gateway 监听 | upstream |
|---|---|---|---|
| 3000 | P1 modern | 127.0.0.1:19080 | `juice.lab:3000` |
| 8080 | P1 modern | 127.0.0.1:19081 | `webgoat.lab:8080` |
| 9090 | P1 modern | 127.0.0.1:19082 | `webgoat.lab:9090` |
| 8081 | P0 core | 127.0.0.1:19083 | `dvwa.lab:80` |
| 8082 | P0 core | 127.0.0.1:19084 | `sqli.lab:80` |
| 8083 | P0 core | 127.0.0.1:19085 | `xss.lab:80` |
| 8084 | P0 core | 127.0.0.1:19086 | `upload.lab:80` |
| 8085 | P0 core | 127.0.0.1:19087 | `bwapp.lab:80` |
| 8086 | P2 java | 127.0.0.1:19088 | `struts.lab:8080` |
| 8087 | P2 java | 127.0.0.1:19089 | `wrongsecrets.lab:8080` |
| 65412 | always | 127.0.0.1:19090 | `dsvw.lab:65412` |

注意：`3000` 已被现有 Grafana 用于 `127.0.0.1:3000:3000`。因为 hp-core 用 nftables REDIRECT 而不是逐端口 bind，所以外部 3000 不与 Grafana 冲突；但 gateway 绝不能发布 3000，只能发布 19080。

### 3.5 容器加固基线

所有 lab 容器（含 gateway）：

| 控制 | 值 | 说明 |
|---|---|---|
| `privileged` | false | 绝不使用 |
| `network_mode` | 自定义 internal bridge | 不用 host/default |
| `ports` | 无（gateway 仅 127.0.0.1） | 应用零发布 |
| `cap_drop` | `ALL` | 基线 |
| `cap_add` | 最小实测集 | PHP/LAMP 见下表；Java/Node 通常不需要 |
| `security_opt` | `no-new-privileges:true` | 阻止 setuid 提权 |
| `seccomp` | Docker default | 不设 `unconfined` |
| `apparmor` | `docker-default`（如宿主机启用） | 不关闭 |
| `read_only` | 尽量 true | 写路径用 tmpfs/volume |
| `tmpfs` | `/tmp`、`/run` 等 | `rw,noexec,nosuid,nodev,size=...` |
| `pids_limit` | 128-256 | 防 fork bomb |
| `mem_limit` | 128-512 MB | 按应用 |
| `memswap_limit` | 等于 mem_limit | 防 swap 抖动 |
| `cpus` | 0.25-0.75 | 2 vCPU 上最多 2 个重应用 |
| `ulimits.nofile` | 1024 | 足够 HTTP |
| `init` | true | 回收僵尸进程 |
| `restart` | P0 `unless-stopped`；P1/P2 `no` | 重应用由 labctl 管理 |
| `logging` | json-file 10m x 2 | hp.real 用 `docker logs` 读取 |
| `labels` | `hp.lab=1`、`hp.lab.app`、`hp.lab.profile`、`hp.origin=LAB` | 采集与路由 |
| `user` | 镜像默认 | 不强行改 UID，除非已验证 |
| host mounts | 无 | 最多只读配置文件 |
| devices / sysctls | 无 | 不用 `--device`、不写内核参数 |

#### 能力矩阵

| 应用 | cap_add | 理由 |
|---|---|---|
| DVWA / bWAPP / sqli-labs | `NET_BIND_SERVICE, CHOWN, SETUID, SETGID, DAC_OVERRIDE` | Apache 绑 80；entrypoint 初始化 MySQL 目录 |
| xss-labs / upload-labs | `NET_BIND_SERVICE` | Apache 绑 80；无 DB |
| Juice Shop | 无 | UID 65532，3000 端口 |
| WebGoat / WrongSecrets / Struts2 | 无 | 非 root 或 8080 高端口 |
| DSVW | 无 | 非 root，65412 |
| gateway | 无 | 高端口，静态配置 |

原则：`cap_drop: ALL` 是基线；如果某个 LAMP 镜像的 entrypoint 在 drop 后无法启动，优先 **重建镜像让其以非 root 运行在 8080**，而不是把一整套 capability 加回来。PHP/LAMP 的最小集必须逐镜像实测，表中是常见起点，不是永久授权。

#### 只读 rootfs 矩阵

| 应用 | read_only | 需要 tmpfs/volume 的路径 |
|---|---|---|
| DVWA | 可（推荐） | `/tmp`、`/run`（`/var/run` 通常为其 symlink）、`/var/lib/php/sessions`、`/var/www/html/hackable/uploads`、`/var/lib/mysql` |
| bWAPP | 可（推荐） | 同上，另加 bWAPP 上传目录 |
| sqli-labs | 可（推荐） | `/tmp`、`/run`、`/var/lib/php/sessions`、`/var/lib/mysql` |
| xss-labs | 是 | `/tmp`、`/run`、`/var/lib/php/sessions` |
| upload-labs | 是 | `/tmp`、`/run`、`/var/lib/php/sessions`、`/upload`（tmpfs，重启即清空） |
| Juice Shop | 是 | `/tmp`、`/juice-shop/data`（SQLite，tmpfs 或 volume） |
| WebGoat | 是 | `/tmp`、`/home/webgoat/.webgoat` |
| WrongSecrets | 是 | `/tmp`、应用工作目录（如需要） |
| Struts2 | 是 | `/tmp`、`/usr/local/tomcat/logs`、`/usr/local/tomcat/temp` |
| DSVW | 是 | `/tmp`（如需要） |
| gateway | 是 | `/tmp`（如需要） |

上线方法：先以 `read_only: false` 启动，`docker diff <container>` 观察写入路径，再逐项改为 tmpfs/volume，最后切 `read_only: true`。不要为了只读而把 host 目录 bind 进去。

#### 明确禁止

- `/var/run/docker.sock`、`/run/containerd/containerd.sock`、任何容器运行时 socket。
- `privileged: true`、`cap_add: SYS_ADMIN`、`--device`、`--pid=host`、`--ipc=host`、`--uts=host`。
- host root、`/etc`、`/root`、`/var/lib/docker` 的 bind mount。
- `network_mode: host`（hp-core 自身除外，属既有架构）。
- 内核模块、eBPF、`sysctl` 写入（除经批准的网络命名空间参数）。
- 在容器内运行 Docker、Podman、containerd。

### 3.6 Compose 骨架

以下为单应用示例，其他应用复用同一 anchor，仅改 image/network/limits/healthcheck。

```yaml
name: hp-lab

x-lab-common: &lab-common
  restart: unless-stopped
  init: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  pids_limit: 256
  memswap_limit: 256m
  cpus: 0.50
  read_only: true
  dns: [127.0.0.1]
  logging:
    driver: json-file
    options:
      max-size: "10m"
      max-file: "2"
  labels:
    hp.lab: "1"
    hp.origin: "LAB"

services:
  dvwa:
    <<: *lab-common
    image: vulnerables/web-dvwa:latest
    container_name: hp-lab-dvwa
    profiles: ["core"]
    mem_limit: 256m
    cap_add: [NET_BIND_SERVICE, CHOWN, SETUID, SETGID, DAC_OVERRIDE]
    expose: ["80"]
    networks:
      lab_dvwa:
        aliases: [dvwa.lab]
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=32m
      - /run:rw,noexec,nosuid,nodev,size=8m
      - /var/lib/php/sessions:rw,noexec,nosuid,nodev,size=16m
      - /var/www/html/hackable/uploads:rw,noexec,nosuid,nodev,size=32m
    volumes:
      - dvwa_db:/var/lib/mysql
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1/login.php || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 60s
    labels:
      hp.lab.app: dvwa
      hp.lab.profile: core

  gateway:
    image: hp-lab-gw:1.0
    container_name: hp-lab-gw
    restart: unless-stopped
    init: true
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 128
    mem_limit: 64m
    cpus: 0.25
    ports:
      - "127.0.0.1:19080-19090:19080-19090"
      - "127.0.0.1:19099:19099"
    volumes:
      - ./routes.json:/etc/hp-lab/routes.json:ro
    networks:
      - lab_dvwa
      - lab_juice
      - lab_goat
      - lab_sqli
      - lab_xss
      - lab_upload
      - lab_bwapp
      - lab_struts
      - lab_wrongsecrets
      - lab_dsvw
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "2"
    labels:
      hp.lab: "1"
      hp.lab.app: gateway
      hp.origin: "LAB"

networks:
  lab_dvwa:
    name: hp-lab-dvwa
    internal: true
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: hp-lab-dvwa0
    ipam:
      config:
        - subnet: 172.31.251.0/28
  # lab_juice / lab_goat / ... 同理，使用 .16/28、.32/28 ...

volumes:
  dvwa_db:
```

注意：

- `expose` 只是文档化，不会发布 host port。
- `wget` 在部分镜像不存在；若 healthcheck 失败，改用 `php -r` 或 gateway 外部探活，不要为了 healthcheck 往镜像里装包。
- `dns: [127.0.0.1]` 需要实测容器名解析；如果某些镜像的 entrypoint 依赖外部 DNS，应改为“允许 Docker 内建 DNS + 防火墙阻断 53”，而不是放开外网。
- `ports` 仅出现在 gateway，且显式 `127.0.0.1:` 前缀；禁止 `0.0.0.0`。
- 少数 Docker 版本可能不允许在 `internal: true` 网络上 publish port。若遇到，给 gateway 增加一个只含 gateway 的 `hp-lab-gw` bridge（同样 `internal: true`，或非 internal 但 `com.docker.network.bridge.enable_ip_masquerade=false` 且用 DOCKER-USER 阻断出站），仍然只绑定 `127.0.0.1`；不要因此把应用端口发布到 host。

### 3.7 Gateway 设计

推荐自研一个约 300-500 行的 Go gateway（静态二进制、约 15-25 MB RSS），备选 `haproxy:2.9-alpine`（成熟、支持 PROXY v1、健康检查，但指标/日志需要额外适配）。

要求：

- **静态路由**：`routes.json` 只包含 `listen`、`upstream`、`profile`、`health_path`、`max_body`、`timeout`；启动时加载，SIGHUP 重载。绝不接受请求中的 upstream/host 覆盖。
- **请求校验**：
  - 只允许 GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH；
  - 拒绝 `CONNECT`、`TRACE`；
  - 拒绝 absolute-form URL（`GET http://...`）、`//`、反斜杠、`%2f`/`%2e` 编码穿越、NUL；
  - header 总大小限制 16 KB；body 默认 8 MB，upload-labs 路由 20 MB；
  - 去重 `Content-Length`/`Transfer-Encoding`，拒绝冲突。
- **代理行为**：
  - 固定 upstream，不做动态 DNS；
  - 设置 `X-Real-IP`、`X-Forwarded-For`（append）、`X-Forwarded-Proto`；
  - 不信任客户端传入的 `X-Forwarded-*`；
  - dial timeout 2s，response header timeout 30s，idle 60s；
  - 最大并发 200，单 IP 30；
  - 上游连接失败返回 502/503，不返回内部地址。
- **健康检查**：每 15s GET `health_path`，3 次失败标记 unhealthy；unhealthy 时 gateway 返回 503，但不自动重启容器（避免 crash loop）。
- **指标**（`/metrics`，仅 127.0.0.1 或 hp-core 抓取）：
  - `hp_lab_up{app}`
  - `hp_lab_http_requests_total{app,method,status}`
  - `hp_lab_http_latency_seconds{app}`
  - `hp_lab_active_connections{app}`
  - `hp_lab_blocked_total{reason}`
- **日志**：JSON line 到 stdout：
  `{"ts":...,"app":"dvwa","profile":"core","client_ip":"...","method":"GET","path":"/login.php","status":200,"bytes":...,"duration_ms":...,"ua":"...","blocked":""}`
  由 hp-core 的 lab collector 读取 `docker logs hp-lab-gw`，写入统一事件链。
- **安全**：read-only rootfs、cap_drop ALL、no-new-privileges、非 root UID、无 Docker socket、无 host mount。

### 3.8 防火墙与 egress

即使 `internal: true` 已经阻断默认路由，仍加第二层：

```bash
# 对每个 lab bridge 执行；示例为 hp-lab-dvwa0
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 169.254.169.254 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 172.31.250.0/24 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 172.17.0.0/16 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 10.0.0.0/8 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 172.16.0.0/12 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -d 192.168.0.0/16 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -p udp --dport 53 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 -p tcp --dport 53 -j DROP
iptables -I DOCKER-USER -i hp-lab-dvwa0 ! -d 172.31.251.0/28 -j DROP
```

说明：

- `DOCKER-USER` 在 Docker 自己的转发规则之前，适合做容器出站策略。
- `-i <bridge>` 只匹配容器发出的包；返回包走 `-o`，不会被误杀。
- 最后一条 `! -d <同网段> -j DROP` 是兜底；同网段内允许 app 与 gateway/sidecar 通信。
- 必须对每个 lab bridge 重复；规则在 Docker 重启后会丢失，用 systemd unit（`After=docker.service`）持久化。
- 同时阻断 IPv6：`enable_ipv6: false`，并在 `ip6tables DOCKER-USER` 加对应 drop。
- 不要依赖 UFW：Docker publish 会绕过 UFW；本设计虽然应用零发布，但 gateway 的 127.0.0.1 发布仍应只走 loopback。
- 阻断 169.254.169.254 和所有 RFC1918，防止 SSRF 打云元数据或内网。
- 在宿主机上记录被 drop 的包（nftables log 或 iptables LOG），作为 `LabEgressAttempt` 告警来源。

### 3.9 镜像供应链与生命周期

- 只从 Docker Hub 官方 namespace、GHCR OWASP、项目 GitHub Container Registry 拉取。
- 对第三方镜像（`acgpiano/sqli-labs`、`hominsu/xss-labs`、`raesene/bwapp`、`rbrayner/nodegoat`、`mdeous/docker-hackazon`、`tuxotron/xvwa`）先 `docker save` + Trivy/Grype 扫描 + 人工检查 Dockerfile/entrypoint，再放入内部 registry。
- 固定 digest：`image@sha256:...`；`latest` 只用于首次调研。
- 不在容器内 `apt/yum/npm install`；所有依赖在构建阶段固化。
- 不允许应用自动更新（Watchtower 等）；更新走“拉取新 digest -> 测试 -> 切换 profile”。
- 镜像保留策略：至少保留当前和上一个 digest，便于回滚。
- 由于应用“故意有漏洞”，Trivy 的高危结果不作为阻断条件；但要区分“预期漏洞”和“意外后门/挖矿/反弹 shell”。对第三方镜像重点看 entrypoint、启动脚本、`/etc` 中的定时任务。

---

## 4. 资源预算与启动策略

### 4.1 预算

#### Lab 镜像与运行数据

| 项目 | 估算 |
|---|---|
| 10 个应用镜像（未压缩） | 4.0 GB |
| MySQL/SQLite volume + writable layer | 300 MB |
| 日志（json-file 10m x 2，约 15 个容器） | 150 MB |
| gateway / build cache / 临时层 | 100 MB |
| **Lab 合计** | **约 4.55 GB** |

现有 hp-real 镜像/volume（Gitea、Grafana、Prometheus、Alertmanager、node-exporter、blackbox、PG exporter、三个后端）约 2.5-3.5 GB；OS + Docker 约 3-4 GB；PCAP 上限建议 2 GB。21 GB 磁盘总计约 12-14 GB，剩余 7-9 GB，满足要求但需要监控。

#### 主机 RAM（关键）

| 项目 | 乐观 idle | 保守 idle |
|---|---|---|
| OS + Docker daemon | 180 MB | 220 MB |
| hp-core（limit 512 MB） | 250 MB | 350 MB |
| hp-real 栈（Gitea/Grafana/Prometheus/Alertmanager/node-exporter/blackbox/PG exporter） | 350 MB | 450 MB |
| lab gateway | 32 MB | 48 MB |
| lab profile 峰值（P2） | 630 MB | 662 MB |
| **合计** | **1442 MB** | **1730 MB** |

保守情况会超过 1.6 GB。采取以下任一措施：

1. **推荐：升级到 2 GB ECS**（最直接，保留全部功能和余量）。
2. P1/P2 运行时临时 `docker stop hp-grafana`，释放约 100-150 MB；降低 Prometheus 抓取频率/保留期。
3. 增加 1 GB swap 作为 OOM 缓冲（`vm.swappiness=10`），但不能依赖 swap 跑 JVM。
4. 降级 lab：只保留 P0（562 MB），放弃 P1/P2 常驻，按需启动单个重应用并先停 bWAPP/sqli。

无论哪种方案，都必须设置 `mem_limit` 和 `memswap_limit`，并配置 OOM 告警；不要让 lab 容器把 hp-core 挤掉。

### 4.2 分档启动

| Profile | 应用 | RAM（含 gateway） | Disk（含 gateway） | 策略 |
|---|---|---|---|---|
| P0 core | DVWA、bWAPP、sqli-labs、xss-labs、upload-labs、DSVW | 562 MB | 约 2.1 GB | 常驻；开机启动 |
| P1 modern | Juice Shop、WebGoat、xss-labs、DSVW | 652 MB | 约 1.35 GB | 按需；TTL 30-60 min |
| P2 java | Struts2、WrongSecrets、DSVW | 662 MB | 约 0.98 GB | 按需；TTL 30-60 min |

说明：

- P0 的 530 MB 是应用估算；gateway 32 MB；总计 562 MB，留约 138 MB 余量。
- P1/P2 不叠加 P0；切换时先停旧 profile，再启新 profile。
- 任何时刻最多 6 个应用；Java 重应用最多 1 个。
- 若主机 free 小于 700 MB，P1/P2 拒绝启动，并在控制台显示原因。

### 4.3 labctl 与 watchdog

```bash
#!/usr/bin/env bash
# /opt/honeypot/lab/labctl
set -euo pipefail
cd /opt/honeypot/lab

exec 9>/run/hp-lab.lock
flock -n 9 || { echo "another lab profile operation is running" >&2; exit 1; }

PROFILE="${1:-core}"

case "$PROFILE" in
  core|modern|java)
    # 停掉所有 lab 应用，但保留容器和 volume，切换更快
    docker compose --profile core --profile modern --profile java stop
    docker compose --profile "$PROFILE" up -d --wait --wait-timeout 240
    ;;
  stop)
    docker compose --profile core --profile modern --profile java stop
    ;;
  *)
    echo "usage: labctl core|modern|java|stop" >&2
    exit 2
    ;;
esac
```

- `--wait` 只等待有 healthcheck 的服务；对 distroless Juice Shop 依赖 gateway readiness。
- 切换使用 `stop` 而不是 `down`，保留容器和 DB volume；需要“重置靶场”时显式 `labctl reset`（`down -v` 后重建）。
- 开机只启动 P0：systemd `hp-lab.service` 执行 `labctl core`；P1/P2 不自动启动。
- watchdog timer 每 5 分钟检查 gateway 的 `last_request_ts`：
  - P1/P2 连续 30-60 分钟无请求 -> `labctl core`；
  - P0 不自动停；
  - 若 `docker inspect` 显示 `OOMKilled=true` 或 RestartCount 快速上升 -> 标记 unhealthy，停止该应用，发告警，不自动循环重启。
- 用 `flock` 防止控制台按钮和 timer 并发切换。

### 4.4 启动/停止顺序

1. gateway 先启动（无 upstream 也可用），加载静态路由。
2. DB sidecar（如有）先启动，healthcheck 通过。
3. 应用启动，healthcheck 通过。
4. gateway 健康探测转为 up，hp-core 对应 `lab_app_ports` 路由才标记 active。
5. 停止时反向：先停应用，再停 DB，最后停 gateway（或保留 gateway）。

启动时间参考：

- DSVW <10s；xss/upload 10-20s；DVWA/bWAPP/sqli 20-40s；Juice 20-40s；WebGoat/Struts/WrongSecrets 30-60s；RailsGoat 60-120s；crAPI/Security Shepherd 2-5min；CI/CD Goat 3-5min。

### 4.5 低内存降级方案

如果必须坚持 1.6 GB 且不升级：

- 只常驻 P0，且从 P0 去掉 bWAPP（与 DVWA 功能重叠），P0 降至约 432 MB。
- P1/P2 一次只开一个应用，不开整个 profile；例如只开 WebGoat，停掉 sqli/bWAPP。
- 关闭 Grafana（保留 Prometheus + Alertmanager + node-exporter），或把 Grafana 移到远程。
- 把 Prometheus retention 从 7d 降到 3d，scrape interval 从 15s 放宽到 30s。
- 加 1 GB swap，仅作为 OOM 缓冲。
- 任何情况下都不要同时跑 WebGoat + Juice Shop + Struts。

---

## 5. 监控

### 5.1 复用现有监控栈

现有 hp2 已有：

- Prometheus `127.0.0.1:9090`，11 个抓取目标；
- Alertmanager `127.0.0.1:9093`；
- node-exporter `127.0.0.1:9100`；
- blackbox-exporter `127.0.0.1:9115`；
- hp-core metrics `0.0.0.0:9101`；
- Grafana `65533`。

lab 不新建 Prometheus/Grafana，只增加：

- gateway 的 `/metrics`（127.0.0.1:19099，单独 publish 到 loopback）；
- hp-core 内置 lab probe，抓取 gateway health 和 `/metrics`，在 9101 暴露 `hp_lab_*`；
- Prometheus 现有 job 已经抓 hp-core 9101，无需把 Prometheus 接入 `hp-lab` internal network；
- Alertmanager 增加 lab 规则；
- Grafana 增加 lab dashboard。

**为什么不让 Prometheus 直接抓 gateway：** gateway 只发布 `127.0.0.1:19099`，hp-real 网络内的 Prometheus/blackbox 容器无法访问 host loopback；把监控容器加入 `hp-lab` 又会扩大攻击面。由 host-network 的 hp-core 代理探测最干净。

**cAdvisor：** 不推荐。它通常需要 privileged 或 Docker socket，额外 50-90 MB；现有 node-exporter + hp-core `docker stats` 已覆盖主机和容器 CPU/内存。若组织强制要求 cAdvisor，放在独立监控主机，不要放在蜜罐 ECS。

### 5.2 健康检查

| 应用 | 容器内 healthcheck | gateway 外部 probe | 期望 |
|---|---|---|---|
| DVWA | `wget`/`php -r` GET `/login.php` | GET `/login.php` | 200，body 含 `Damn Vulnerable` |
| bWAPP | GET `/bWAPP/login.php` | 同左，回退 `/` | 200，body 含 `bWAPP` |
| sqli-labs | GET `/` | GET `/` | 200 |
| xss-labs | GET `/` | GET `/` | 200 |
| upload-labs | GET `/` | GET `/` | 200 |
| DSVW | GET `/` | GET `/` | 200 |
| Juice Shop | distroless，无容器内 healthcheck | GET `/rest/admin/application-version` | 200 JSON，含 version |
| WebGoat | 可选 | GET `/WebGoat/login` | 200 |
| WebWolf | 可选 | GET `/WebWolf/login` | 200 |
| Struts2 | 可选 | GET `/` | 200，body 含 upload 表单 |
| WrongSecrets | 可选 | GET `/` | 200 |

参数：`interval=30s`、`timeout=5s`、`retries=3`、`start_period=60-120s`。对 302 登录跳转，blackbox/probe 使用 `2xx/3xx` 或显式 `follow_redirects=false` 并接受 302，不要误判为 down。

### 5.3 指标

gateway 暴露，hp-core 聚合：

- `hp_lab_up{app}`：1/0
- `hp_lab_http_requests_total{app,method,status}`
- `hp_lab_http_latency_seconds{app}`（histogram）
- `hp_lab_active_connections{app}`
- `hp_lab_blocked_total{reason}`
- `hp_lab_route_active{app,profile}`：1/0
- `hp_lab_last_request_timestamp{app}`：用于 TTL watchdog
- `hp_lab_container_memory_bytes{app}`、`hp_lab_container_cpu_percent{app}`：从现有 `docker stats` 派生
- `hp_lab_container_oom_killed{app}`、`hp_lab_container_restarts_total{app}`：从 `docker inspect`/`docker events` 派生

现有 `hp_container_memory_bytes{name=...}` 会自动包含 lab 容器；新增 `app` label 便于 dashboard。

### 5.4 日志与事件链

- gateway 的 JSON stdout 是 **权威 HTTP 访问日志**：包含真实 client IP（来自 PROXY v1）、app、method、path、status、bytes、latency、UA、blocked reason。
- 新增 `hp/lab.py` collector（或扩展 `hp/real.py` 的 `CONTAINERS`）：
  - `docker logs -f hp-lab-gw`；
  - 解析 JSON，写 `origin=LAB`、`type=ACCESS/PROBE/AUTH/UPLOAD`；
  - 对 `/login`、`/user/login`、`/WebGoat/login` 等 POST，交给现有 CBPI 记录用户名/密码（加密存储）；
  - 对 multipart 上传，记录 filename、content-type、size、sha256，不落原始文件；
  - 对 `${jndi:`、`Ognl`、`<script>`、`union select` 等 payload 打标签，供 analyzer 使用。
- 应用自身 stdout 由 `docker logs` 读取，归一化为 `LAB_APP_LOG`；Apache access log 与 gateway 日志去重，以 gateway 为准。
- 过滤 `172.31.251.*`（lab 内部 healthcheck/gateway 到 app）和 `172.31.250.*`（hp-real 监控），避免内部噪声进入攻击事件流。
- 日志保留 14 天（沿用现有 retention），单容器 json-file 上限 10 MB x 2；总日志目录上限 500 MB。
- 证据链沿用 JSONL hash chain + SQLite 索引；lab 事件与现有 `REAL` 事件同构，便于控制台聚合。

### 5.5 告警

| 告警 | 条件 | 动作 |
|---|---|---|
| `LabAppDown` | `hp_lab_up==0` 持续 2 min | 通知；检查容器/DB |
| `LabAppOOM` | `docker inspect OOMKilled=true` | 立即通知；停止该 app，不自动循环重启 |
| `LabRestartLoop` | 10 min 内 RestartCount 增加 >3 | 通知；`labctl stop` 该 profile |
| `LabMemHigh` | 容器内存 >90% limit 持续 5 min | 通知；考虑降档/调 limit |
| `LabPidsHigh` | pids >80% `pids_limit` | 通知；可能 fork bomb/扫描 |
| `LabDiskHigh` | 根分区 >80% 或 inode >80% | 通知；清理日志/镜像 |
| `LabGateway5xx` | 5xx >5% 持续 5 min | 通知；检查 upstream |
| `LabEgressAttempt` | DOCKER-USER drop 计数 >0 | 高优先级；可能 RCE 反弹/SSRF |
| `LabUnexpectedListener` | host 出现非 allowlist 的 lab 端口 | 高优先级；检查 compose |
| `LabProfileStuck` | P1/P2 active >4 h | 通知；watchdog 回收 |
| `LabImageDrift` | 运行 digest 与锁定值不一致 | 通知；回滚/重拉 |

Alertmanager 路由建议：`LabEgressAttempt`、`LabAppOOM`、`LabUnexpectedListener` 走即时通道；其余走聚合通道。

### 5.6 Dashboard 面板

- 每个 app 的 up/down、profile、uptime；
- 容器 memory/limit、CPU、pids、restarts、OOM；
- 请求速率、4xx/5xx、p50/p95 latency、active connections；
- top path、top UA、top source IP；
- 攻击 payload 命中（SQLi/XSS/JNDI/OGNL/upload）；
- 磁盘、日志量、镜像层占用；
- 当前 active profile / TTL 剩余时间。

---

## 6. 部署清单

### 6.1 前置检查

```bash
free -m
df -h /
docker version
docker compose version
nft list ruleset | head -100
ss -lntp | grep -E ':(3000|8080|8081|8082|8083|8084|8085|8086|8087|65412)\b' || true
docker system df
```

确认：

- 至少 700 MB free（P0 562 MB + 余量）；不足则先执行 4.5 的降级方案。
- 磁盘至少 5 GB free。
- 3000 已被 Grafana 绑定，确认 gateway 不使用 3000。
- 没有其他进程占用 19080-19090。
- ECS 实例角色为空或最小权限；IMDSv2 开启。

### 6.2 镜像获取与固定

```bash
# 逐个拉取；失败时配置镜像加速或内部 registry
docker pull vulnerables/web-dvwa:latest
docker pull raesene/bwapp:latest
docker pull acgpiano/sqli-labs:latest
docker pull hominsu/xss-labs:latest
docker pull c0ny1/upload-labs:latest
docker pull bkimminich/juice-shop:latest
docker pull webgoat/webgoat:latest
docker pull vulhub/struts2:2.3.30
docker pull jeroenwillemsen/wrongsecrets:latest-no-vault

# 架构与 digest
for img in \
  vulnerables/web-dvwa:latest \
  bkimminich/juice-shop:latest \
  webgoat/webgoat:latest \
  vulhub/struts2:2.3.30; do
  docker image inspect "$img" --format '{{.RepoTags}} {{.Architecture}} {{index .RepoDigests 0}}'
done
```

- 记录每个镜像的 `RepoDigest` 到 `images.lock`。
- 对第三方镜像执行 `trivy image --scanners vuln,secret <img>`，结果归档；不因“预期漏洞”阻断。
- 用 `docker save` 备份到内部 registry 或离线 tar，避免上游 tag 漂移/下架。

### 6.3 目录与文件

建议：

```text
/opt/honeypot/lab/
  compose.yml
  routes.json
  images.lock
  labctl
  gateway/hp-lab-gw
  dsvw/Dockerfile
/etc/systemd/system/hp-lab.service
/etc/systemd/system/hp-lab-watchdog.service
/etc/systemd/system/hp-lab-watchdog.timer
/etc/systemd/system/hp-lab-net.service
/var/lib/hp-lab/            # 可选 volume 根目录
```

- `compose.yml` 权限 0640，属主 root。
- `routes.json` 只读挂载到 gateway。
- `labctl` 0750，仅 root。
- 不把 Docker socket 挂进任何 lab 容器。

### 6.4 网络与防火墙

```bash
# 示例：创建第一个 internal network；其余按 3.3 的 /28 规划
docker network create --driver bridge --internal \
  --subnet 172.31.251.0/28 \
  --opt com.docker.network.bridge.name=hp-lab-dvwa0 \
  hp-lab-dvwa

# 验证无默认路由（容器启动后）
docker run --rm --network hp-lab-dvwa alpine ip route
```

防火墙：

- 为每个 `hp-lab-*0` bridge 写 DOCKER-USER 规则；
- 用 systemd `hp-lab-net.service` 在 Docker 之后执行；
- 规则变更后 `iptables-save`/`nft list ruleset` 归档；
- 在外部主机用 `nmap` 确认 3000/8080/8081 等端口只返回 hp-core 的响应，不出现 Docker 头或直连容器。

### 6.5 启动与初始化

```bash
cd /opt/honeypot/lab
docker compose config --quiet
docker compose --profile core up -d --wait --wait-timeout 240
docker compose --profile core ps
```

首次初始化（通过 gateway 或 host 侧 `docker exec`，仅内网）：

- DVWA：`POST /setup.php`，`create_db=Create+/+Reset+Database`；或 `docker exec` 执行安装脚本。
- sqli-labs：访问 `/`，点击 “Setup/reset Database for labs”。
- bWAPP：访问 `/bWAPP/install.php`，创建 DB。
- DSVW：无需初始化。
- Juice Shop / WebGoat / WrongSecrets / Struts2：无需手工 DB（Juice SQLite 自动迁移，WebGoat H2 自动建表）。

初始化完成后，确认默认凭据可登录，且 setup 页面不会被外部直接访问（或保留作为真实行为，但不要让未初始化状态长期存在）。

### 6.6 hp-core 集成

1. `config/settings.json` 增加 `lab_app_ports`（见 3.4），不要改 `dedicated_app_ports`。
2. `hp/dispatcher.py` 增加 lab 分支：
   - 读取 original dst port；
   - 查 `lab_app_ports` + active profile；
   - `socket.create_connection(("127.0.0.1", gw))`；
   - 发送 PROXY v1；
   - 双向 `select`/`splice`；
   - 失败回退模拟器；
   - 记录 `LAB_ROUTE` / `LAB_FALLBACK`。
3. `hp/real.py` 增加 `hp-lab-gw` 到 `CONTAINERS`，或新增 `hp/lab.py` 解析 JSON 日志；过滤 `172.31.250.*` 和 `172.31.251.*` 内部流量。
4. `hp/metrics.py` 增加 `hp_lab_*`（可从 gateway `/metrics` 解析或从 `docker inspect` 派生）。
5. 重启 hp-core，验证：
   - `curl 127.0.0.1:9101/metrics | grep hp_lab`
   - 控制台出现 `origin=LAB` 事件；
   - 外部 8081 命中 DVWA，8080 在 P1 命中 WebGoat，P1 未启动时回退模拟器。

### 6.7 监控接入

- gateway `/metrics` 监听 `127.0.0.1:19099`；
- hp-core 每 15-30s 抓取，更新 `hp_lab_*`；
- Prometheus 现有 hp-core job 自动获得新指标；
- `real-services/alerts.yml` 增加 5.5 的规则；
- Grafana 增加 lab dashboard（按 app/profile 过滤）；
- 若使用 blackbox，只对 hp-core 的 9101 或 gateway 的 TCP 端口做探活；不要试图从 hp-real 容器访问 host loopback。

### 6.8 验收测试

外部视角：

```bash
# 在另一台主机执行；确认只看到蜜罐行为
nmap -Pn -p 3000,8080,8081,8082,8083,8084,8085,8086,8087,65412 <ecs-public-ip>
curl -i http://<ecs-public-ip>:8081/login.php
curl -i http://<ecs-public-ip>:3000/
```

预期：端口开放/响应由 hp-core 决定；8081 在 P0 时返回 DVWA；3000 在 P1 时返回 Juice Shop，P1 未启动时回退模拟；任何响应都不应出现 Docker 默认 404 或容器 hostname。

容器内视角：

```bash
docker exec hp-lab-dvwa sh -c 'ip route'                 # 应无 default via
docker exec hp-lab-dvwa sh -c 'curl -m 3 https://example.com'   # 应失败
docker exec hp-lab-dvwa sh -c 'getent hosts example.com'        # 应失败
docker exec hp-lab-dvwa sh -c 'getent hosts dvwa.lab'           # 应成功
docker exec hp-lab-dvwa sh -c 'cat /proc/1/status | grep Cap'   # 应为空 cap
docker exec hp-lab-dvwa sh -c 'ls -l /var/run/docker.sock'      # 应不存在
docker exec hp-lab-dvwa sh -c 'mount' | grep -E '/opt|/root|/etc' # 应无 host mount
```

gateway 视角：

```bash
curl -i http://127.0.0.1:19083/login.php
curl -i -X CONNECT http://127.0.0.1:19083/            # 应 405/400
curl -i 'http://127.0.0.1:19083/http://example.com/'  # 应 400
curl -i -H 'X-Forwarded-Host: evil' http://127.0.0.1:19083/
```

健康/告警：

```bash
docker inspect -f '{{.State.Health.Status}} {{.State.OOMKilled}} {{.RestartCount}}' hp-lab-dvwa
docker events --filter type=container --filter event=oom
# 手动 docker stop hp-lab-dvwa，确认 2 min 内 LabAppDown；再 start
```

资源：

```bash
docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}\t{{.PIDs}}'
```

验收标准：

- 所有 selected 应用在对应 profile 下 health=healthy；
- 所有 app 无 host port（`docker port` 为空）；
- gateway 仅 127.0.0.1:19080-19090；
- 容器内无 default route、无外网 DNS、无 docker.sock、无 host mount；
- 外部只能通过 hp-core 命中；
- 日志出现 `origin=LAB`，含真实 client IP；
- 无 OOM、无 restart loop；
- P0/P1/P2 峰值 RAM 在预算内。

### 6.9 回滚与 kill switch

```bash
# 立即停止所有 lab 应用，保留容器/volume
/opt/honeypot/lab/labctl stop

# 彻底移除网络与容器（保留镜像）
cd /opt/honeypot/lab
docker compose --profile core --profile modern --profile java down

# 紧急：阻断所有 lab bridge 出站（示例）
iptables -I DOCKER-USER -i hp-lab-dvwa0 -j DROP
```

- 发生疑似容器逃逸/挖矿/反弹时：先 `labctl stop`，再抓 `docker inspect`、`docker logs`、`/var/lib/docker` 相关层、PCAP，最后重建主机。
- 不要只 `docker rm` 容器；保留现场。
- 定期（如每周）`labctl reset` 重置 DB/上传目录，避免残留 webshell。

### 6.10 部署 checklist

- [ ] 确认 ECS 规格、free RAM、free disk、实例角色/IMDSv2。
- [ ] 记录 10 个镜像的 digest/架构；第三方镜像完成扫描。
- [ ] 创建 10 个 internal network + gateway 网络；确认无默认路由。
- [ ] 写 compose.yml、routes.json、images.lock、labctl。
- [ ] gateway 编译/部署；read_only、cap_drop、非 root、无 socket。
- [ ] P0 启动；DVWA/sqli/bWAPP 初始化 DB；health 全绿。
- [ ] hp-core 增加 `lab_app_ports` 与 PROXY v1 转发；重启并验证回退逻辑。
- [ ] hp.real/lab collector 接入；事件链出现 `origin=LAB`。
- [ ] DOCKER-USER egress 规则 + IPv6 阻断 + 持久化。
- [ ] Prometheus/Alertmanager 规则、Grafana dashboard。
- [ ] P1/P2 按需启动/停止/TTL 验证。
- [ ] 外部 nmap/curl 验收；容器内 egress/能力/挂载验收。
- [ ] OOM/restart/disk/egress 告警演练。
- [ ] 文档化 kill switch、重置流程、应急联系人。
- [ ] 与云厂商 ToS/安全团队确认授权范围。

---

## 7. 风险

| ID | 风险 | 可能性 | 影响 | 缓解 | 残余 |
|---|---|---|---|---|---|
| R1 | 容器逃逸/内核 0day | 中 | 高 | 补丁、seccomp、cap_drop、no-new-privileges、只读、userns 可选、独立主机 | 中高；共享内核无法完全消除 |
| R2 | 主机 OOM，hp-core 被杀 | 高 | 高 | 分档、mem_limit、swap、告警、升级 2 GB、停 Grafana | 中 |
| R3 | no-egress 被绕过（DNS/IPv6/host gateway） | 中 | 高 | internal network、dns 127.0.0.1、DOCKER-USER、禁 IPv6、验收测试 | 低中 |
| R4 | Docker socket 被 lab 获取 | 低 | 极高 | lab/gateway 绝不挂 socket；Vulfocus 禁用；hp-core socket 最小权限 | 中（hp-core 既有） |
| R5 | 未维护镜像含后门/挖矿 | 中 | 高 | 固定 digest、内部 registry、Trivy/人工审计、只用官方源 | 中 |
| R6 | 法律/授权问题 | 低 | 高 | 仅授权环境、无真实数据、无 egress、遵守 ToS | 低 |
| R7 | 日志泄漏凭据/payload | 中 | 中 | CBPI 加密、访问控制、保留期、脱敏 | 低 |
| R8 | 应用 DoS（内存炸弹/上传） | 高 | 中 | Juice 安全模式、rate limit、mem/pids/body 限制 | 中 |
| R9 | 磁盘被日志/PCAP 填满 | 中 | 高 | 日志轮转、PCAP 上限、80% 告警、prune | 低 |
| R10 | 端口冲突/误发布 | 低 | 高 | 应用零 ports、gateway 仅 127.0.0.1、`ss` 验收 | 低 |
| R11 | 供应链 tag 漂移 | 中 | 中 | digest 固定、images.lock、内部 registry | 低 |
| R12 | 攻击者把 lab 当跳板攻击第三方 | 低 | 极高 | no-egress、DOCKER-USER、出站告警、kill switch | 低 |

### 7.1 法律与安全声明

这些应用是 **intentionally vulnerable**，包含 RCE、SQLi、文件上传、SSRF、反序列化等真实漏洞。部署和使用必须满足：

1. **仅限授权环境**：只在你拥有或获得书面授权的 ECS/网络上运行；遵守云厂商 ToS 和当地法律。
2. **不得直接暴露到互联网**：唯一入口是蜜罐 hp-core 的受控路由；lab 应用不得有 `0.0.0.0` 发布端口，不得有独立公网 IP，不得绕过 nftables。
3. **不得有 egress**：所有 lab 容器必须无默认路由、无外网 DNS、无代理；防止被用作 DDoS、扫描、挖矿或攻击第三方的跳板。
4. **不得包含真实数据**：DB 只使用 seed/合成数据；不得挂载生产配置、SSH key、云凭据、用户数据；不得使用真实密码。
5. **不得挂载 Docker socket / host root / 设备**；不得 privileged；不得加载内核模块。
6. **假设一定会被攻陷**：RCE 是预期行为；按“已被攻陷”设计监控、隔离、重置和取证。
7. **日志与隐私**：攻击日志可能包含凭据、payload、IP；加密存储、限制访问、按保留期删除，遵守隐私法规。
8. **速率与滥用**：对公网入口限速；发现异常出站、挖矿、扫描第三方时立即 kill switch 并保留证据。
9. **合规审查**：在生产 VPC、等保/ISO 27001 环境中部署前，需安全团队和法务确认；靶场不得与生产网段路由互通。
10. **不得用于攻击第三方**：即使通过 lab 获得了 shell，也不得利用该 shell 向外发起任何连接；no-egress 是技术控制，不是授权。

---

## 8. 主要来源

- DVWA Docker Hub: https://hub.docker.com/r/vulnerables/web-dvwa
- DVWA 官方 README: https://github.com/digininja/DVWA/blob/master/README.md
- OWASP Juice Shop Docker Hub: https://hub.docker.com/r/bkimminich/juice-shop
- Juice Shop running guide: https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html
- OWASP WebGoat: https://github.com/WebGoat/WebGoat
- bWAPP Docker Hub: https://hub.docker.com/r/raesene/bwapp
- Mutillidae Docker: https://github.com/webpwnized/mutillidae-docker
- sqli-labs: https://github.com/Audi-1/sqli-labs
- xss-labs: https://github.com/do0dl3/xss-labs
- upload-labs: https://github.com/c0ny1/upload-labs
- Vulhub: https://github.com/vulhub/vulhub
- Vulfocus: https://hub.docker.com/r/vulfocus/vulfocus
- OWASP NodeGoat: https://github.com/OWASP/NodeGoat
- OWASP RailsGoat: https://github.com/OWASP/railsgoat
- OWASP WrongSecrets: https://github.com/OWASP/wrongsecrets
- Kubernetes Goat: https://github.com/madhuakula/kubernetes-goat
- CI/CD Goat: https://github.com/cider-security-research/cicd-goat
- OWASP crAPI: https://github.com/OWASP/crAPI
- OWASP Security Shepherd: https://github.com/OWASP/SecurityShepherd
- DSVW: https://github.com/stamparm/DSVW
- Struts2 S2-045: https://github.com/vulhub/vulhub/tree/master/struts2/s2-045
- Log4Shell demo: https://github.com/christophetd/log4shell-vulnerable-app
- Docker iptables/firewall: https://docs.docker.com/engine/network/firewall-iptables/
- Docker security: https://docs.docker.com/engine/security/

---

### 附：最终建议

在 1.6 GB 主机上，**P0 常驻 + P1/P2 按需** 是唯一现实的方案。若安全团队希望保留完整的 10 应用并发能力，应把 ECS 升级到 2-4 GB，或把 lab 拆到独立主机；否则请接受“同时最多 6 个应用、Java 应用一次一个”的运行约束。最重要的三个不变量是：**应用零发布端口、lab 无 egress、lab 无 Docker socket**。只要守住这三条，即使某个靶场被 RCE，攻击者也只能停留在单个一次性容器内。
