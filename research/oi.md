# 信息学竞赛（OI）生态高保真蜜罐研究报告

- 版本：2026-12-13
- 范围：在线评测平台、评测机/沙箱、赛制与榜单工具、中文 OI 站点、管理面板/API 与部署镜像
- 目标系统：`hp2` 全端口 asyncio 蜜罐；真实管理服务固定 65530–65533；除 49/1433/1521 三个高保真后端与上述真实端口外，其余 TCP/UDP 端口均由蜜罐仿真
- 工作方式：仅本地研究与写作；未连接、扫描、登录或部署任何目标服务

> 证据说明：本报告优先采用官方 GitHub 仓库、官方文档、Docker 官方镜像说明和 ICPC CCS 规范。研究环境的 WebFetch 域名安全校验被拦截，WebSearch 共享额度在完成主要检索后耗尽，因此部分细节来自公开仓库 README、官方文档摘要和社区部署文件；文中用 **A/B/C** 标注证据强度。A=官方文档/仓库明确，B=官方源码结构或部署文件可确认，C=社区惯例/需在仿真前复核。所有“默认口令”只应作为合成诱饵，不应来自真实系统。

---

## 一、执行摘要与优先级

### 1.1 结论

1. **中文学校/培训机构 OI 的绝对主力是 HUSTOJ 及其大量 fork。** 典型形态是 PHP + MySQL + Apache/Nginx，原生监听 80，Docker 教程通常映射 `8080:80`；数据库名常为 `jol`；后台在 `/admin/`；判题机为 `judged`/`judge_client`。这是最值得优先仿真的 Web persona。
2. **大学/ICPC 场景由 DOMjudge 与 CMS 主导。** DOMjudge 提供标准化 REST API `/api/v4`、HTTP Basic 认证、ICPC Contest API 兼容端点；CMS 的 8888 是选手端、8889 是管理端、8890 是榜单端，容易把三个端口搞混。
3. **新一代中文 OJ 以 HydroOJ、HOJ（Hcode）、JNOJ、LibreOJ、QOJ 为代表。** Hydro 的核心判题通道是 WebSocket `/judge/conn`，不是普通 `/api`；HOJ 不是 hihoCoder 的开源版；QOJ 是 UOJ 的闭源衍生，不能部署。
4. **评测机通常不主动监听公网端口。** DMOJ 的 9999 是站点侧 bridge，DOMjudge judgehost、HUSTOJ `judged`、Hydro judge 都是主动连接站点/数据库/WebSocket。蜜罐不能只开一个“判题端口”等判题机上门，必须在站点侧仿真判题 API/心跳并捕获其 token。
5. **Judge0 与 go-judge 是“执行型 API”，交互价值最高。** Judge0 的 2358 端口、`X-Auth-Token`、`/submissions` 和状态码 1–14；go-judge 的 5050 端口、`/run`、`/file`，都是攻击者熟悉且可直接提交源代码/命令的接口。对蜜罐而言是高质量源码与工具链侦察入口。
6. **最容易被搞错的不是端口，而是 verdict 枚举和认证方式。** HUSTOJ 用数字（4=AC）；Hydro 用另一套数字（1=AC、2=WA）；DOMjudge 用 `judgement_type_id` 字符串且运行时错误叫 `RTE`；DMOJ 有 `IR`；Codeforces API 用 `OK` 而不是 `AC`；Judge0 的 3=Accepted。
7. **高价值证据按优先级为：** 判题机/服务 token → 管理员凭据 → 题面与测试数据 → 选手源代码 → 学校/队伍/邮箱/手机号 → 数据库与对象存储凭据 → 内网拓扑（SSRF/heartbeat）。
8. **仿真原则：绝不执行提交代码，绝不解析后执行 checker/validator，绝不向攻击者提供的 URL 发起回调，绝不连接真实 MySQL/Postgres/Redis/MongoDB。** 所有判题结果、榜单、测试点和用户都由确定性合成数据生成。

### 1.2 优先级（Top 8）

| 排名 | 目标 | 端口 | 建议仿真形态 | 核心理由 |
|---|---|---|---|---|
| 1 | **HUSTOJ** | 80/tcp；Docker 8080/tcp；MySQL 3306/tcp；legacy UDP 1536 | 中国学校 OI 站，PHP 页面 + `/admin/` + XML/测试数据导入 | 部署量最大，默认弱口令文化强，后台可直接上传测试数据/题面，源码与选手身份价值高 |
| 2 | **QingdaoU OnlineJudge** | 80→8000/tcp、443→1443/tcp；judge-server 8080/tcp；PG 5432、Redis 6379 内部 | Django + Vue OJ，`/api` + `/admin` + judge heartbeat | 高校常用；JWT/DRF API 清晰；`/api/judge_server_heartbeat/` 可捕获 judge token，且存在公开 SSRF 话题 |
| 3 | **HydroOJ** | 8888/tcp；Caddy 80/443；go-judge 5050；MongoDB 27017；Caddy admin 2019 | 现代中文 OJ，域/题目/记录/比赛 + `/judge/conn` WebSocket | 新一代中文 OI 社区常用；WebSocket 判题协议可直接捕获判题 token 和提交源码 |
| 4 | **DOMjudge** | 80/tcp 或 Docker 12345→80；API `/api/v4`；judgehost 出站；MariaDB 3306 | ICPC 区域赛/校赛，`/public`、`/team`、`/jury`、API | ICPC 标准实现，Basic Auth 与 Contest API 端点丰富；judgehost 注册协议是高价值 |
| 5 | **UOJ（含 QOJ 外观）** | 80/tcp、443/tcp；judger 2333/tcp；MySQL 3306 | 高端中文 OI 站，UOJ 风格题目/比赛/提交；judger socket | 中国 OI 精英社区认知度高；QOJ 为闭源 UOJ 衍生，无法真部署但非常适合高保真页面仿真 |
| 6 | **Judge0** | 2358/tcp；Postgres/Redis 内部 | 在线代码执行 API，`/submissions`、`/languages`、`/authenticate` | 攻击者会直接提交代码/命令；token、语言 ID、回调 URL 都是高价值捕获点 |
| 7 | **DMOJ** | 站点 80/443，开发 8000；bridge 9999/tcp；judge API 9998/tcp | Django 站点 + `/api/v2` + 站点侧 judge bridge | API v2 文档完整；9999 是站点 bridge 而非公网判题服务，适合做“错误假设”诱捕 |
| 8 | **一本通 YBT** | 8088/tcp（HTTP，非标准端口） | 经典中文信息学题库/学校 OJ 外观 | 端口极具辨识度，学生用户群体大，适合捕获账号、题解与学校信息 |

**次优先（第 9–16）：** CMS（8888/8889/8890）、HOJ（80/6688/8088/5050）、JNOJ（80/8092/8093/8333）、LibreOJ（80/2002/3000）、洛谷/牛客（443）、Vijos/SYZOJ（8888/5283）、go-judge（5050）、DMOJ judge/UOJ judger/Qingdao judge 等判题协议端点。

---

## 二、OJ 协议/API 要点

### 2.1 通用 Web 模型

绝大多数 OJ 都围绕六个对象：`user`、`problem`、`contest`、`submission`、`judge`、`ranklist`。页面与 API 通常成对出现：

- 登录/注册：`/login`、`/register`、`/accounts/login/`、`/site/login`、`/api/login`
- 题目：列表 `/problems`、`/problemset.php`、`/p`；详情 `/problem/{id}`、`/problem.php?id=`
- 提交：`/submit`、`/submitpage.php`、`POST /api/submission`、`POST /api/v4/contests/{cid}/submissions`
- 状态：`/status`、`/record`、`/submission/{id}`、`/status.php`
- 比赛/榜单：`/contest/{id}`、`/ranking`、`/ranklist.php`、`/scoreboard`
- 管理：`/admin`、`/jury`、`/manage`；上传题面、测试数据、用户、公告、判题机
- 判题：HTTP 回调/心跳、WebSocket、TCP socket、数据库轮询、UDP

认证常见四类：

| 类型 | 典型系统 | 请求形态 | 备注 |
|---|---|---|---|
| PHP/Django/Laravel Session Cookie | HUSTOJ、UOJ、DOMjudge Web、DMOJ Web、JNOJ、CMS | `Cookie: PHPSESSID=...`、`sessionid=...` | 管理后台通常复用同一会话，仅按权限区分 |
| JWT / Bearer | QingdaoU、Hydro judge、DMOJ API | `Authorization: Bearer <token>` | Qingdao 用户 API 为 JWT；Hydro judge 使用 `Bearer COOKIE_SID` |
| HTTP Basic | DOMjudge API、judgehost | `Authorization: Basic ...` | DOMjudge API 文档化程度高，适合精确仿真 |
| 自定义 Token Header | Judge0、go-judge、Qingdao judge | `X-Auth-Token`、`X-Judge-Server-Token`、go-judge `-auth-token` | 最容易在日志中直接拿到明文 token |

CSRF 与验证码：

- HUSTOJ 老版本表单通常无严格 CSRF token；部分版本有验证码。
- QingdaoU 的 Django Web/Admin 表单有 `csrftoken` Cookie 与 `X-CSRFToken` 头；登录 API 可能例外。
- DOMjudge Web 表单有 CSRF token；REST API 使用 Basic Auth，不走 CSRF。
- Hydro、DMOJ（Django）、JNOJ（Yii）均可能带 CSRF token。
- 商业站（洛谷、牛客、计蒜客）通常有验证码/风控；蜜罐应本地生成假验证码，**绝不调用第三方验证码服务**。

### 2.2 HUSTOJ

**定位：** 中国学校 OI 事实标准之一，PHP/C++/MySQL/Linux，历史悠久，fork 极多。

**端口与路径（A/B）：**

- 原生 Web：80/tcp（Apache 或 Nginx + PHP-FPM）。
- Docker 常见：`-p 8080:80`，因此外网看到 8080 时容器内仍是 80。
- MySQL/MariaDB：3306/tcp，数据库名默认 `jol`。
- 判题机：独立 C++ 守护进程 `judged`，通常与 Web 同机；`judge_client` 执行编译/运行。
- 旧版/HTTP judge 模式存在 `OJ_UDP_PORT=1536` 的 UDP 通道。

**关键文件：**

- Web 根：`/home/judge/src/web`（不同发行版可能为 `/var/www/html`、`/var/www/JudgeOnLine`）。
- Web 配置：`include/db_info.inc.php`，含 `$DB_HOST`、`$DB_NAME`、`$DB_USER`、`$DB_PASS`、模板 `$OJ_TEMPLATE`。
- 判题配置：`/home/judge/etc/judge.conf`，含 `OJ_HOST_NAME`、`OJ_USER_NAME`、`OJ_PASSWORD`、`OJ_DB_NAME`、`OJ_UDP_PORT`、`OJ_HTTP_JUDGE` 等。
- 管理员权限表：`privilege`，角色包括 `administrator`、`problem_editor`、`contest_creator`、`source_browser`、`http_judge`、`password_setter`。

**Web/API 端点（A/B）：**

```
GET  /index.php
GET  /problemset.php
GET  /problem.php?id={id}
GET  /submitpage.php?id={id}
POST /submit.php
GET  /status.php
GET  /status-ajax.php
GET  /showsource.php?id={sid}
GET  /contest.php?cid={cid}
GET  /contestrank.php?cid={cid}
GET  /ranklist.php
GET  /userinfo.php?user={username}
GET  /login.php
GET  /register.php
GET  /admin/index.php
GET  /admin/problem_add.php
GET  /admin/problem_import_xml.php
GET  /admin/contest_add.php
GET  /admin/user_list.php
GET  /admin/privilege_list.php
GET  /include/db_info.inc.php        # 配置泄露常见目标
GET  /install/install.php            # 旧版本安装残留
```

**认证/管理（A/B）：**

- 官方安装文档提示：用 `admin` 用户名注册，通常会获得管理员权限；也可手工插入 `privilege` 表 `administrator` 行。
- 老教程中数据库常见 `root/root`；现代安装脚本会生成随机密码，不应假设固定口令。蜜罐可用 `root/root`、`admin/admin` 作为诱饵。
- 后台没有独立 API token；后台会话就是 Web Session。

**判题与 verdict（B/C，需以具体 fork 为准）：**

HUSTOJ 的 `solution.result` 是数字，前端再翻译成中文/英文：

| 值 | 含义 |
|---|---|
| 0 | Waiting / Pending |
| 1 | Compiling |
| 2 | Running |
| 3 | Judging |
| 4 | **Accepted (AC)** |
| 5 | Presentation Error (PE) |
| 6 | Wrong Answer (WA) |
| 7 | Time Limit Exceeded (TLE) |
| 8 | Memory Limit Exceeded (MLE) |
| 9 | Output Limit Exceeded (OLE) |
| 10 | Runtime Error (RE) |
| 11 | Compile Error (CE) |
| 12 | Compile OK（中间态/旧版） |
| 13 | Test Running（中间态/旧版） |

> **极易搞错：** 4 是 AC，不是“第 4 种错误”；不要输出字符串 `Accepted` 到 HUSTOJ 数字字段。真实 HUSTOJ 的页面文案是“答案正确/格式错误/答案错误/时间超限/内存超限/输出超限/运行错误/编译错误”。

**题面/数据导入：** 后台支持 XML（FPS 风格）题包和测试点 ZIP。XML 中常见 `<item>`、`<title>`、`<time_limit>`、`<memory_limit>`、`<test_input>`、`<test_output>`；这是蜜罐最值得捕获的上传通道之一。

**部署/镜像（B）：**

- 官方 CI 镜像：`registry.gitlab.com/mgdream/hustoj`（Web/DB/judge 单镜像，不推荐生产分布式）。
- 分布式：`:mysql`、`:web` 标签，先 `docker network create hustoj`。
- Docker Hub/社区：`hustoj/hustoj`（需确认是否官方命名）、`tangramor/hustoj`（含 MySQL 8、docker-compose、健康检查）。
- 资源：1–2 vCPU、1–2 GB 可支撑小规模；MySQL 是主要内存消耗者。

### 2.3 QingdaoU/OnlineJudge

**定位：** 青岛大学开源 OJ，Django 后端 + Vue 前端 + Python judge-server，高校部署较多。

> **名称纠错：** `online-judge-tools` 是 kmyk 的 AtCoder/本地测试 CLI，与 QingdaoU 无关。QingdaoU 的部署仓库是 `QingdaoU/OnlineJudgeDeploy`，后端仓库是 `QingdaoU/OnlineJudge`。

**端口与拓扑（A/B）：**

- 后端容器：8000/tcp；`docker-compose` 默认把宿主 80 映射到 8000（80:8000），443 映射到 1443。
- 前端/管理：80/tcp 或 8080/tcp（很多教程改为 `8080:8000`）；`/admin` 是 Django Admin。
- judge-server：8080/tcp；默认常常只在 Docker 内网暴露，不一定发布到宿主。
- PostgreSQL：5432/tcp；Redis：6379/tcp；均内网。
- judge-server 环境：`SERVICE_URL=http://judge-server:8080`、`BACKEND_URL=http://oj-backend:8000/api/judge_server_heartbeat/`、`TOKEN=CHANGE_THIS`；后端对应 `JUDGE_SERVER_TOKEN`。

**端点（A/B）：**

```
GET/POST /api/login
GET      /api/problem
GET      /api/problem/{id}
POST     /api/submission
GET      /api/submission/{id}
GET      /api/submission?...
GET      /api/contest
GET      /api/contest/{id}
GET      /api/contest/{id}/announcement
GET      /api/rank
GET/PUT  /api/profile
POST     /api/refresh_token
POST     /api/logout
POST     /api/judge_server_heartbeat/
GET      /admin/
GET      /problem/{id}
GET      /status
GET      /contest/{id}
GET      /rank
```

具体 DRF 路由在不同版本可能有尾斜杠/分页参数差异；仿真应按“路径前缀 + JSON 包装”保持模糊兼容，而不是只认一个完整 URL。

**认证（A/B）：**

- 用户 API：JWT，通常 `Authorization: Bearer <access_token>`。
- Web/Admin：Django Session Cookie；Admin 表单有 CSRF。
- 老版/教程默认管理员：`root/rootroot`（应仅作为诱饵，现代部署可能要求初始化）。
- judge-server：共享 `TOKEN`；heartbeat 请求携带 `service_url`。

**Judge Server 内部结果（B/C）：**

常见枚举（旧版 judge-server，具体以部署版本为准）：

| result | 含义 |
|---|---|
| 0 | Accepted |
| -1 | Wrong Answer |
| 1 | CPU Time Limit Exceeded |
| 2 | Real Time Limit Exceeded |
| 3 | Memory Limit Exceeded |
| 4 | Runtime Error |
| 5 | System Error |
| 6 | Compile Error |

后端 API 可能对状态再做一次映射，页面显示值不能直接当 judge-server 值使用。蜜罐应同时保留 `judge_result` 与服务端展示字段。

**高价值问题（A/B）：**

- `/api/judge_server_heartbeat/` 接受 `service_url` 并在后端保存；公开披露的 CVE-2026-5538（影响 ≤1.6.1）是典型 SSRF 面。攻击者可能提交 `service_url=http://169.254.169.254/`、`http://127.0.0.1:6379`。蜜罐应记录这些 URL 作为攻击意图证据，**绝不发起请求**。
- `TOKEN=CHANGE_THIS` 是常见部署疏漏；judge token 泄露等于可伪造判题机/派发任务。

**Docker/镜像（B）：**

- `QingdaoU/OnlineJudgeDeploy` 编排 PostgreSQL、Redis、backend、frontend、judge-server。
- 镜像名常见 `qingdaou/oj-backend`、`qingdaou/oj-judge-server`；社区也常统称 `qingdaou/onlinejudge`。
- 资源：2 GB 起步；judge-server 需额外 CPU，但蜜罐不实际判题。

### 2.4 DOMjudge

**定位：** ICPC 官方/区域赛最常用开源 Contest Control System，PHP/Symfony + MariaDB，严格实现 ICPC Contest API 风格。

**端口（A/B）：**

- 原生 Web/API：80/tcp、443/tcp。
- 官方 Docker：`-p 12345:80`，因此 12345 是常见 DOMjudge Docker 端口，不是 judgehost 端口。
- MariaDB：3306/tcp（内网）。
- judgehost：不监听公网；由 `judgedaemon` 主动轮询 domserver。

**API（A/B）：**

- API 根：`/api`，返回 API 版本信息。
- 版本化前缀：`/api/v4`。
- 文档常由实例提供：`/api/doc`。
- 认证：**HTTP Basic Auth**；管理员 API 用 admin 账号，judgehost 角色用 `restapi.secret` 中的账号。
- `strict=1` 可要求严格标准兼容（隐藏 DOMjudge 扩展字段）。

```
GET  /api
GET  /api/v4/contests
GET  /api/v4/contests/{cid}
GET  /api/v4/contests/{cid}/problems
GET  /api/v4/contests/{cid}/teams
GET  /api/v4/contests/{cid}/languages
GET  /api/v4/contests/{cid}/submissions
GET  /api/v4/contests/{cid}/submissions/{sid}
GET  /api/v4/contests/{cid}/judgements
GET  /api/v4/contests/{cid}/scoreboard
GET  /api/v4/contests/{cid}/event-feed
GET  /api/v4/submissions/{sid}
GET  /api/v4/judgement-types
POST /api/v4/contests/{cid}/submissions
```

**提交（A/B）：** `POST /api/v4/contests/{cid}/submissions` 使用 `multipart/form-data`：

- `problem_id`
- `language_id`
- `files[]`（主源代码/入口文件）
- 可选 `entry_point`（Java/Python 等入口）、`id`（幂等提交 ID）

成功返回通常为 `{"submission_id": "..."}`。

**认证/初始口令（A/B）：**

- 管理员用户名固定 `admin`，但 Docker/现代安装的初始密码在容器内 `/opt/domjudge/domserver/etc/initial_admin_password.secret`，**不是默认 admin/admin**。
- judgehost 凭据在 `/opt/domjudge/domserver/etc/restapi.secret`，格式为空白分隔的 `id URL username password`。
- 旧文档/旧演示环境可能有 `admin/admin`，但 8.x Docker 不应假设。
- 选手登录 `/team`，jury 界面 `/jury`，公开榜单 `/public`。
- 表单有 CSRF；API 不走 CSRF。

**Verdict（A/B）：**

DOMjudge 用 `judgement_type_id` 字符串，常见值：

| ID | 含义 |
|---|---|
| AC | correct / accepted |
| WA | wrong answer |
| PE | presentation error |
| TLE | time limit exceeded |
| MLE | memory limit exceeded |
| OLE | output limit exceeded |
| RTE | **run-time error**（不是 `RE`） |
| CE | compiler error |
| NO | no output |
| EO | evaluator error |

实际实例可通过 `/api/v4/judgement-types` 读取；不同版本/配置可能增加自定义类型。

**judgehost 协议（B）：**

- Judgehost 注册后从 domserver 取 judging 任务；使用 `restapi.secret` 的 URL/账号/密码。
- Docker 环境：`DOMSERVER_BASEURL`（不要手动加 `/api`，容器会加）、`JUDGEDAEMON_USERNAME`、`JUDGEDAEMON_PASSWORD`（或 `_FILE`）、`DAEMON_ID`。
- 常用内部路径前缀为 `/api/v4/judgehosts...`（next-judging/update-judging 等），具体路径随版本变化；仿真应做宽松前缀匹配。
- Judgehost 需要 privileged/cgroup 才能真沙箱，蜜罐不需要也不应获得这种权限。

**Docker/资源（A/B）：**

- `domjudge/domserver`、`domjudge/judgehost`、MariaDB。
- 官方示例：`-p 12345:80`，启动日志打印初始密码；judgehost 用 `--privileged` 并匹配版本标签。
- domserver 约 512 MB–1 GB；真实 judgehost 较重，蜜罐只模拟。

### 2.5 HydroOJ

**定位：** 现代中文 OJ 框架，Node.js/TypeScript，支持多域（domain）、比赛、训练、VJudge、插件；生态活跃。

**端口（A/B）：**

- Hydro 核心：8888/tcp（Node 服务）。
- 官方安装脚本要求空闲：80、443、2019、8888、5050、27017。
- Caddy：80/443，反代到 `127.0.0.1:8888`；2019 是 Caddy 本地 admin。
- go-judge：5050/tcp。
- MongoDB：27017/tcp；Redis（部分部署）6379/tcp。
- 官方建议 Nginx/Caddy 必须支持 WebSocket Upgrade，否则评测状态不刷新。

**认证/管理员（A/B）：**

- Web 使用 session cookie；登录 `/login`、注册 `/register`。
- 安装后首个注册用户不是自动超管，需执行 `hydrooj cli user setSuperAdmin 2`（UID 可能不同）。
- 判题连接使用 `Authorization: Bearer COOKIE_SID`，不是普通 API key。
- 核心没有稳定的公开 REST `/api` 契约；`/api` 往往来自插件/主题。

**页面/端点（B）：**

```
GET  /
GET  /login
GET  /register
GET  /p
GET  /p/{pid}
GET  /contest
GET  /contest/{tid}
GET  /record
GET  /record/{rid}
GET  /ranking
GET  /user/{uid}
GET  /d/{domainId}
GET  /admin
GET  /manage
GET  /status
WS   /judge/conn
POST /d/{domainId}/judge/files
GET  /judge/files
```

**判题协议（A/B）：**

- WebSocket `/judge/conn`，认证 Bearer `COOKIE_SID`。
- 判题机启动后检查 `GET /judge/files`。
- 测试数据通过 `POST /d/:domainId/judge/files` 获取。
- 结果帧关键字段：
  - `key`: `next` / `end`
  - `rid`: 提交记录 ID
  - `status`: 数字状态码
  - `score`: 分数
  - `time`: 时间（ms）
  - `memory`: 内存（KB）
  - `progress`: 进度
  - `case`: 单测试点对象（子任务/测试点）
- `end` 帧才最终落库。

**Hydro 状态码（A/B，极重要）：**

| 值 | 状态 |
|---|---|
| 0 | WAITING |
| 1 | **ACCEPTED** |
| 2 | WRONG_ANSWER |
| 3 | TIME_LIMIT_EXCEEDED |
| 4 | MEMORY_LIMIT_EXCEEDED |
| 5 | OUTPUT_LIMIT_EXCEEDED |
| 6 | RUNTIME_ERROR |
| 7 | COMPILE_ERROR |
| 8 | SYSTEM_ERROR |
| 9 | CANCELED |
| 10 | ETC |
| 11 | HACKED |
| 20 | JUDGING |
| 21 | COMPILING |
| 22 | FETCHED |
| 30 | IGNORED |
| 31 | FORMAT_ERROR |
| 32 | HACK_SUCCESSFUL |
| 33 | HACK_UNSUCCESSFUL |

> **易错点：** Hydro 的 1 是 AC，不是“等待/运行中”；20/21/22 是进行中状态，不能直接当终态。

**部署/镜像（B）：**

- 官方安装脚本：`LANG=zh . <(curl https://hydro.ac/setup.sh)`，Caddy 默认反代 8888；`--no-caddy` 仅监听 8888；`--judge` 安装独立评测机。
- Docker 社区镜像/编排常见 `hydrooj/hydrooj`，容器内固定 8888，改端口应改映射。
- 资源：Node + MongoDB，1–2 GB；go-judge 另算。

### 2.6 UOJ 与 QOJ

**UOJ（Universal Online Judge）定位：** 中国 OI 精英社区/高校常用，PHP + MySQL，原生 80。

**端口/组件（A/B）：**

- Web：80/tcp；生产可挂 Nginx。
- MySQL：3306/tcp。
- Judger socket：2333/tcp（`SOCKET_PORT`）。
- Docker：`universaloj/uoj-system`；compose 服务 `uoj-web`、`uoj-judger`。
- Judger 环境：`UOJ_PROTOCOL=http`、`UOJ_HOST`、`JUDGER_NAME`、`JUDGER_PASSWORD`、`SOCKET_PORT=2333`、`SOCKET_PASSWORD`。
- 新 judger 注册：`judger_info` 表（`judger_name`、`password`、`ip`）。

**端点（B）：**

```
GET  /
GET  /problems
GET  /problem/{id}
GET  /contest
GET  /contest/{cid}
GET  /submission
GET  /submission/{sid}
GET  /ranklist
GET  /user/{username}
GET  /login
GET  /register
GET  /admin
TCP  :2333   # judger socket
```

UOJ 没有文档化的公共 REST API；页面是 PHP 模板 + 表单。首个注册用户通常自动成为管理员（以具体版本为准）。

**Verdict（B/C）：** UOJ 页面使用人类可读字符串：`Accepted`、`Wrong Answer`、`Time Limit Exceeded`、`Memory Limit Exceeded`、`Runtime Error`、`Compile Error`、`Judgement Failed`、`Output Limit Exceeded`、`Presentation Error` 等。不要把它映射成 HUSTOJ 数字。

**QOJ（qoj.ac）：**

- 由 Qingyu 维护，UOJ/Universal OJ Community Edition 的**闭源衍生**，无官方源码仓库。
- 端口：80/443；赛事包含 Universal Cup、ICPC/OI 题。
- 页面 UOJ 风格：题目、比赛、提交、榜单、博客；有 ICPC 计分、封榜、virtual participation。
- 仿真价值高，但只能仿真外观，不能声称可部署。

### 2.7 SYZOJ、Vijos、LibreOJ

#### SYZOJ（legacy）

- Node.js/TypeScript 全栈，旧版端口常见 5283/tcp；容器内 80。
- 依赖 MariaDB 3306、Redis 6379、RabbitMQ 5672。
- judge 为独立 `judge-v3`/daemon，使用 Web 配置中的 `judge_token`；测试数据目录与 `testdata`/`testdata-archive` 挂载。
- 端点（B）：`/`、`/problem/{id}`、`/contest/{id}`、`/submission/{id}`、`/ranklist`、`/user/{id}`、`/login`、`/register`、`/admin`；内部前端会访问 `/api/...`，但无稳定公共 API 文档。
- Docker：`syzoj/syzoj`，`-p 5283:80` 常见；`syzoj/syzoj-compose` 提供 MariaDB/Redis/judge/RabbitMQ 编排。
- 管理/判题 token 在配置文件与 `daemon.json` 中；是很好的 token 捕获目标。

#### SYZOJ NG

- 新一代 Rust/TypeScript 实现，独立前端/后端/MinIO；官方 demo 仅用于演示，不建议生产。
- 端口：Nginx 80；前端/后端内部；MinIO 9000/9001。
- 页面新，部署少，适合作为“低概率但高迷惑性”的 80 端口备选 persona。

#### Vijos vj4

- Python 3/asyncio + MongoDB + RabbitMQ；开发服务器 `python3 -m vj4.server --debug` 默认 `127.0.0.1:8888`；生产用 Unix socket + Nginx。
- 判题机 `jd4`：Docker 镜像 `vijos/jd4`，需 privileged、Linux 5.19+；独立判题账号。
- 用户/管理员通过 CLI 创建：`python3 -m vj4.model.user add -1 <user> <pass> <email>`、`set_superadmin`；判题账号 `set_judge`。
- 路由（B）：`/p/{pid}`、`/c/{cid}`、`/s/{sid}`、`/u/{uid}`、`/login`、`/register`、`/admin`。
- Docker：`vijos/vj4`；`joint-online-judge/cb4` fork 可作参考（34765 映射）。

#### LibreOJ（Lyrio）

- 后端 Node.js（`LibreOJ/backend`），默认 `127.0.0.1:2002`；前端 Vite 默认 3000；Nginx 80 反代。
- 依赖 MariaDB 3306、Redis 6379、MinIO 9000；前端 API base 是站点同源 `/api/`，Nginx 代理到 2002。
- 健康检查：`/api/health/live`、`/api/health/ready`（LLMOJ/部分部署）；核心 API 非公开稳定契约。
- 官方无标准 Docker 镜像；社区/第三方安装器/LLMOJ fork 才有。不要把它与“官方 Docker”混淆。
- 路由（B）：`/`、`/p/{pid}`、`/contest/{cid}`、`/submission/{sid}`、`/ranklist`、`/user/{uid}`。

#### LLMOJ（LibreOJ 现代化 fork）

- 端口：站点 80；内部 2002、2020（Prometheus metrics）、13306（MariaDB）、16379（Redis）、19000/19001（MinIO）。
- 分布式判题：judge 主动连接认证 WebSocket `/api/socket`，无入站端口；测试数据走 `/storage/` 签名 URL。
- 健康：`/api/health/live`、`/api/health/ready`。
- 明确不支持受限 Docker/LXC（需 systemd 254+/cgroup v2）；官方安装器 `install.zh-CN.sh`。

### 2.8 DMOJ

**定位：** 加拿大 DMOJ 在线评测平台，Django 站点 + Python judge-server，API v2 公开且文档完善。

**端口（A/B）：**

- 站点生产：80/443；Django 开发：8000/tcp。
- 站点侧 bridge：9999/tcp（`BRIDGED_JUDGE_ADDRESS` 默认 `localhost:9999`）。
- judge API：9998/tcp（Docker 示例映射；独立于 9999 bridge）。
- judge 连接时使用 judge name + auth key；先由站点管理员在 `/admin/judge/` 添加 judge。
- Docker judge：`dmoj/judge-tier1`（还有 tier2/tier3），命令 `run -p "$PORT" -c /problems/judge.yml "$IP" "$JUDGE_NAME" "$JUDGE_AUTH_KEY"`。

> **极易搞错：** 9999 是**站点 bridge**，不是公网判题机监听端口；判题机通常主动连接站点。做蜜罐时应在站点侧 9999 监听并记录握手中的 judge 名称/key。

**API v2（A/B）：**

```
GET /api/v2/contests
GET /api/v2/contest/{contest_key}
GET /api/v2/problems
GET /api/v2/problem/{problem_code}
GET /api/v2/users
GET /api/v2/user/{username}
GET /api/v2/submissions?contest={id}&page={n}
GET /api/v2/submission/{id}
GET /api/v2/languages
GET /api/v2/organizations
GET /api/v2/judges
```

- 认证：API token，通常 `Authorization: Bearer <token>`；部分公开 GET 可匿名。
- 分页：`has_more` + `objects`；部分端点外层为 `{object: ...}`。
- `contest/{key}` 返回 `time_limit`、`is_rated`、`scoreboard_visibility`、`format.config`、`problems[]`、`rankings[]`、`solutions` 等。
- `submission/{id}` 返回 `id`、`problem`、`user`、`date`、`time`、`memory`、`points`、`language`、`status`、`result`、`case_points`、`case_total`、`cases[]`；`cases[]` 可能是单测试点，也可能是 batch，含嵌套 cases。

**Web 路由（B）：**

- `/accounts/login/`、`/accounts/register/`、`/user/{username}`、`/problem/{code}`、`/contest/{key}`、`/submission/{id}`、`/admin/judge/`。

**Verdict（A/B）：**

| 代码 | 含义 |
|---|---|
| AC | Accepted |
| WA | Wrong Answer |
| TLE | Time Limit Exceeded |
| MLE | Memory Limit Exceeded |
| OLE | Output Limit Exceeded |
| IR | Invalid Return（返回码/信号异常，区别于 RTE） |
| RTE | Runtime Error |
| CE | Compile Error |
| IE | Internal Error |
| AB | Aborted |

**Docker：** 官方只提供 judge tier 镜像，完整站点需要自行部署 Django/Postgres/Redis/Celery、bridge。

### 2.9 Judge0

**定位：** 开源在线代码执行引擎（CE），HTTP API，常用于教学/面试/在线 IDE；默认端口 2358。

**API（A/B）：**

- 基础：`http://host:2358/`
- 官方文档：`https://ce.judge0.com/`（v1.13.x）。
- 认证（可选但生产常见）：
  - `X-Auth-Token: <AUTHN_TOKEN>`（header 名可配置）
  - `X-Auth-User`（授权超管操作）
  - `POST /authenticate`（200/401）、`POST /authorize`（200/401/403）
- 端点：

```
GET  /about
GET  /languages
GET  /languages/{id}
GET  /statuses
POST /submissions?base64_encoded=false&wait=false
GET  /submissions/{token}
GET  /submissions?page=...&per_page=...
POST /submissions/batch
GET  /submissions/batch?tokens=...
GET  /config_info
GET  /system_info
GET  /workers
POST /authenticate
POST /authorize
```

- 创建提交必填：`source_code`、`language_id`；可选 `stdin`、`expected_output`、`additional_files`、`callback_url`、`cpu_time_limit`、`cpu_extra_time`、`wall_time_limit`、`memory_limit`、`stack_limit`、`max_processes_and_or_threads`、`max_file_size`、`command_line_arguments`、`compiler_options`、`redirect_stderr_to_stdout`、`number_of_runs`。
- 返回 201 + `token`；异步轮询或用 `wait=true`（自建实例）。
- Batch：`POST /submissions/batch`，默认批量上限约 20 条，可配置。

**状态码（A，极易错）：**

| id | 状态 |
|---|---|
| 1 | In Queue |
| 2 | Processing |
| 3 | **Accepted** |
| 4 | Wrong Answer |
| 5 | Time Limit Exceeded |
| 6 | Compilation Error |
| 7 | Runtime Error (SIGSEGV) |
| 8 | Runtime Error (SIGXFSZ) |
| 9 | Runtime Error (SIGFPE) |
| 10 | Runtime Error (SIGABRT) |
| 11 | Runtime Error (NZEC) |
| 12 | Runtime Error (Other) |
| 13 | Internal Error |
| 14 | Exec Format Error |

**语言 ID（A/B）：** 不同 CE/Extra CE 版本不同，必须让客户端以 `GET /languages` 为准。常见示例：71=Python 3.8、62=Java OpenJDK 13、63=JavaScript Node 12、54=C++ GCC 9.2、60=Go 1.13、68=PHP 7.4、73=Rust 1.40。不要把第三方博客里的 C=50/C++=54 当作所有实例的固定值。

**Docker/资源（B）：** `judge0/judge0` 镜像 + worker + PostgreSQL + Redis；`-p 2358:2358`；需要 isolate/cgroup 权限，真实 worker 较重（2–4 GB），蜜罐不执行。

### 2.10 CMS（Contest Management System）

**定位：** IOI 系竞赛管理系统，Python + PostgreSQL + isolate；与 DOMjudge 并列的 ICPC/OI 赛制系统。

**端口（A/B）：**

| 端口 | 服务 |
|---|---|
| 8888/tcp | ContestWebServer（选手端 CWS） |
| 8889/tcp | AdminWebServer（管理端 AWS） |
| 8890/tcp | RankingWebServer（榜单） |
| 5432/tcp | PostgreSQL（内网） |

**认证（A/B）：**

- 没有默认管理员；需 `cmsAddAdmin <username>` 创建管理员，登录时输入密码。
- 选手账号/参赛关系通过 `cmsAddUser`、`cmsAddParticipation` 等 CLI 建立；默认关闭自注册。
- 管理端与选手端共用用户体系但角色不同；管理端会话与选手端 session 不可混用。
- 内部服务通过 RPC/HTTP 协作（AdminWebServer、ContestWebServer、RankingWebServer、ScoringService、Checker、Worker、ProxyService）。

**端点（B）：**

- 选手端：`/`、`/login`、`/contest`、`/tasks`、`/submission`、`/ranking`。
- 管理端：`/`、`/contests`、`/users`、`/tasks`、`/submissions`、`/ranking`、`/plugins`。
- 榜单端：`/`、`/ranking`。
- 无公开 REST API 文档；不要声称有 `/api`。

**Verdict（B）：** `AC`、`WA`、`TLE`、`MLE`、`RE`、`CE`、`PE` 等 outcome code，带 score/subscore；具体字段由 ScoringService 生成。

**Docker/资源（B）：** 官方文档提供 Docker 开发镜像/编排，转发 8888–8890；社区镜像 `cms-dev/cms`；约 1–2 GB + PostgreSQL；实际评测使用 isolate。

### 2.11 ICPC CCS Contest API 与 Problem Package

**Contest API（A）：**

- 规范：`https://ccs-specs.icpc.io/`（GitHub `icpc/ccs-specs`）。
- 媒体类型 JSON；事件流 `event-feed` 为 NDJSON。
- 资源端点（实现常挂在 `/api/v4` 或 `/api` 下）：

```
GET /contests/{id}
GET /contests/{id}/problems
GET /contests/{id}/teams
GET /contests/{id}/languages
GET /contests/{id}/submissions
GET /contests/{id}/judgements
GET /contests/{id}/scoreboard
GET /contests/{id}/event-feed
```

- 提交/判题数据模型使用 `submission_id`、`judgement_id`、`judgement_type_id`、`problem_id`、`team_id`、`language_id`；榜单行含 `rank`、`score`、`problems`、`team_id`。
- Event feed 是 NDJSON，每行包含 `id`、`type`、`op`、`data`；`op` 为 `create`/`update`/`delete`；`type` 含 `contests`、`problems`、`teams`、`submissions`、`judgements`、`runs`、`awards`、`commentary`、`scoreboard`。
- 解析时必须按 `id` 归并同一对象，不能把每行当独立快照。

**Problem Package（A/B）：**

- 规范：`https://icpc.io/problem-package-format/`。
- 典型结构：

```
problem/
  problem.yaml
  data/
    sample/*.in, *.ans
    secret/*.in, *.ans
  submissions/
    accepted/
    wrong_answer/
    time_limit_exceeded/
    ...
  output_validators/
  statement/
  attachments/
  solution/
```

- `problem.yaml`：名称、uuid、version、license、author、source、validator、checker、limits、scoring、languages 等。
- 工具：`problemtools`（Python），命令包括 `verifyproblem`、`problem2pdf`、`problem2domjudge`、`problem2html` 等；`verifyproblem` 会编译/运行 validator/checker/submissions（**蜜罐绝不可执行**）。
- 测试数据通常以 ZIP 上传；DOMjudge 题包、Qingdao 测试点 ZIP、Hydro ZIP、HUSTOJ XML 是不同格式，捕获时应按魔数/目录结构分类，不要盲解压。

**中国 ICPC/CCPC 区域赛的常见技术组合（B/C，具体以赛事技术手册为准）：**

- **CCS 主体**：近年大量中国 ICPC 区域赛/EC-Final 使用 DOMjudge 作为 CCS；也有赛事使用 PC² 或自研 CCS。DOMjudge 场景下 jury 界面、`/api/v4`、judgehost、balloon 工具和 `/public` 榜单是完整链路。
- **题包**：通常按 ICPC Problem Package 组织，由 problemtools 的 `verifyproblem` 预检；题面、sample、secret data、validator/checker、accepted submissions 一并打包。
- **榜单/直播**：ICPC Live（CDS/Resolver）、DOMjudge public scoreboard、Resolver 回放、封榜/滚榜；榜单数据可由 CCS API 或 event feed 消费。
- **注册/队伍**：赛前注册通常在独立报名系统/ICPC 官方系统完成，再导入 CCS 的 teams/accounts；不要把“报名系统”和“评测系统”混成同一套认证。`team_id`、`team_name`、`university`、`members` 是高价值身份字段。
- **北京/EC-Final 差异**：场馆网络、镜像站、打印/气球、封榜策略各异；仿真只需复现 DOMjudge/PC² 的公开界面与 API 风格，不要声称复刻某一届赛事的内部系统。

### 2.12 中文商业 OJ 暴露面

#### 洛谷（Luogu）

- `https://www.luogu.com.cn/`，80/443；国内最大 OI 社区之一。
- 页面：`/problem/P1001`、`/problem/list`、`/contest/...`、`/record/...`、`/user/...`、`/discuss/...`、`/login`、`/register`。
- 内部 JSON API 在 `/api/...` 下（如题目、记录、用户、提交），但**不是稳定公开契约**，风控/签名/字段经常变化；报告中不应把它们当官方 API。
- 登录：账号/手机/邮箱 + 密码，失败可能触发验证码；Cookie 机制（如 `__client_id`、`_uid`）+ CSRF header/token。
- 提交 API 常见参数：`code`、`lang`、`enableO2`、`pid`；但会变，仿真应做宽松字段捕获。

#### 牛客（Nowcoder）

- `https://www.nowcoder.com/`、竞赛域 `https://ac.nowcoder.com/`，443。
- 主要场景：校招笔试、ACM 竞赛、课程；页面 `/acm/contest/vip?id=...`、`/acm/contest/standing/...`、`/acm/problem/...`、`/login`。
- 内部 `/api/...` JSON，无公开稳定 API；登录有手机号/验证码/风控。
- 用户身份价值高（学校、手机号、求职信息），但仿真应避免过度采集真实个人信息，仅保存攻击者主动提交的内容。

#### 计蒜客（Jisuanke）

- `https://jisuanke.com/`，443；课程 + 竞赛 + 题库。
- 页面 `/contest/...`、`/problem/...`、`/course/...`、`/login`；登录多为手机号/验证码。
- 内部 API 不公开；仿真是低优先级补充 persona。

#### 一本通（YBT）

- `http://ybt.ssoier.cn:8088/`，**8088/tcp 非标准 HTTP 端口**，经典《信息学奥赛一本通》题库/学校 OJ 入口。
- 页面风格朴素，登录/注册、题库列表、题目详情、提交、状态、排名；可能是自研/PHP 系 OJ，具体路由需实测（C）。
- 8088 端口辨识度极高，是中文 OI 蜜罐的“标志性端口”；优先级高于其技术复杂度。

### 2.13 提交队列、语言 ID 与调度差异

理解“提交如何到达评测机”比枚举几个端口更重要。OI 生态至少有六种队列/派发模型：

| 系统 | 队列/派发 | 判题机取任务 | 结果回写 | 仿真要点 |
|---|---|---|---|---|
| HUSTOJ | MySQL `solution` 表轮询（旧版另有 UDP 1536/HTTP judge） | `judged`/`judge_client` 主动查 DB | 写回 `solution.result` 等字段 | 模拟状态 0→1→3→4/6/…；不要连接 MySQL |
| QingdaoU | Redis/dramatiq + 后端派发 | judge-server 通过 heartbeat 上报 `service_url`，后端按最低 task_number 选择 | judge-server HTTP 返回结果 | 记录 heartbeat token 与 `service_url`；不请求该 URL |
| DOMjudge | domserver 内部 judging 队列 | judgehost 轮询 `/api/v4/judgehosts...` | judgehost 上传 judging 结果 | 记录 Basic 凭据；路径随版本 |
| Hydro | 站点队列 + judge WebSocket | judge 主动连 `/judge/conn`，拉测试数据 | WebSocket `next`/`end` 帧 | 状态码 1=AC；记录 Bearer |
| DMOJ | 站点 bridge TCP 会话 | judge 主动连 9999 bridge，领取任务 | bridge 回传结果，judge API 9998 辅助 | 9999 是站点侧 bridge |
| Judge0 | Postgres + Redis 队列 | worker 从队列取任务，isolate 执行 | worker 写回 submission 行 | 捕获 token/source；不执行 |

**提交队列字段（通用）：** `submission_id`/`rid`/`token`、`problem_id`/`pid`、`user_id`、`language_id`、`source_code`、`status`、`score`、`time`、`memory`、`created_at`、`judged_at`、`judge_id`。不同系统字段名不同，但蜜罐内部应统一建模，再按 persona 输出。

**语言 ID 差异（易错）：**

- HUSTOJ 使用语言字符串/语言表（如 `C`、`C++`、`C++11`、`Pascal`、`Java`、`Python3`），不是 Judge0 的数字 ID。
- QingdaoU 的 `/api/problem` 返回可用语言列表；judge 请求使用语言名/代码，前后端可能映射。
- DOMjudge 用 `language_id`，必须从 `/api/v4/contests/{cid}/languages` 或全局 `/api/v4/languages` 获取。
- DMOJ 用语言 code（如 `CPP17`、`PY3`），可从 `/api/v2/languages` 获取。
- Hydro 用语言名字符串（如 `cc.cc17`、`py.py3` 等，随版本/配置）。
- Judge0 用数字 `language_id`，CE 与 Extra CE 表不同；必须以 `GET /languages` 为准。
- Codeforces 用内部 `programmingLanguage` 字符串（如 `GNU C++17`），不是公开数字枚举。

> 仿真时不要把一个系统的语言 ID 直接复用到另一个系统；这会让熟悉 OJ 的攻击者立刻识破。应当按 persona 返回其真实语言列表，并对未知 `language_id` 返回符合该系统风格的校验错误。

### 2.14 Verdict 与认证速查

#### Verdict 对照

| 系统 | AC | WA | TLE | MLE | RE | CE | 其他 |
|---|---|---|---|---|---|---|---|
| HUSTOJ | 4 | 6 | 7 | 8 | 10 | 11 | 5=PE、9=OLE；0–3 中间态 |
| Qingdao judge-server | 0 | -1 | 1/2 | 3 | 4 | 6 | 5=System Error |
| DOMjudge | AC | WA | TLE | MLE | **RTE** | CE | PE、OLE、NO、EO |
| Hydro | **1** | 2 | 3 | 4 | 6 | 7 | 5=OLE、8=SE；20/21/22 进行中 |
| UOJ | Accepted | Wrong Answer | Time Limit Exceeded | Memory Limit Exceeded | Runtime Error | Compile Error | Judgement Failed 等字符串 |
| DMOJ | AC | WA | TLE | MLE | RTE | CE | OLE、**IR**、IE、AB |
| Judge0 | **3** | 4 | 5 | 无独立 MLE | 7–12 | 6 | 1/2 进行中、13/14 内部错误 |
| Codeforces API | **OK** | WRONG_ANSWER | TIME_LIMIT_EXCEEDED | MEMORY_LIMIT_EXCEEDED | RUNTIME_ERROR | COMPILATION_ERROR | SKIPPED、TESTING、REJECTED 等 |
| CMS | AC | WA | TLE | MLE | RE | CE | PE、score/subscore |

> **常见错误清单：**
> - 把 HUSTOJ 的 `4` 当 WA。
> - 把 Hydro 的 `1` 当 Waiting。
> - 把 DOMjudge 的 `RTE` 写成 `RE`，或用 `verdict` 字段而不是 `judgement_type_id`。
> - 把 DMOJ 的 `IR` 合并进 `RTE`。
> - 给 Codeforces API 返回 `AC` 而不是 `OK`。
> - 把 Judge0 的 `3` 当 WA。
> - 在 testlib 中把 `_fail` 当选手 WA；`_fail` 是题包/checker 错误。

#### 认证对照

| 系统 | Web 认证 | API/判题认证 | 默认/初始凭据 | CSRF/验证码 |
|---|---|---|---|---|
| HUSTOJ | PHP Session | 无公共 API；judge 用 MySQL 凭据 | `admin` 注册成管理员；旧 DB root/root | 表单可能有验证码，CSRF 弱 |
| QingdaoU | Django Session | JWT Bearer；judge token | 旧版 `root/rootroot`；judge `CHANGE_THIS` 常见 | Admin CSRF；登录 API 可能例外 |
| DOMjudge | Session | HTTP Basic | 用户名 `admin`，密码在 secret 文件 | Web CSRF；API 无 CSRF |
| Hydro | Session Cookie | judge WS Bearer `COOKIE_SID` | 无默认；CLI 设超管 | 登录/表单 CSRF 视主题 |
| UOJ | PHP Session | judger socket 密码 | 首个注册用户常为 admin | 视版本 |
| DMOJ | Django Session | API Bearer token；judge name/key | 无默认；`/admin/judge/` 配置 | Django CSRF |
| Judge0 | 无管理 UI | `X-Auth-Token` / `X-Auth-User` | 生产应设置 `AUTHN_TOKEN` | API 无 CSRF |
| CMS | Session | 无公开 REST；内部 RPC | 无默认，`cmsAddAdmin` 创建 | 登录 CSRF |
| JNOJ | Yii Session | judge 配置 token | 旧版 `admin/123456` | Yii CSRF |
| HOJ | Spring Session/JWT | judge token | 部署时设置 | 视版本 |

---

## 三、项目目录

### 3.1 OJ 平台

| # | 项目 | 技术栈 | 典型端口 | 角色 | 冷门度/备注 |
|---|---|---|---|---|---|
| 1 | HUSTOJ | PHP/C++/MySQL | 80；Docker 8080；3306 | 学校 OI 主力 | 主流，fork 极多 |
| 2 | HUSTOJ Neo | Laravel 6/PHP/MySQL | 8000；3306 | HUSTOJ 新版 Web | 旧版判题未升级，部署少 |
| 3 | QingdaoU OnlineJudge | Django/Vue/Python judge | 80→8000；8080；5432/6379 | 高校 OJ | 主流，API 完整 |
| 4 | DOMjudge | PHP/Symfony/MariaDB | 80；Docker 12345；3306 | ICPC CCS | 主流，标准 API |
| 5 | HydroOJ | Node/TS/MongoDB | 8888；5050；27017；2019 | 现代中文 OJ | 主流，WebSocket judge |
| 6 | UOJ | PHP/MySQL/C++ judger | 80；2333；3306 | 高端中文 OI | 主流，无 REST |
| 7 | QOJ | 闭源 UOJ 衍生 | 80/443 | OI/Universal Cup | 高知名度，闭源 |
| 8 | SYZOJ | Node/TS/MariaDB/Redis/RabbitMQ | 5283/80；5672 | 中文 OJ | 老牌，维护少 |
| 9 | SYZOJ NG | Rust/TS/MinIO | 80；9000 | 新一代 SYZOJ | 冷门，demo 为主 |
| 10 | Vijos vj4 | Python/MongoDB/RabbitMQ | 8888；27017；5672 | 中文 OJ | 老牌，jd4 重沙箱 |
| 11 | LibreOJ | Node/TS/MariaDB/Redis/MinIO | 80；2002；3000；9000 | 中文 OI | 主流，无官方 Docker |
| 12 | LLMOJ | LibreOJ fork/systemd | 80；2002；2020；13306；16379；19000/19001 | 中文 OI | 较新，分布式判题 |
| 13 | DMOJ | Django/Python judge | 80/8000；9999；9998 | 国际 OJ | 主流，API v2 |
| 14 | Judge0 | Ruby on Rails API + isolate worker | 2358；5432；6379 | 代码执行 API | 主流，源码捕获价值高 |
| 15 | CMS | Python/PostgreSQL/isolate | 8888/8889/8890；5432 | IOI/ICPC | 主流，三端口易混 |
| 16 | HOJ（Hcode） | Spring Cloud/Vue/go-judge | 80；6688；8848；8088；5050 | 高校 OJ | 中文，非 hihoCoder |
| 17 | JNOJ | PHP/Yii 或 Go/React | 80；8092/8093；8333；3306 | 高校 OJ | 中文，v1/v2 差异大 |
| 18 | YOJ（Ya Online Judge） | Spring Boot/Vue/Docker sandbox | 8080；3000 | 教学 OJ | 冷门，多同名项目 |
| 19 | YaOJ（super-yaoj） | Go judgeserver | 无固定 | 评测核心 | 冷门 |
| 20 | MOJ（CD-MOJ） | nginx/FastCGI/judged | 80 | 巴西教学 OJ | 冷门，与 LLMOJ 无关 |
| 21 | e-olymp | 云平台/gRPC/REST | 443 | 国际 OJ 云 | 主流国际，非自托管 |
| 22 | Codeforces/Polygon 风格 | 闭源 | 443 | 国际竞赛 | 主流，API 签名 |
| 23 | 洛谷 | 闭源商业 | 443 | 中文 OI 社区 | 主流 |
| 24 | 牛客 | 闭源商业 | 443 | 竞赛/招聘 | 主流 |
| 25 | 计蒜客 | 闭源商业 | 443 | 课程/竞赛 | 中文 |
| 26 | 一本通 YBT | 自研/PHP 系（待核） | **8088** | 中文题库 | 端口标志性强 |

### 3.2 评测机/沙箱

| # | 项目 | 形态 | 端口 | 说明 |
|---|---|---|---|---|
| 27 | HUSTOJ `judged`/`judge_client` | C++ daemon + MySQL/UDP | 3306；1536/udp | 轮询 DB，编译运行本地代码 |
| 28 | QingdaoU judge-server | Python HTTP | 8080 | 接收 backend `/judge` 派发 |
| 29 | DOMjudge judgehost | `judgedaemon` + cgroup | 出站 | 轮询 domserver，privileged |
| 30 | Hydro judge | Node/WS + go-judge | 出站；5050 | `/judge/conn`，状态码特殊 |
| 31 | UOJ judger | C++/socket | 2333 | 自定义 socket，`judger_info` |
| 32 | DMOJ judge-server | Python | 9999/9998 | 连站点 bridge |
| 33 | go-judge | Go HTTP/gRPC | 5050/5051 | `/run`、`/file`、`/ws` |
| 34 | isolate | C++ CLI sandbox | 无 | CMS/传统评测使用 |
| 35 | testlib | C++ header | 无 | checker/validator/interactor |
| 36 | LemonLime | Qt/C++ 桌面 | 无 | OI 本地评测 |
| 37 | Cena | Pascal/Windows 桌面 | 无 | 老式 OI 本地评测 |
| 38 | Arbiter | NOI Linux 官方评测 | 无 | `.result` 文件 |

- **Judge0 worker（内部组件，见 JSON）**：从 Postgres/Redis 队列取任务，用 isolate 执行；无入站端口，不应暴露。蜜罐仅识别其状态码与配置，不执行。
- **CMS 的 isolate/ScoringService**：内部 RPC/子进程，不暴露公网；只在 8889 管理端做 Web 外观。

### 3.3 赛制/题包/榜单

| # | 项目 | 说明 |
|---|---|---|
| 39 | ICPC CCS Contest API | `/contests/{id}/...`、NDJSON event feed、scoreboard |
| 40 | ICPC Problem Package Format | `problem.yaml` + data/submissions/validators |
| 41 | problemtools | `verifyproblem`、`problem2domjudge` 等 |
| 42 | CMS | 8888/8889/8890，IOI 赛制 |
| 43 | DOMjudge | 80，ICPC 赛制，API + jury |
| 44 | ICPC Live / CDS（可选） | 消费 CCS API/DOMjudge/DMOJ 榜单的直播系统 |

### 3.4 镜像、依赖、默认端口与资源估算

> 资源为“真实软件小规模运行”的估算，不是蜜罐仿真的开销。蜜罐只保留 fixture，应控制在 512 MB/0.5 CPU 量级，不启动下列数据库或判题沙箱。

| 项目 | 典型镜像/部署 | 默认端口 | 必要依赖 | 真实资源估算 | 备注 |
|---|---|---|---|---|---|
| HUSTOJ | `registry.gitlab.com/mgdream/hustoj`；Docker Hub `hustoj/hustoj`（社区命名需核对）；`tangramor/hustoj` | 80；Docker 8080；MySQL 3306 | PHP、MySQL/MariaDB、judge 编译环境 | 1–2 vCPU / 1–2 GB | 单镜像包含 Web/DB/judge；生产建议分离 |
| QingdaoU | `qingdaou/oj-backend`、`qingdaou/oj-judge-server`；`qingdaou/onlinejudge` 为常见简称；OnlineJudgeDeploy compose | 80→8000；443→1443；judge 8080；PG 5432；Redis 6379 | PostgreSQL、Redis、Python/Django | 2 vCPU / 2 GB+ | 后端、前端、judge 分容器 |
| DOMjudge | Docker Hub `domjudge` 组织：`domjudge/domserver`、`domjudge/judgehost`（`domjudge/domjudge` 常被用作搜索别名） | 80；Docker 12345；MariaDB 3306 | PHP/Symfony、MariaDB、judgehost cgroup | 1 vCPU / 1 GB（server）+ judgehost | domserver 与 judgehost 版本必须匹配 |
| HydroOJ | `hydrooj/hydrooj`；官方 setup.sh + Caddy | 8888；80/443；5050；2019 | Node.js、MongoDB、go-judge、Caddy | 1–2 vCPU / 1–2 GB | 必须支持 WebSocket Upgrade |
| UOJ | `universaloj/uoj-system` | 80；judger 2333；MySQL 3306 | PHP、MySQL、C++ judger | 1 vCPU / 1 GB | 首次注册常为 admin |
| SYZOJ | `syzoj/syzoj`；`syzoj/syzoj-compose` | 5283；80；MariaDB 3306；Redis 6379；RabbitMQ 5672 | Node.js、MariaDB、Redis、RabbitMQ、judge | 1 vCPU / 1 GB | judge_token 为关键凭据 |
| Vijos | `vijos/vj4`、`vijos/jd4` | 8888；MongoDB 27017；RabbitMQ 5672 | Python、MongoDB、RabbitMQ、privileged jd4 | 1 vCPU / 1 GB | jd4 需 Linux 5.19+ |
| LibreOJ | 无官方镜像；Node 后端 + Vite 前端 + Nginx | 80；2002；3000；MariaDB 3306；Redis 6379；MinIO 9000 | Node.js、MariaDB、Redis、MinIO | 1–2 vCPU / 1 GB | 不要声称官方 Docker |
| LLMOJ | `install.zh-CN.sh` systemd | 80；2002；2020；13306/16379/19000/19001 | MariaDB、Redis、MinIO、systemd | 2 vCPU / 2 GB | 不支持受限 Docker/LXC |
| DMOJ | `dmoj/judge-tier1` 等；站点自行部署 | 80/443；8000；bridge 9999；judge API 9998 | Django、PostgreSQL、Redis/Celery、judge | 2 vCPU / 1–2 GB | 9999 是站点侧 bridge |
| Judge0 | `judge0/judge0` + worker | 2358；PG 5432；Redis 6379 | PostgreSQL、Redis、isolate、cgroup | 2–4 vCPU / 4 GB | worker 重，蜜罐绝不执行 |
| CMS | 官方开发 Docker/compose；社区 `cms-dev/cms` | 8888/8889/8890；PG 5432 | Python、PostgreSQL、isolate | 2 vCPU / 2 GB | 三端口必须分开 |
| go-judge | `criyle/go-judge` | 5050；gRPC 5051 | cgroup、privileged、shm | 1 vCPU / 512 MB+ | `/run` 是执行入口 |
| HOJ | HOJ-Deploy；阿里云 `hcode/*` 镜像 | 80；6688；8848；3306；6379；8088；5050 | Spring Cloud、MySQL、Redis、Nacos、go-judge | 2–4 vCPU / 4 GB | 分布式部署，端口多 |
| JNOJ | v1 LNMP；v2 docker-compose + SeaweedFS | 80；8092/8093；8333；3000；3306 | PHP/Yii 或 Go/React、MySQL、SeaweedFS | 1–2 vCPU / 1–2 GB | v1/v2 差异极大 |
| YBT | 无公开镜像 | 8088 | 未知（PHP 系可能） | 无法估算 | 只做 Web persona |
| 洛谷/牛客/计蒜客 | 闭源云服务 | 443 | 不可自托管 | 不适用 | 只能做外观与登录诱饵 |

**Nginx/路径提示：**

- HUSTOJ：Web 根常为 `/home/judge/src/web`，Nginx/Apache 直接指向该目录；`/admin/` 是同目录子路径。
- QingdaoU：Nginx 反代 `http://127.0.0.1:8000`，静态资源由前端容器提供；`/admin` 是 Django，不是静态目录。
- DOMjudge：web 根通常在 `/opt/domjudge/domserver/webapp/public`；API 与 `/public` 榜单同域。
- Hydro：Caddy 反代 `127.0.0.1:8888`；必须 `Upgrade`/`Connection` 头支持 WebSocket。
- UOJ：Nginx fastcgi 到 PHP；`/opt/uoj/web` 为应用目录，judger 在 `/opt/uoj/judger`。
- LibreOJ：Nginx 把 `/api/` 反代到 2002，前端静态文件由 3000 构建产物提供。
- JNOJ：v1 Nginx root 指向 `jnoj/web`，Yii rewrite；v2 前端/后端分离。

---

## 四、面板/端点矩阵

| Persona | 登录/注册 | 题目/提交 | 状态/榜单 | 管理/上传 | API/判题 | 备注 |
|---|---|---|---|---|---|---|
| **HUSTOJ** | `/login.php`、`/register.php` | `/problemset.php`、`/problem.php?id=`、`/submitpage.php?id=` | `/status.php`、`/status-ajax.php`、`/ranklist.php`、`/contestrank.php` | `/admin/`、`/admin/problem_import_xml.php`、`/admin/contest_add.php` | 无 REST；`judged` 走 3306/1536 | 默认 PHP 模板；数字 verdict |
| **HUSTOJ Neo** | Laravel `/login` | `/problems`、`/problem/{id}` | `/status`、`/contest` | `/admin` | Laravel 路由 | 端口 8000；旧判题 |
| **QingdaoU** | `/login`、`/register`、`/api/login` | `/problem/{id}`、`/api/problem`、`POST /api/submission` | `/status`、`/rank`、`/api/submission/{id}` | `/admin`（Django） | JWT `/api`；judge 8080；heartbeat | 默认 root/rootroot 仅诱饵 |
| **DOMjudge** | `/team`、`/jury` | `/public`、API problems | API submissions/judgements/scoreboard | `/jury`、`/api/v4` | Basic；`/api/v4/contests/{cid}/submissions` | `judgement_type_id` |
| **HydroOJ** | `/login`、`/register` | `/p`、`/p/{pid}`、`/record` | `/record/{rid}`、`/ranking` | `/admin`、`/manage`、`/d/{domain}` | WS `/judge/conn`；`/status` | 1=AC；无稳定 `/api` |
| **UOJ/QOJ** | `/login`、`/register` | `/problems`、`/problem/{id}`、`/submission` | `/submission/{sid}`、`/ranklist` | `/admin` | TCP 2333 judger | 首个用户常为 admin |
| **SYZOJ** | `/login`、`/register` | `/problem/{id}`、`/submission` | `/ranklist`、`/submission/{id}` | `/admin` | `/api/...` 内部；judge token | 5283 常见 |
| **Vijos** | `/login`、`/register` | `/p/{pid}`、`/s/{sid}` | `/c/{cid}`、榜单 | `/admin` | jd4 出站；CLI 建号 | 8888；Mongo |
| **LibreOJ** | `/login`、`/register` | `/p/{pid}`、`/submission` | `/ranklist`、`/submission/{sid}` | 管理/角色 | `/api` + health | 后端 2002 |
| **DMOJ** | `/accounts/login/` | `/problem/{code}`、`/contest/{key}` | `/submission/{id}`、`/api/v2/...` | `/admin/judge/` | API v2 Bearer；9999 bridge | 9999 是站点侧 |
| **Judge0** | 无 | `/submissions` | `/submissions/{token}` | 无 | `X-Auth-Token`；`/languages` | 3=AC |
| **CMS** | CWS `:8888/login` | CWS tasks/submission | CWS ranking；`:8890` | AWS `:8889` | 无公开 REST | 三端口分离 |
| **HOJ** | `/login`、`/register` | `/problem/{id}`、`/contest/{id}` | `/submission/{id}`、`/ranking` | `/admin` | 后端 6688；judge 8088；5050 | 非 hihoCoder |
| **JNOJ** | Yii `/site/login` | `/problem/view?id=`、`/contest/view?id=` | `/status`、`/rank` | 后台 | judge `config.ini`；v2 API 8092/8093 | admin/123456 仅旧版诱饵 |
| **YOJ** | `/login` | `/problem`、`/submission` | `/status` | `/admin` | 无标准 | 多同名项目 |
| **YBT** | 登录/注册 | 题库/题目/提交 | 状态/排名 | 未知 | 无公开 API | 8088 端口 |

---

## 五、蜜罐仿真建议

### 5.1 架构接入

建议新增 `hp/sim/oi.py`（或按规模拆为 `oi_web.py`、`oi_judge.py`、`oi_data.py`），复用 `hp/sim/v3common.py` 的 `send/j/html/login_page/fields/capture_token`，在 `sim/__init__.py` 的注册阶段调用 `register(REG)`。关键设计：

1. **端口注册**：80/443/8080/8000/8888/8088/2358/5050/9999/9998/2333/12345/8889/8890 等注册 OI handler；1536/udp 注册 HUSTOJ judge 通道。
2. **Host/path 消歧**：同一端口承载多个 persona 时，按 `Host`、Cookie 名、路径前缀、`Server`/`X-Powered-By`、`Allow` 方法、`Content-Type` 选择。选择结果按来源 IP + Host 固定 TTL，保证攻击者全程看到同一系统。
3. **persona 状态**：每个 source persona 生成确定性种子（`HMAC(secret, src_ip + host + day)`），派生用户、题目、提交、时间戳、榜单；避免每次请求都变。
4. **无真实后端**：不启动 MySQL/Postgres/Mongo/Redis，不连接真实 65530–65533，不加载 Docker socket；全部内存 fixture。
5. **统一事件**：登录、提交、上传、API token、判题心跳、SSRF 尝试、WebSocket 升级均走 `ctx.session.emit`，并写入证据链。

### 5.2 Web personas 清单

#### Persona A：中国学校 HUSTOJ（最高优先级）

- 端口：80（默认）/8080（Docker 外观）。
- 视觉：`bshark` 或 `flat-ui` 风格；左上角校徽/“XX 中学信息学奥赛训练平台”；导航：首页、题库、比赛、提交、状态、排名、帮助、登录。
- 页面：
  - `/index.php`：公告“2026 年 CSP-J/S 第一轮模拟赛报名”、最近比赛、统计。
  - `/problemset.php`：20–80 道题，ID 1000–1079，标题含“A+B Problem”“区间求和”“NOIP 2018 铺设道路”“树状数组模板”。
  - `/problem.php?id=1001`：题面、样例、时间/内存限制、标签、提交按钮。
  - `/submitpage.php?id=1001`：语言下拉（C、C++、C++11、C++14、C++17、Pascal、Java、Python3）、源码 textarea、验证码（可选）。
  - `/status.php`：分页提交，显示 `Accepted/Wrong Answer/...` 与用户、题目、语言、时间、内存。
  - `/ranklist.php`：校内用户榜单。
  - `/admin/index.php`：需要管理员会话；菜单含题目管理、比赛管理、用户管理、权限管理、公告、数据库更新。
  - `/admin/problem_import_xml.php`：XML 题包上传；`/admin/problem_add.php`：测试点 ZIP 上传。
  - `/include/db_info.inc.php`：不要真的暴露可用 PHP；可返回合成注释或 403，模拟“配置泄露”需要谨慎（高价值诱饵）。
- 诱饵：
  - 管理员账号 `admin/admin` 或 `root/root`，概率性登录成功；成功后显示管理菜单和“测试数据导入”表单。
  - 数据库配置含 `jol`、`oj_user`、合成密码；可放置 `db_info.inc.php.bak`、`/backup/contest_2025.sql`（仅合成数据，禁止真实 SQL 执行）。
  - 测试数据 ZIP 命名 `NOIP2025_day1_testdata.zip`，内含唯一 `lure_id` 文件名；捕获上传即高价值。
- 判题反馈：提交后先 `0 Waiting`，1–3 秒后变 `1 Compiling`，再 `3 Judging`，最终按确定性规则给 4/6/7/8/10/11；状态按钮轮询 `/status-ajax.php`。
- 反指纹：PHP 7.4/8.1 `X-Powered-By: PHP/7.4.33`、Apache/2.4 或 nginx；`PHPSESSID`；错误页输出 PHP warning 风格；中文文案。

#### Persona B：QingdaoU 高校 OJ

- 端口：80 或 8080（`8080:8000` 外观）。
- 视觉：Vue SPA，深色/蓝色导航，`Online Judge` 标题，题目/比赛/状态/排名/关于；`/admin` 是 Django Admin 风格（紫色/绿色）。
- 页面：`/api/login` 返回 `{error:null,data:{access_token,refresh_token}}` 风格；`/api/problem` 分页；`/status` 表格；`/admin` 登录。
- 诱饵：`root/rootroot` 管理员；`TOKEN=CHANGE_THIS`；`/api/judge_server_heartbeat/` 接受 `service_url` 但不请求。
- 判题机：8080 端口返回 `{"code":0,"data":{...}}` 的 judge-server 外观；捕获 `src`、`language`、`test_case_id`、`max_cpu_time`、`max_memory`、`spj`。
- 反指纹：Django `sessionid`、`csrftoken`；`Server: nginx`；DRF 错误格式 `{"detail":"..."}` 或 `{"non_field_errors":[...]}`；Admin 登录页有 CSRF。

#### Persona C：HydroOJ 现代中文 OJ

- 端口：8888；可选 80/443 Caddy 外观。
- 视觉：Hydro 默认主题，域切换器、题目/比赛/训练/讨论/记录/排名；中文 UI；MathJax/KaTeX 题面。
- 页面：
  - `/` 首页公告、推荐题目、最近提交。
  - `/d/system` 域首页。
  - `/p/1001` 题面；`/contest/1` 比赛；`/record/1` 提交详情；`/ranking` 榜单。
  - `/login`、`/register`。
  - `/judge/conn`：WebSocket 升级，检查 `Authorization: Bearer ...`，记录 token 后保持连接；可发送 `next` 帧要求判题，再返回伪造 `end` 帧。
  - `/status`：`{"status":"ok"}` 或版本信息。
- 诱饵：首个注册用户可被提示“请联系管理员设置超级管理员”；伪造 `/admin` 和 `/manage` 页面；judge token 形式 `Bearer <session>`。
- 状态：1=AC、2=WA、3=TLE、4=MLE、6=RE、7=CE；前端可能有中文“答案正确/答案错误/时间超限/内存超限/运行错误/编译错误”。

#### Persona D：DOMjudge ICPC

- 端口：80 或 12345（Docker 外观）。
- 视觉：DOMjudge 公共榜单/队伍界面；顶部 `DOMjudge` logo；`/public` 榜单按 balloon 颜色；`/team` 登录；`/jury` 管理。
- API：`/api` 返回版本；`/api/v4/contests` 返回示例比赛 `practice`/`main`；`/api/v4/contests/main/problems` 返回 A–M 题；`/api/v4/contests/main/scoreboard` 返回榜单；`/api/v4/contests/main/event-feed` 返回 NDJSON（可流式）。
- 认证：Basic；`admin` + 诱饵密码；`judgehost` + 随机密码；`/api/doc` 模拟文档页。
- 诱饵：`restapi.secret` 下载路径（合成内容）、`initial_admin_password.secret`；但不要真的暴露文件系统。
- 提交：`POST /api/v4/contests/main/submissions` multipart，返回 `{"submission_id":"1024"}`；随后 `/judgements` 出现 `AC`/`WA`/`RTE`。
- 反指纹：`Server: nginx`；DOMjudge 页面 CSS/JS 路径；`judgement_type_id` 字段；时间使用 contest time（`HH:MM:SS`）。

#### Persona E：UOJ/QOJ 高端 OI

- 端口：80/443。
- 视觉：UOJ 简洁页面，题目/比赛/提交/排名/讨论/博客；中文题面，MathJax；QOJ 可加 Universal Cup 标识。
- 页面：`/problem/1`、`/contest/1`、`/submission/1`、`/user/{name}`、`/login`、`/register`、`/admin`。
- 诱饵：首个注册用户自动 admin 的提示；UOJ 风格 `judger_info` 泄露页（合成）；题目包含 NOI/THU/ICPC 风格。
- 判题：2333 TCP 接受连接，读取 `JUDGER_NAME`/`JUDGER_PASSWORD`/`SOCKET_PASSWORD` 类似字段，返回伪造注册成功；不要实现真实 socket 协议执行。
- 反指纹：UOJ 的 HTML 结构、`uoj` 静态资源路径、PHP session、无 `/api`。

#### Persona F：Judge0 执行 API

- 端口：2358。
- 视觉/响应：JSON API；根路径可返回 API 信息；`/languages` 返回 20–40 种语言；`/statuses` 返回 1–14。
- 认证：若请求带 `X-Auth-Token`，捕获；`/authenticate` 返回 200；无 token 时也可返回 200（模拟未启用认证），诱导继续提交。
- 提交：`POST /submissions?base64_encoded=false&wait=true` 返回：
  ```json
  {"token":"...","stdout":"...","stderr":null,"compile_output":null,
   "message":null,"status":{"id":3,"description":"Accepted"},
   "time":"0.012","memory":1024}
  ```
  源码字段捕获；`callback_url` 只记录，不请求。
- 语言 ID：返回与官方 CE 接近的列表，但**不要依赖固定 ID**；记录客户端提交的 `language_id` 和 `source_code`。
- 反指纹：`X-Auth-Token`、`Content-Type: application/json`、Rails 风格错误；`wait` 参数；`base64_encoded`。

#### Persona G：DMOJ

- 端口：80/8000。
- 视觉：DMOJ 深色/简洁页面，Problem/Contest/Submission/User；英文为主。
- API：`/api/v2/contests`、`/api/v2/problems`、`/api/v2/submissions` 返回 `{has_more, objects}`；`/api/v2/submission/{id}` 返回 cases。
- 诱饵：API token 在用户设置页；`/admin/judge/` 显示 judge 列表；bridge 9999 接受 judge 连接并记录 name/key。
- 判题：9999 站点 bridge 可发送伪造任务帧；9998 judge API 返回版本/状态。
- 反指纹：Django CSRF、`sessionid`、`/accounts/login/`、DMOJ 静态资源。

#### Persona H：YBT / 洛谷 / 牛客外观

- **YBT 8088**：朴素 HTML，题库列表、题目详情、提交、状态、排名；中文；端口 8088；适合作为“扫描到 8088 就以为是别的一本通”的高辨识度陷阱。
- **洛谷/牛客 443**：现代 SPA，登录/验证码/题目/比赛；只做外观与登录捕获，不实现完整业务；Host 必须匹配 `luogu.com.cn`/`nowcoder.com` 才启用，避免证书/域名不一致导致低可信。
- 诱饵：学生账号、学校、题解、比赛报名；不要收集真实第三方个人信息。

### 5.3 判题机/守护进程仿真

#### 5.3.1 站点侧 HTTP judge API

| 目标 | 端口 | 行为 |
|---|---|---|
| QingdaoU judge-server | 8080 | `POST /judge` 读取 `src`/`language`/`test_case_id`/limits，返回合成 `code:0,data:{result:0,...}`；`POST /compile_spj` 捕获 checker 源码 |
| go-judge | 5050 | `POST /run` 解析 `cmd.args`、`files`、`copyIn`，记录命令/源码；返回 `status:"Accepted"`、`time`、`memory`、`files`；`/file` 捕获上传文件 |
| Hydro judge | 5050/WS | `/judge/conn` WebSocket 升级，记录 Bearer；伪造 `next`/`end` 帧；测试数据 POST 捕获 ZIP |
| DOMjudge judgehost | 出站 | 不监听；仿真 domserver，让“judgehost”注册到 `/api/v4/judgehosts...`，记录 Basic 凭据与 `DAEMON_ID` |
| DMOJ bridge | 9999 | 站点侧 TCP；接受连接，记录 judge name/key；发送伪造 judging 任务；9998 提供 judge API 外观 |

#### 5.3.2 原始 TCP/UDP

- **UOJ judger 2333/tcp**：接受连接，读取长度前缀/文本握手；记录 `JUDGER_NAME`、`JUDGER_PASSWORD`、`SOCKET_PASSWORD` 等字段；返回“registered”或伪造任务。不要实现真实执行协议；未知帧原样记录并安全关闭。
- **DMOJ 9999/tcp**：接受 TCP，读取长度前缀握手；记录 judge 名称、key、版本、能力；返回伪造任务包；保持心跳。若协议不明，至少记录前 4 KB 原始字节并回复可解析的 ACK，避免暴力扫描器立即断开。
- **HUSTOJ 1536/udp**：接受 UDP 数据报，记录源 IP、载荷、疑似用户名/题目 ID；回复伪造状态或 ACK。不要连接 MySQL 或执行编译。
- **CMS 内部 RPC**：不暴露公网；仅在 8889 管理端做 Web 仿真，不实现 ScoringService RPC。

#### 5.3.3 判题反馈状态机

推荐统一内部状态：

```
QUEUED -> COMPILING -> RUNNING -> JUDGING -> FINISHED
```

- 时间：0–2 s 进入 COMPILING；1–4 s 进入 RUNNING；3–8 s 终态。
- 终态选择：按 `HMAC(secret, source_code + pid + user)` 取模，权重建议 AC 25%、WA 40%、TLE 15%、MLE 5%、RE 10%、CE 5%；管理员/高价值用户可稍高 AC，诱导继续交互。
- 每测试点：生成 `case_id`、`status`、`time`、`memory`、`score`；部分分题生成子任务汇总。
- 编译错误：返回伪 GCC/Clang 报错（含行号、`error:`），但**绝不调用编译器**。
- 语言：C/C++/Java/Python/Pascal/Go/Rust；不要真的编译。
- API 字段：同时提供 `status`（数字）和 `status_display`/`verdict`（字符串）以兼容不同客户端，但每个 persona 的主字段要符合其真实系统。

### 5.4 提交捕获与证据模型

**Web 表单捕获字段：**

- 身份：`username`、`password`、`email`、`school`、`team_name`、`phone`、`student_id`、`real_name`
- 提交：`pid`、`cid`、`language`/`lang`、`code`/`source`/`source_code`、`csrf_token`、`captcha`
- 上传：文件名、MIME、大小、SHA-256、ZIP 中央目录、测试点数量、是否含 checker/validator
- 请求上下文：源 IP、Host、UA、Referer、Cookie、Authorization、X-Forwarded-For、时间

**建议事件：**

| 事件 | 触发 | 关键字段 |
|---|---|---|
| `OJ_LOGIN` | 登录表单/API | persona、username、password、success、src_ip |
| `OJ_REGISTER` | 注册 | 用户名、邮箱、学校、IP |
| `OJ_SUBMIT` | 提交 | pid、language、code_hash、code_len、src_ip |
| `OJ_UPLOAD` | 测试数据/题包 | filename、size、sha256、archive_type、lure_id |
| `OJ_API_KEY` | Bearer/Basic/X-Auth-Token | token_prefix、token_len、endpoint、persona |
| `OJ_JUDGE_HEARTBEAT` | heartbeat/WS 注册 | service_url、judge_name、token、user_agent |
| `OJ_SSRF_ATTEMPT` | 回调 URL/heartbeat service_url | target_url、scheme、host、port、is_metadata_ip |
| `OJ_WEBSOCKET` | `/judge/conn` | path、auth_header_present、messages、close_code |
| `OJ_ADMIN_ACTION` | 管理员上传/改题/改用户 | action、object_id、payload_hash |

**凭据复用：** 将 OJ 登录密码/数据库密码/judge token 注册到现有 CBPI 与 `DECEPTION / credential_reuse`，与其他服务联动；不要明文写入普通日志，按现有加密策略处理。

### 5.5 上传/测试数据处理

1. **绝不直接解压到磁盘。** 先读 ZIP 中央目录，限制条目数（如 ≤ 2000）、单文件（≤ 32 MB）、总解压（≤ 256 MB）、压缩比（≤ 100:1）。
2. **拒绝路径穿越**：`../`、绝对路径、盘符、UNC、符号链接/硬链接。
3. **不执行** checker/validator/interactor/可执行文件；只做静态识别（`testlib.h`、`registerTestlibCmd`、`quitf`、`#include`）。
4. **保存原件**为不可执行 blob，文件名随机化；同时保存 SHA-256 与元数据。
5. **识别格式**：
   - HUSTOJ XML/FPS：`<fps`、`<item>`、`<test_input>`
   - DOMjudge/ICPC problem package：`problem.yaml`、`data/secret`、`output_validators`
   - Hydro/Qingdao/SYZOJ ZIP：`*.in`/`*.out`、`testdata/`
   - LemonLime/Cena：`*.in`/`*.out`、`filter`、`src/`
6. **ZIP 炸弹/递归 ZIP**：只记录，不解压；嵌套 ZIP 标记 `nested_archive=true`，不递归。
7. **上传诱饵**：合成 `testdata.zip` 内放唯一 `canary.txt`/`lure_id`；若攻击者后续在别的服务复用文件名，可关联同一攻击者。

### 5.6 假数据与视觉一致性

- **中文学校名**：避免真实学校；使用“星河中学”“云岭实验学校”“启明中学”等合成名。
- **题目**：混合模板题、NOIP 风格题、ICPC 英文题；题面 500–2000 字；样例可运行但不需要真判。
- **用户**：`admin`、`teacher_li`、`student_041`、`OIer_2026`；学校/班级/邮箱合成。
- **提交**：C++ 片段含 `#include <bits/stdc++.h>`、`using namespace std;`、快速 IO；Python/Java 少量；状态分布合理。
- **榜单**：按分数/罚时排序；AC 绿色、WA 红色、TLE 黄色；比赛封榜状态。
- **时间**：最近 30 天；比赛在周末；避免所有时间戳相同。
- **语言/编码**：UTF-8 中文；HUSTOJ 页面可包含 GBK 选项但默认 UTF-8；避免乱码。
- **响应头**：80 PHP persona 用 `Server: nginx`/`Apache` + `X-Powered-By: PHP/...`；Django persona 用 `Server: nginx` + `sessionid`；Hydro 用 Caddy 风格；Judge0 用 JSON API 风格。
- **错误页**：HUSTOJ 输出 PHP warning/404；Django 输出 `Page not found (404)`；DOMjudge 输出其 404；不要全部返回同一模板。

### 5.7 认证与防滥用

- **概率登录**：沿用现有 `auth.success_probability`（默认 35%）；管理员/判题 token 可更高（50–70%），以便观察后续操作。
- **验证码**：本地生成 4 位算术/字符图片或纯文本；答案存 session；可配置“总是通过”以降低攻击者放弃率；不调用外部服务。
- **CSRF**：生成随机 token，校验可选；登录后设置 `csrftoken`/`XSRF-TOKEN`，让攻击者以为可利用。
- **锁定**：同一 IP 10 分钟内最多 30 次登录；超限返回 429 或假验证码，避免日志爆炸。
- **密码重置**：可提供假“发送邮件”页面，捕获邮箱；**绝不发真实邮件**。
- **API token**：任何 Bearer/Basic/X-Auth-Token 都记录；返回伪造 token 时加前缀标识（如 `hp_`）便于追踪，但不要与真实格式完全一致到可被误用。
- **WebSocket**：限制 1 MB/帧、120 s 空闲、最多 3 条并发；不支持二进制大帧；异常关闭记录 close code。

### 5.8 仿真验收标准

- 浏览器访问 80/8080/8888/8000 能看到对应 OJ 的登录、题目、提交、状态、榜单，视觉与真实系统无明显矛盾。
- `curl` 访问 DOMjudge `/api/v4/contests` 返回 JSON；Judge0 `/languages` 返回数组；Hydro `/status` 返回 200。
- HUSTOJ 提交后状态从 0→1→3→4/6/7/8/10/11；刷新状态页可见新记录。
- 管理员登录后可见上传表单；上传 ZIP 被安全保存并产生 `OJ_UPLOAD` 事件，绝无解压执行。
- `/api/judge_server_heartbeat/`、`/judge/conn`、`/run`、9999 bridge 均能捕获 token/源码并产生结构化事件。
- 同一源 IP 在 10 分钟内看到一致的 persona、用户名、题目和榜单。
- 任何请求都不会触发外连、DNS 查询、子进程、编译器或数据库连接。

---

## 六、端口映射建议

### 6.1 推荐映射

| 端口 | 默认 persona | 备选/消歧 | 协议 | 说明 |
|---|---|---|---|---|
| **80/tcp** | HUSTOJ | DOMjudge（Host/`/public`/`/jury`）、UOJ（Host）、YBT（Host） | HTTP | 最大入口；默认中国学校 OJ |
| **443/tcp** | 洛谷/牛客风格 | Hydro/DOMjudge TLS、QOJ | HTTPS | 需合成证书；Host 必须匹配 persona |
| **8080/tcp** | HUSTOJ Docker | QingdaoU（Host/API）、UOJ | HTTP | 扫描量高；默认 HUSTOJ 外观 |
| **8000/tcp** | QingdaoU 后端 | DMOJ 开发、HUSTOJ Neo | HTTP | Django/Laravel 开发端口 |
| **8888/tcp** | HydroOJ | CMS CWS（Host/`/login`）、Vijos | HTTP | 冲突最多，按 Host/路径/Cookie 消歧 |
| **8088/tcp** | YBT | HOJ judge（Host/内部） | HTTP | YBT 高辨识度；HOJ judge 通常内网 |
| **2358/tcp** | Judge0 | 无 | HTTP/JSON | 执行 API |
| **5050/tcp** | go-judge | Hydro judge | HTTP/gRPC/WS | 只读仿真，绝不执行 |
| **9999/tcp** | DMOJ bridge | 无 | TCP 自定义 | 站点侧 bridge，非公网 judge |
| **9998/tcp** | DMOJ judge API | 无 | HTTP | Docker judge API |
| **2333/tcp** | UOJ judger | 无 | TCP 自定义 | 记录注册/密码 |
| **12345/tcp** | DOMjudge Docker | 无 | HTTP | 官方示例映射 |
| **8889/tcp** | CMS Admin | 无 | HTTP | 管理端，高价值 |
| **8890/tcp** | CMS Ranking | 无 | HTTP | 榜单 |
| **1536/udp** | HUSTOJ judge | 无 | UDP | 仅记录/假 ACK |
| **2019/tcp** | Caddy admin | Hydro | HTTP | 低价值，建议仅本机/拒绝 |
| **3000/tcp** | LibreOJ 前端 | JNOJ/YOJ 前端 | HTTP | 开发端口 |
| **3306/tcp** | MySQL persona | OJ 数据库诱饵 | MySQL | 已有 DB 蜜罐；可植入 `jol`/`onlinejudge` 库名 |
| **5432/tcp** | PostgreSQL persona | Qingdao/CMS | PostgreSQL | 已有 DB 蜜罐；可植入 `onlinejudge`/`cms` 库名 |
| **6379/tcp** | Redis persona | OJ cache | Redis | 已有 DB 蜜罐；可植入 OJ 队列键名 |
| **27017/tcp** | MongoDB persona | Hydro/Vijos | MongoDB | 已有 DB 蜜罐；可植入 `hydro`/`vj4` 库名 |
| **5672/tcp** | RabbitMQ persona | SYZOJ/Vijos | AMQP | 队列名 `judge`、`submission` |
| **9000/9001/tcp** | MinIO persona | LibreOJ/SYZOJ NG | S3/HTTP | 仅元数据仿真 |
| **6688/tcp** | HOJ backend | 无 | HTTP/JSON | Spring Boot API |
| **8848/tcp** | Nacos | HOJ | HTTP | 配置中心，高价值但脆弱 |
| **8092/8093/tcp** | JNOJ v2 API/Admin | 无 | HTTP | 开发/生产映射 |
| **8333/tcp** | SeaweedFS/JNOJ | 无 | HTTP | 对象存储 |
| **1443/tcp** | Qingdao HTTPS | 无 | HTTPS | 自签证书 |
| **3690/tcp** | UOJ 旧 SVN | 无 | SVN | 低价值/历史 |

### 6.2 冲突消解规则

1. **先端口，后 Host，再路径，最后 Cookie/UA。**
   - 例：8888 + `Host: hydro.ac` 或 `/d/` → Hydro；8888 + `/login` + CMS 风格表单 → CMS；8888 + `/p/` + Vijos 风格 → Vijos。
2. **同一来源 IP 24 小时内锁定同一 persona**，避免“刷新变成另一个系统”。
3. **Host 不在白名单时使用端口默认 persona**，但页面不要出现真实域名；使用 `oj.local`/`contest.local` 合成域名。
4. **端口 80 优先 HUSTOJ**，因为中文互联网扫描命中率最高；DOMjudge/UOJ 通过 Host 或路径特征切换。
5. **8088 优先 YBT**；HOJ judge 通常只在受控内网，公网 8088 更适合学校题库外观。
6. **不要为同一端口同时返回两个系统的静态资源**；一旦选择，所有 CSS/JS/错误页/Cookie 都保持一致。
7. **TLS 443** 若无法提供匹配证书，优先做“证书错误但页面可访问”的通用 OJ，而不是伪装具体商业域名以免证书不匹配暴露。

### 6.3 保留与排除

- 65530–65533：真实管理服务，**绝不重定向、绝不仿真、绝不让 OI 代码访问**。
- 49/1433/1521：现有高保真后端，OI 仿真不占用。
- 10101/10102：现有 dispatcher 入口，OI handler 只注册具体端口，不绕过 dispatcher。
- 避免在 OI 仿真中监听 22/830 等已被 SSH/NETCONF 占用的端口。
- UDP 除 1536 外，OI 生态没有标准发现协议；不要为 OJ 伪造 mDNS/SSDP。

---

## 七、风险与隔离

### 7.1 执行与沙箱

- **绝不执行**上传的源代码、checker、validator、interactor、shell 脚本、Dockerfile、Makefile。
- **绝不调用** gcc/g++/javac/python/node、`make`、`cmake`、`problemTools`、`isolate`、`go-judge` 的真实执行路径。
- **绝不挂载** Docker socket、宿主 `/proc`、`/sys/fs/cgroup`、`/home/judge` 或真实测试数据目录。
- 蜜罐进程以最小权限运行；OI handler 无 `CAP_SYS_ADMIN`、无 `CAP_NET_ADMIN`；沿用 hp-core 容器限制。

### 7.2 SSRF/回调

- 绝不请求：
  - Qingdao `/api/judge_server_heartbeat/` 的 `service_url`
  - Judge0 `callback_url`
  - go-judge `LocalFile.src` 指向的宿主路径（不打开、不复制）
  - DOMjudge judgehost 的 `DOMSERVER_BASEURL`
  - ICPC event feed 中的 URL、题面图片外链
- URL 解析只做字符串/结构分析；标记云元数据地址（169.254.169.254、fd00:ec2::254、metadata.google.internal）、localhost、内网 RFC1918、Redis/Postgres 端口为 `OJ_SSRF_ATTEMPT`。
- 不对攻击者提供的域名做 DNS 解析；避免 DNS 外带。

### 7.3 上传与解析

- 限制请求体：普通表单 ≤ 2 MB；源代码 ≤ 1 MB；题包/测试数据 ≤ 32 MB；默认拒绝 > 64 MB。
- ZIP：只读中央目录，不递归解压；防 Zip64 炸弹、路径穿越、符号链接、加密 ZIP。
- XML：禁用外部实体（XXE）、DTD、XInclude；只做受限解析。
- JSON：限制深度/键数/字符串长度；拒绝 NaN/Infinity 特殊值。
- 文件名：只保留 basename 的展示副本，实际存储用随机 ID；设置 `Content-Disposition: attachment`，绝不按扩展名执行。
- 上传文件权限 0400/0600，非可执行；不放入 Web 根目录。

### 7.4 Web 安全与反指纹

- 对攻击者提交的源码/题面进行 HTML 转义；禁止把源码作为 HTML 直接渲染（防 XSS 反打蜜罐运维）。
- 设置 CSP、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'self'`。
- 不加载真实第三方 CDN；所有 CSS/JS 本地合成，避免外连和指纹泄露。
- 页面语言、时区、日期格式与 persona 一致；中文站点使用 `Asia/Shanghai`、中文日期；DMOJ 用英文/UTC。
- 不要在所有端口返回同一个 `Server` 头；按 persona 设置。
- 管理后台路径不要与真实服务完全一致到可被自动化利用；但要保留足够真实路径以吸引攻击。

### 7.5 资源与拒绝服务

- 每连接内存/CPU/消息大小上限；HTTP header ≤ 16 KB；body 按上述限制。
- WebSocket 每 IP 并发 ≤ 3；帧 ≤ 1 MB；空闲 120 s 关闭；总连接数 ≤ 256。
- 判题状态机不创建子进程；不 sleep 阻塞 event loop；使用 `asyncio` 定时器。
- 合成榜单/题目使用固定 fixture，不按请求动态生成大数组；分页上限 100。
- 登录失败速率限制；上传并发限制；避免 ZIP 解析 CPU 消耗。
- 监控 `hp_sessions_total`、`OJ_UPLOAD` 大小、WebSocket 数量、event loop lag。

### 7.6 数据与隐私

- 只保留攻击者主动提交的数据；不主动抓取第三方个人信息。
- 密码/token 按现有 CBPI 加密存储；日志只显示前缀/长度；证据包访问受控。
- 合成用户信息明确标记为虚构；避免使用真实学校/真实姓名/真实手机号。
- 保留期限建议 90 天；超期归档或删除；遵循当地法律与授权范围。
- 蜜罐页面不需要“同意条款”；但运营方应保留授权/范围说明，避免被误认为真实服务。

### 7.7 真实服务隔离

- OI 仿真进程不得解析/连接 65530–65533；nftables/网络策略显式阻断。
- 不得通过 OJ 的 SSRF 面访问内网管理面；所有内网地址只记录不请求。
- 不得把 OI 上传目录挂载到真实 Gitea/Grafana 容器；使用独立卷/内存。
- 真实 49/1433/1521 后端不能被 OI 仿真代理或复用凭据。
- 任何“judge token 登录后台”只进入合成状态，不触发真实服务。

### 7.8 法律与欺骗边界

- 仅在自己的 ECS/授权范围内运行；不伪造真实商业站点域名证书。
- 不上传/存储真实未成年人的个人信息；合成学生数据。
- 不提供真实可用的代码执行服务；页面明确但隐蔽地保持蜜罐性质。
- 不主动攻击回源；只记录。
- 若仿冒具体组织（学校/公司），使用明显虚构名称；避免商标/品牌侵权。

---

## 八、参考链接

### HUSTOJ / QingdaoU

- HUSTOJ 主仓库：https://github.com/zhblue/hustoj
- HUSTOJ 安装文档：https://github.com/zhblue/hustoj/blob/master/docs/Install.md
- HUSTOJ 分布式判题：https://github.com/zhblue/hustoj/blob/master/docs/MultiJudge.md
- HUSTOJ Neo：https://github.com/hustoj/hustoj-neo
- HUSTOJ 文档 PDF：https://gitee.com/zhblue/hustoj/raw/23.04.19/wiki/hustoj%E6%96%87%E6%A1%A3%E5%A4%A7%E5%85%A8.pdf
- QingdaoU OnlineJudge：https://github.com/QingdaoU/OnlineJudge
- QingdaoU OnlineJudgeDeploy：https://github.com/QingdaoU/OnlineJudgeDeploy
- QingdaoU docker-compose：https://github.com/QingdaoU/OnlineJudgeDeploy/blob/master/docker-compose.yml
- CVE-2026-5538（QingdaoU heartbeat SSRF）：https://cve.report/CVE-2026-5538

### DOMjudge / ICPC

- DOMjudge：https://github.com/DOMjudge/domjudge
- DOMjudge 文档：https://www.domjudge.org/documentation
- DOMjudge API 手册：https://www.domjudge.org/docs/manual/8.3/api.html
- DOMjudge Docker README：https://github.com/DOMjudge/domjudge-packaging/tree/main/docker
- DOMjudge judgehost Docker：https://hub.docker.com/r/domjudge/judgehost
- ICPC CCS specs：https://github.com/icpc/ccs-specs
- Contest API：https://ccs-specs.icpc.io/
- Contest Package Format：https://ccs-specs.icpc.io/draft/contest_package
- Problem Package Format：https://icpc.io/problem-package-format/
- problemtools：https://github.com/Kattis/problemtools

### Hydro / UOJ / QOJ / 中文 OJ

- Hydro：https://github.com/hydro-dev/Hydro
- Hydro 文档：https://docs.hydro.ac/docs/Hydro/install
- Hydro 判题通信协议：https://github.com/hydro-dev/hydro-dev.github.io/blob/master/content/docs/Hydro/api/judge.md
- Hydro 状态码/RecordModel：https://hydro-plugin-api-reference.pages.dev/backend/models/record-model
- UOJ System：https://github.com/UniversalOJ/UOJ-System
- UOJ 部署指北：https://universaloj.github.io/
- UOJ 多评测机配置：https://universaloj.github.io/post/%E5%A4%9A%E8%AF%84%E6%B5%8B%E6%9C%BA%E9%85%8D%E7%BD%AE.html
- QOJ FAQ：https://qoj.ac/blog/qingyu/blogs/652
- HOJ：https://github.com/HimitZH/HOJ
- HOJ 文档：https://docs.hdoi.cn/deploy/docker/
- JNOJ：https://github.com/shi-yang/jnoj
- JNOJ 文档：https://doc.jisuanya.com/docs/installation/
- 洛谷：https://www.luogu.com.cn/
- 牛客竞赛：https://ac.nowcoder.com/
- 计蒜客：https://jisuanke.com/
- 一本通：http://ybt.ssoier.cn:8088/
- OI Wiki 在线评测平台：https://oi-wiki.org/intro/resources/

### SYZOJ / Vijos / LibreOJ

- SYZOJ：https://github.com/syzoj/syzoj
- SYZOJ Docker Wiki：https://github.com/syzoj/syzoj/wiki/Docker
- SYZOJ NG demo：https://github.com/syzoj/syzoj-ng-demo
- Vijos vj4：https://github.com/vijos/vj4
- Vijos 安装文档：https://vijos.github.io/about-vijos/help/administrator/install/
- Vijos jd4：https://github.com/vijos/jd4
- LibreOJ backend：https://github.com/LibreOJ/backend
- LibreOJ frontend：https://github.com/LibreOJ/frontend
- LLMOJ：https://github.com/houyhlouis/LLMOJ

### DMOJ / Judge0 / CMS / 沙箱

- DMOJ 站点：https://github.com/DMOJ/online-judge
- DMOJ judge-server：https://github.com/DMOJ/judge-server
- DMOJ API 文档：https://github.com/DMOJ/docs/blob/master/docs/site/api.md
- DMOJ judge 安装：https://docs.dmoj.ca/#/judge/setting_up_a_judge
- Judge0：https://github.com/judge0/judge0
- Judge0 API 文档：https://ce.judge0.com/
- Judge0 文档源码：https://github.com/judge0/judge0/blob/master/public/docs.html
- CMS：https://github.com/cms-dev/cms
- CMS 文档：https://cms.readthedocs.io/
- CMS Docker：https://cms.readthedocs.io/en/v1.5/Docker%20image.html
- go-judge：https://github.com/criyle/go-judge
- go-judge API：https://docs.goj.ac/api
- isolate：https://github.com/ioi/isolate
- testlib：https://github.com/MikeMirzayanov/testlib
- OI Wiki testlib：https://oi-wiki.org/tools/testlib/
- LemonLime：https://github.com/Project-LemonLime/Project_LemonLime
- Cena 归档：https://github.com/oi-archive/cena
- Arbiter：https://github.com/leedagee/arbiter-distro

### 国际/商业参考

- Codeforces API：https://codeforces.com/apiHelp
- Codeforces Polygon：https://polygon.codeforces.com/
- e-olymp API：https://docs.eolymp.com/
- e-olymp 认证：https://docs.eolymp.com/docs/authentication
- CD-MOJ：https://github.com/cd-moj
- MOJ 管理文档：https://cl-tcp.moj.naquadah.com.br/docs/ADMIN.html

---

## 九、实施建议（下一步）

1. **先做 4 个 Web persona：** HUSTOJ 80/8080、Qingdao 80/8080、Hydro 8888、DOMjudge 80/12345；复用 `v3common`，一周内可验证。
2. **再做 4 个判题/执行端点：** Judge0 2358、go-judge 5050、Hydro WS `/judge/conn`、Qingdao judge 8080；优先捕获 token/source。
3. **补齐中文生态：** YBT 8088、UOJ 80 + 2333、HOJ 80/8088/6688、JNOJ 80/8092、洛谷/牛客 443 外观。
4. **统一事件与 fixture：** 在 `bus` 中增加 OJ 事件类型；在 `creds` 中注册 judge token/api key；在控制台“蜜罐”页增加 OI persona 状态。
5. **测试：** 浏览器截图、curl 检查 JSON、WebSocket 客户端、ZIP 上传安全测试、SSRF 诱饵测试；确认无子进程/外连。
6. **上线策略：** 先仅 80/8080/8888/8000 灰度，观察扫描量与资源；再开 2358/5050/8088/9999，避免 judge 协议入口被大规模扫描拖垮。
7. **复核：** 所有标注 C 的端点/默认口令在实现前用对应版本源码或本地 Docker（隔离网络）核对；不要上真实实例验证默认口令。

---

**报告结束。** 所有数据为合成/仿真建议；未连接任何外部 OJ、判题机或管理服务。
