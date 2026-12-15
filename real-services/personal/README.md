# Lumen — 普通个人知识库网站

Lumen 是一套工作正常的 Flask 个人工作区，不是刻意设置漏洞的靶场。它有注册登录、笔记搜索与编辑、公开分享、文件上传、个人资料、密码修改、API 令牌和管理员审计。数据全部来自真实功能：首启只预置示例笔记、用户和文件。

## 功能与安全默认值

- PBKDF2-SHA256 密码哈希；登录失败统一提示；限制参数化 SQL；Jinja 自动转义。
- 表单使用 CSRF 校验，Cookie 为 `HttpOnly` + `SameSite=Lax`，可用 `LUMEN_COOKIE_SECURE=1` 启用 Secure。
- 响应带 CSP、禁止 iframe/外链脚本、`nosniff` 和 `no-referrer`。
- 上传最大 8 MB，扩展名白名单，随机存储名，通过附件下载；上传和下载核对用户归属。
- `/api/*` 支持 Bearer 令牌（数据库只存哈希）。显式提交错误或格式不完整的 Bearer 头直接返回 401，不回退到 Cookie 会话。JSON API 拒绝非对象请求体。
- 登录、注册、上传限流；一个 Gunicorn 工作进程。多实例共享限流仍需外置存储。

## 运行与部署

```bash
bash deploy.sh                         # 新容器，不删除已有容器
PUBLISH_ADDR=127.0.0.1 bash deploy.sh  # 默认只绑定宿主机回环
```

脚本要求数据目录是 UID 10001 所有的普通 0700 目录，不跟随符号链接；默认只向本机发布 `127.0.0.1:8099:5000`。要公开访问，需要先完成端口和防火墙规划，再显式设置 `PUBLISH_ADDR=0.0.0.0`；`8099` 已加入 `reserved_ports`，避免被 nftables 重定向到蜜罐模拟分支。模拟站点 Harbor Notes 固定使用 18089，合成靶场位于其 `/range` 路径。

手写 Docker 命令时保持容器只读根文件系统、非 root、丢弃能力并设置内存/CPU/PID 限制。`/data` 可写，包含 `lumen.db`、`uploads/` 和 `logs/lumen.jsonl`。首启 owner 为 `linyu`：设置 `LUMEN_ADMIN_PASSWORD` 可指定密码，否则随机密码写在 `/data/admin-password.txt`（0600）；其余两个示例用户的随机密码不保存。

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `LUMEN_DATA` | `/data` | 数据根目录 |
| `LUMEN_SECRET` | 进程启动时随机值 | Flask 会话签名；重启后会话失效，生产应固定并保密 |
| `LUMEN_ADMIN_PASSWORD` | 空，读取或生成密码文件 | 首次初始化 owner 密码 |
| `LUMEN_COOKIE_SECURE` | `0` | 通过 HTTPS 访问时设为 `1` |
| `LUMEN_LOG_DIR` | `/data/logs` | 结构化 JSONL 目录 |
| `LUMEN_LOG_MAX_BYTES` | `10485760` | 单个日志段切分阈值（必须为正数） |

## 日志系统

每个请求产生一个随机 `request_id`，作为 `X-Request-Id` 返回。访问、原始请求、安全和审计 JSONL 记录共享该 ID；SQLite 审计表保留完整 `detail` 自由文本并附加请求编号与对象编号。

- `kind=access, event=http.request`：路由模板（例如 `/notes/<int:note_id>`，未知路径是 `unmatched`）、方法、状态码、耗时、响应长度、经认证用户 ID 和认证方式。
- `kind=raw, event=http.raw_request`：完整原始请求，包括 method、raw_target、path、query_string、按原顺序的 headers、body_bytes、body_b64、body_text、content_type、content_length，以及响应头和状态。提交的密码、令牌、Cookie、查询串和正文都会保留。
- `kind=security`：`csrf.denied`、`login.succeeded`、`login.failed`、`login.rate_limited`、`register.rate_limited`、`upload.rate_limited`、`upload.rejected`（固定原因）、`api.unauthorized`、`request.exception`（异常类名、消息和完整堆栈）。
- `kind=audit`：与数据库审计操作同名，记录用户 ID、可选数字对象编号、请求 ID 和完整操作详情（用户名、邮箱、笔记标题、文件名、令牌名称等）。

JSONL 同步写到容器标准输出，并写入 `/data/logs/lumen.jsonl`（新文件权限 0600）。`_LogFile` 在达到 `LUMEN_LOG_MAX_BYTES` 时用时间戳重命名旧段（`lumen.jsonl.YYYYMMDDTHHMMSS[.N]`）后继续写入，**不删除任何历史段**；没有备份数量上限。写文件失败计入 `lumen_log_errors_total`，不会递归打印带原始记录的堆栈。关闭 Gunicorn 原始访问日志以避免与结构化 raw 事件重复。`/metrics` 另提供请求、5xx、安全事件和日志错误计数。数据库写入失败有独立的 `audit.write_failed` 操作事件。

`hp/real.py` 的 `hp-lumen` 收集器转发完整 Lumen JSON 对象字段和原始日志行，不做白名单裁剪，也不按每分钟 120 条丢弃；不自动信任 `X-Forwarded-For`。若经过反向代理，应限制代理入口并只在受信跳上重写客户端地址，否则 Lumen 记录到代理 IP。

## 本地验证

在项目根目录使用带 Flask 的 Python：

```bash
python -I -B tests/test_lumen_local.py
```

测试使用临时数据目录，验证登录、CSRF、注册、笔记、分享、文件上传、令牌、API 独立客户端认证、限流、保存事件关联、原始请求/审计/异常完整保留，以及自定义时间戳归档不删除旧段。`tests/test_ops_local.py` 验证收集器完整转发且不丢弃。
