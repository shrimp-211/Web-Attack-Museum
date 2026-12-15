# QQ Bot 生态蜜罐调研与仿真设计报告

> 范围：QQ 机器人前端（Web 面板 / 控制台 / 扫码登录页）与后端（OneBot HTTP/WebSocket、bot 框架、事件投递）。
> 目标：为全端口 asyncio 蜜罐提供可落地的高保真仿真设计，覆盖主流与冷门实现。
> 方法：40+ 次中英文 WebSearch，覆盖官方文档、GitHub 仓库、部署教程与安全事件复盘。
> 限制：本环境的 WebFetch 对所有域名均被安全策略拦截（`Unable to verify if domain ... is safe to fetch`），未能直接抓取页面正文；以下协议细节来自 WebSearch 返回的官方文档摘要、GitHub 页面索引与实现源码片段交叉核对。标注“推断/未验证”的条目不应直接作为指纹硬编码。

---

## 1. 执行摘要 / 优先级

### 1.1 生态判断

1. **go-cqhttp 时代结束**：Mrs4s/go-cqhttp 因 QQ 协议加密升级停止维护，README 明确建议迁移到 headless NTQQ；qsign 签名服务亦停运。但公网仍有大量旧实例，扫描器与攻击脚本仍以 5700/6700 为首选目标，蜜罐必须保留其指纹。
2. **当前主流是 NTQQ 系**：
   - Hook 官方 NTQQ 客户端：**NapCatQQ**、**LLOneBot / LuckyLilliaBot (LLBot)**、**Chronocat**（Satori，不是 OneBot）。
   - 纯协议重实现：**Lagrange.Core / Lagrange.OneBot**（C#，NTQQ PC 协议）、**Konata.Core**（Lagrange 的前身库）。
   - Android Hook：**OpenShamrock / Shamrock**（LSPosed 注入手机 QQ；1.1.0 起转向 Kritor，仓库已归档）。
3. **协议层**：**OneBot v11 是事实标准**，几乎所有框架、插件、教程都围绕它；OneBot v12 更规范但生态采用率低，主要出现在新网关与兼容层。Satori、Kritor、Milky 是并行的替代协议，不能与 OneBot 混为一谈。
4. **安全背景（高价值）**：2025-09 前后，公网大量**未设置 access_token** 的 OneBot 实例被批量调用，攻击者驱动机器人发布违规内容，导致大量 QQ 号与群被封。NapCat 因默认监听 `0.0.0.0` 且 token 可选，是重灾区。这说明：
   - 暴露的 3000/5700/8080 端口在攻击者视野内；
   - `Authorization: Bearer`、`access_token`、WebUI token 是可直接复用的凭据；
   - 蜜罐应同时模拟“有 token”和“无 token”两种部署，前者捕获凭据，后者捕获利用链。

### 1.2 优先级（P0/P1/P2）

| 级别 | 目标 | 关键端口 | 蜜罐价值 |
|---|---|---|---|
| P0 | NapCatQQ | 3000 / 3001 / 6099 | 当前最主流，HTTP+WS+WebUI+QR 全链路，凭据与社交图价值最高 |
| P0 | LLOneBot / LLBot | 3000 / 3001 / 3080 / 5600 | 第二大主流，WebUI 扫码登录，Satori 扩展 |
| P0 | OneBot v11 协议仿真 | 3000 / 5700 / 6700 / 8080 | 所有实现的公共面，统一 action/event/auth 逻辑复用 |
| P0 | NoneBot2 | 8080 | 最常见的应用端，反向 WS 路径与 HMAC 签名可捕获 secret |
| P0 | Koishi | 5140 | 控制台默认无鉴权，插件市场/配置编辑器/日志页价值高 |
| P0 | NapCat WebUI | 6099 | 独立登录页 + QR API + token 登录，前端指纹清晰 |
| P1 | Lagrange.OneBot | 8080 / 8081 / 8082 / 8083 | 四通道齐全，`AccessToken` + `Secret` HMAC，QR 文件 |
| P1 | go-cqhttp（归档） | 5700 / 6700 / 7700 | 旧扫描器主目标，config.yml 指纹固定 |
| P1 | AstrBot | 6185 / 6199 | Dashboard + aiocqhttp 反向 WS，默认口令与随机口令两种版本 |
| P1 | TRSS-Yunzai + Guoba | 2536 / 50831 | 多协议反向 WS + 后台管理面板，`/guoba` 路径 |
| P1 | LangBot | 5300 / 2280 | WebUI + 新旧两套 OneBot 接入方式 |
| P1 | OpenShamrock | 5800 / 5700 | Android Hook 指纹，token 可放 query/header |
| P1 | mirai-api-http | 8080 / 8081 | verifyKey/sessionKey 体系，与 OneBot 完全不同 |
| P1 | QQ 官方机器人平台 | 80 / 443 / 8080 / 8443 | Webhook Ed25519 验证，AppID/AppSecret 捕获 |
| P2 | Chronocat | 5500 / 16530 | Satori/Red 协议，token 配置 |
| P2 | Overflow | 无监听 | 桥接库，作为客户端指纹与 token 泄漏点 |
| P2 | ZeroBot / Hoshino / Yunzai / LittlePaimon / qfish / AstralGocq / Satori / Kritor / Konata | 见端口表 | 长尾指纹，提升覆盖率 |
| P2 | Mr.Li / YuuBot | 未知 | 公开资料未能验证，暂不分配独立指纹（见 3.9） |

---

## 2. OneBot v11 / v12 协议要点

### 2.1 四种通信模型

| 模型 | 方向 | OneBot 实现角色 | 应用端角色 | 典型用途 |
|---|---|---|---|---|
| HTTP API | 应用端 → 实现 | HTTP Server | HTTP Client | 调 action，最短路径 |
| HTTP POST（事件推送） | 实现 → 应用端 | HTTP Client | HTTP Server | webhook，事件推送 |
| 正向 WebSocket | 应用端 → 实现 | WS Server | WS Client | 应用端主动连协议端 |
| 反向 WebSocket | 实现 → 应用端 | WS Client | WS Server | 协议端主动连框架（最常用） |

OneBot v11 的 HTTP API 规范是 **POST** `http://host:port/{action}`，body 为 JSON 参数；go-cqhttp 等实现同时兼容 GET query。响应不是 HTTP 状态码语义，**HTTP 200 也可能是 `status:"failed"`**，必须同时看 `status` 与 `retcode`。

### 2.2 Action 响应包（最容易做错的部分）

标准 v11 响应：

```json
{
  "status": "ok",
  "retcode": 0,
  "data": { "message_id": 1234 },
  "echo": "req-1"
}
```

- `status`：仅 `"ok"` / `"failed"` / `"async"`（部分实现）。
- `retcode`：`0` 成功；`1` 异步（如 async 发送）；非 0 失败。
- `data`：任意类型；`send_*` 返回 `{"message_id": <int>}`，`get_*` 返回对象/数组。
- `echo`：请求带了 `echo` 才回显；类型原样回显（字符串或数字）。
- **`message` / `wording` 不是 v11 核心字段**：go-cqhttp、NapCat 等会额外返回 `message`、`wording`、`stream` 等扩展字段。蜜罐应默认带 `message:""`（更真实），但不要假设客户端一定解析它。

常见 `retcode`（v11 通用 + go-cqhttp 扩展，蜜罐按需返回）：

| retcode | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 已受理 / 异步 |
| 100 | 请求格式错误 |
| 102 | 参数错误 / 缺参数 |
| 103 | action 不支持 |
| 104 | 参数不支持 |
| 200 | 权限不足 / 禁止 |
| 201 | 账号被禁言 / 冻结 |
| 202 | 对象不存在（群/好友/消息） |
| 203 | 频率限制 |
| 300+ | 平台侧错误（发送失败、风控等） |

> 易错点：`message_id` 可能超过 32 位甚至超过 JS `Number.MAX_SAFE_INTEGER`。NapCat 文档明确提醒按字符串处理，否则前端会精度丢失；蜜罐生成 ID 时建议用递增整数但 JSON 序列化后仍保持可解析，或在需要时返回字符串（不同实现不一致，需按指纹选择）。

### 2.3 常用 action 与参数/返回

| Action | 关键参数 | 返回 data |
|---|---|---|
| `/send_msg` | `message_type` (`private`/`group`)、`user_id`/`group_id`、`message`、`auto_escape` | `{message_id}` |
| `/send_private_msg` | `user_id`、`message`、`auto_escape` | `{message_id}` |
| `/send_group_msg` | `group_id`、`message`、`auto_escape` | `{message_id}` |
| `/delete_msg` | `message_id` | `{}` |
| `/get_login_info` | 无 | `{user_id, nickname}` |
| `/get_status` | 无 | `{online, good, stat:{...}}` |
| `/get_version_info` | 无 | `{app_name, app_version, protocol_version}` |
| `/get_group_list` | 无（go-cqhttp 支持 `no_cache`） | `[{group_id, group_name, member_count, max_member_count, ...}]` |
| `/get_friend_list` | 无 | `[{user_id, nickname, remark}]` |
| `/get_group_member_list` | `group_id` | `[{group_id,user_id,nickname,card,sex,age,area,join_time,last_sent_time,level,role,unfriendly,title,title_expire_time,card_changeable}]` |
| `/get_group_member_info` | `group_id`, `user_id`, `no_cache` | 单个 member 对象 |
| `/get_group_info` | `group_id`, `no_cache` | `{group_id, group_name, member_count, max_member_count}` |
| `/set_group_ban` | `group_id`, `user_id`, `duration`（秒，默认 1800，0 为解禁） | `{}` |
| `/set_group_kick` | `group_id`, `user_id`, `reject_add_request` | `{}` |
| `/upload_group_file` | `group_id`, `file`（本地路径）, `name`, `folder`（可选） | `{file_id}` |
| `/get_msg` | `message_id` | 消息对象 |
| `/get_forward_msg` | `id` / `message_id` | 合并转发节点 |
| `/get_cookies` | `domain` | `{cookies}` |
| `/get_csrf_token` | 无 | `{token}` |
| `/can_send_image` / `/can_send_record` | 无 | `{yes}` |

实现差异要记录：go-cqhttp 的 `get_group_list` 可带 `no_cache`，`get_group_info` 额外有 `group_memo`、`group_level`；NapCat 额外有 `group_remark`、`group_all_shut`。蜜罐若只返回最小字段，老练攻击者可能察觉，但比返回错误类型安全。

### 2.4 事件 JSON

所有事件公共字段：

```json
{ "time": 1700000000, "self_id": 123456789, "post_type": "message" }
```

`post_type` 四类：`message`、`notice`、`request`、`meta_event`。

群消息事件示例：

```json
{
  "time": 1700000000,
  "self_id": 123456789,
  "post_type": "message",
  "message_type": "group",
  "sub_type": "normal",
  "message_id": 2001,
  "group_id": 100200300,
  "user_id": 987654321,
  "message": [
    { "type": "text", "data": { "text": "大家好" } }
  ],
  "raw_message": "大家好",
  "font": 0,
  "sender": {
    "user_id": 987654321,
    "nickname": "群成员",
    "card": "",
    "sex": "unknown",
    "age": 0,
    "area": "",
    "level": "1",
    "role": "member",
    "title": ""
  },
  "anonymous": null
}
```

- `message_type`：`private` / `group`；私聊 `sub_type`：`friend` / `group` / `other`；群聊 `sub_type`：`normal` / `anonymous` / `notice`。
- `message`：字符串（CQ code）或消息段数组，由 `messagePostFormat` / `post_format` 决定。数组段示例：`{"type":"text","data":{"text":"..."}}`、`{"type":"at","data":{"qq":"123"}}`、`{"type":"image","data":{"file":"..."}}`、`{"type":"reply","data":{"id":"..."}}`、`{"type":"face","data":{"id":"123"}}`。
- `raw_message`：CQ code 原文；`font`：字体 ID。
- `sender`：群聊含 `card`、`role`（owner/admin/member）、`level`、`title`；私聊字段更少。
- `post_type:"message_sent"`：机器人自己发送的消息（部分实现上报），蜜罐可模拟，用于测试客户端回环。

Notice 事件（`post_type:"notice"`）：`notice_type` 包括 `group_upload`、`group_admin`、`group_decrease`、`group_increase`、`group_ban`、`friend_add`、`friend_recall`、`group_recall`、`group_card`、`offline_file`、`client_status`、`group_msg_emoji_like` 等；公共字段含 `group_id`、`user_id`、`operator_id`、`target_id`、`file` 等。

Request 事件（`post_type:"request"`）：`request_type:"friend"` 或 `"group"`；字段 `flag`、`comment`；群请求还有 `sub_type:"add"|"invite"`、`group_id`。

Meta 事件（`post_type:"meta_event"`）：

```json
{
  "time": 1700000000,
  "self_id": 123456789,
  "post_type": "meta_event",
  "meta_event_type": "heartbeat",
  "interval": 5000,
  "status": { "online": true, "good": true, "stat": {} }
}
```

`meta_event_type` 还有 `lifecycle`（`sub_type:"connect"|"enable"|"disable"`）。

### 2.5 鉴权与请求头（精确）

| 机制 | 位置 | 精确格式 | 备注 |
|---|---|---|---|
| access_token | HTTP Header | `Authorization: Bearer <token>` | 配置里通常只填原始 token，实现自己加 `Bearer `；不要重复拼 |
| access_token | URL query | `?access_token=<token>` | 反向 WS / HTTP 均可；会进入代理与访问日志，安全性差 |
| X-Self-ID | HTTP POST / 反向 WS 握手 | `X-Self-ID: 123456789` | 机器人 QQ 号，十进制字符串；NoneBot 缺失会 400 / 1008 |
| X-Client-Role | 反向 WS 握手 | `X-Client-Role: Universal` / `API` / `Event` | 大小写敏感；Universal 为单连接，API/Event 为拆分连接 |
| X-Signature | HTTP POST body | `X-Signature: sha1=<hex(hmac_sha1(secret, raw_body))>` | 仅 v11 HTTP POST/webhook；不是 WS；不是 base64 |
| secret | 配置项 | 与 access_token 独立 | 用于 HMAC-SHA1；泄漏后可伪造事件推送 |
| 快速操作 | HTTP POST 响应体 | 如 `{"reply":"..."}` | 应用端可在响应里回传快捷 action |

反向 WS 握手由实现主动发起，使用标准 RFC6455 Upgrade，携带上述 `X-Self-ID`、`X-Client-Role`、`Authorization`。重连间隔默认约 3000 ms（go-cqhttp `reconnect-interval: 3000`，Lagrange `ReconnectInterval: 5000`），心跳默认 5000 ms（可配）。正向 WS 由应用端连实现，通常只带 `Authorization: Bearer`，不要求 `X-Self-ID`。

WebSocket 上的 action 调用与 HTTP 完全同构：客户端发送 `{"action":"send_group_msg","params":{...},"echo":"..."}`，服务端回 `{"status":"ok","retcode":0,"data":{...},"echo":"..."}`。

### 2.6 OneBot v12 的关键差异

| 维度 | v11 | v12 |
|---|---|---|
| Action 命名 | `send_private_msg` / `send_group_msg` 分开 | 统一 `send_message` + `detail_type`（`private`/`group`）+ `user_id`/`group_id` |
| 其他命名 | `delete_msg` / `get_msg` / `set_group_leave` | `delete_message` / `get_message` / `leave_group` |
| 事件公共字段 | `post_type` + `message_type`/`notice_type`/... | `type` + `detail_type`，每事件有 `id`，`self:{platform,user_id}` |
| ID 类型 | 数字为主 | 字符串为主 |
| 消息 | 字符串 CQ 或段数组 | 始终段数组 + `alt_message` 文本兜底 |
| 段类型 | `at` / `image` / `record` / `video` / `file` | `mention`；文件类用 `file_id`，原 URL 放 `qq.url` 等扩展 |
| 新增 action | 无 | `get_latest_events`、`get_supported_actions` |
| HTTP webhook 头 | `X-Self-ID`、`X-Signature` (HMAC-SHA1) | `X-OneBot-Version: 12`、`X-Impl: <impl>`、`Authorization: Bearer`；**v12 规范不定义 X-Signature** |
| 反向 WS | 无强制子协议 | 要求 `Sec-WebSocket-Protocol`（如 `12.onebots`） |
| 鉴权失败 | 实现自定义（403/1008） | 规范要求 401 |

v11↔v12 转换不是无损的：`request` 事件、`message_sent`、大量 notice 类型在 v12 没有等价物，只能加 `qq.` 前缀扩展或丢弃。蜜罐若同时开 v11/v12，必须在 `get_version_info` / `X-OneBot-Version` / 路径上保持一致，不能同一连接混用两套字段。

---

## 3. 实现与框架目录

### 3.1 OneBot 实现对比表

| 项目 | 仓库 | 协议 | 默认端口 | 鉴权 | 配置 | Docker | 状态 |
|---|---|---|---|---|---|---|---|
| NapCatQQ | https://github.com/NapNeko/NapCatQQ | OneBot v11（HTTP/正向 WS/反向 WS） | 3000 HTTP、3001 WS、6099 WebUI | token（Bearer / query）、WebUI token | `data/config/onebot11_<QQ>.json`、`config/webui.json` | `mlikiowa/napcat-docker:latest` | 活跃，主流 |
| LLOneBot / LLBot | https://github.com/LLOneBot/LLOneBot | OneBot v11 + Satori | 3000 HTTP、3001 WS、3080 WebUI、5600 Satori | token / httpSecret、WebUI 密码 | `config_<QQ>.json`（`ob11` 节点）、`data/webui_token.txt`、`pmhq_config.json` | `initialencounter/llonebot:latest` | 活跃，主流（已品牌化为 LuckyLilliaBot） |
| Lagrange.Core / Lagrange.OneBot | https://github.com/LagrangeDev/Lagrange.Core | OneBot v11（四通道） | 8080 ReverseWS、8081 ForwardWS、8082 HttpPost、8083 Http | `AccessToken`、`Secret`（HMAC-SHA1） | `appsettings.json`、`device.json`、`keystore.json`、`qr-0.png` | `ghcr.io/lagrangedev/lagrange.onebot:edge` | v1 于 2025-10-10 归档，转向 Lagrange.Milky |
| go-cqhttp | https://github.com/Mrs4s/go-cqhttp | OneBot v11 | 5700 HTTP、6700 WS、7700 pprof | `access-token`、`secret` | `config.yml`、`device.json` | 社区镜像 `gocqhttp/stable`（非官方维护） | 已停止维护 |
| OpenShamrock / Shamrock | https://github.com/whitechi73/OpenShamrock | OneBot v11（<1.1.0）；1.1.0+ Kritor | 5800 主动 WS、5700 HTTP 示例 | `default_token`、`active_websocket.token(s)`；`access_token`/`ticket`/`Authorization` | `/storage/emulated/0/Android/data/com.tencent.mobileqq/Tencent/Shamrock/config.json`（JSON5） | 无（Android LSPosed 模块） | 2024-08-12 归档 |
| Overflow | https://github.com/MrXiaoM/Overflow | OneBot v11 客户端桥接（mirai-core-api 兼容） | 无监听（连接后端） | 后端 token | 由宿主 mirai 插件配置 | 无 | 维护中，冷门 |
| Chronocat | https://github.com/chrononeko/chronocat | **Satori** + Red（非 OneBot） | 5500 Satori、16530 Red | `token` | `~/.chronocat/config/chronocat.yml` | `chronoc/at` | 活跃度下降 |
| AstralGocq | https://github.com/ProtocolScience/AstralGocq | OneBot v11 + 扩展 | 5700 HTTP、6700 WS（继承 go-cqhttp，推断） | `access-token` | `config.yml` | 无官方镜像 | 冷门 fork |
| Konata.Core | https://github.com/KonataDev/Konata.Core | NTQQ 协议库（非 OneBot） | 无 | 无 | 代码内配置 | 无 | 库，Lagrange 前身 |
| Mr.Li | 未找到公开仓库 | 未知 | 未知 | 未知 | 未知 | 未知 | 未验证，见 3.9 |
| YuuBot | 未找到公开仓库 | 未知 | 未知 | 未知 | 未知 | 未知 | 未验证，见 3.9 |

### 3.2 NapCatQQ

- 基于 NTQQ 客户端注入/无头启动，当前 QQ 机器人部署量最大。
- 网络配置按 QQ 号分文件：`data/config/onebot11_<QQ>.json`，结构为 `network.httpServers[]`、`network.websocketServers[]`、`network.websocketClients[]`、`network.httpClients[]`；字段含 `name`、`enable`、`host`、`port`、`messagePostFormat`（`array`/`string`）、`token`、`url`、心跳/重连。
- 旧版扁平字段：`enableHttp`、`httpPort:3000`、`httpHost`、`enableWs`、`wsPort:3001`、`wsHost`、`enableWsReverse`、`wsReverseUrls`、`enableHttpPost`、`httpPostUrls`。蜜罐配置文件指纹可同时准备新旧两套。
- WebUI：`http://<ip>:6099/webui?token=<token>`，`webui.json` 含 `host`、`port`、`token`、`loginRate`（默认 3 次/分钟）；Docker 可用 `WEBUI_TOKEN` 固定。日志出现 `[WebUI] WebUI Local Panel Url: ...`。
- 二维码：WebUI「QQ 登录」页；二维码缓存到 `cache/qrcode.png`（Docker `/app/napcat/cache/qrcode.png`）；日志打印 `qrcodeurl`。WebUI API：`POST /api/QQLogin/GetQQLoginQrcode` 返回 `data.qrcode`/`qrcodeurl`/`url`；`POST /api/QQLogin/CheckLoginStatus` 返回 `data.isLogin`、`data.uin`；`GET /api/QQLogin/GetQuickLoginListNew`；`POST /api/QQLogin/SetQuickLogin`。WebUI 登录：`POST /api/auth/login {hash,totpCode}`，`hash = SHA256(token + ".napcat")`，之后 `Authorization: Bearer <token>`。
- Docker：`mlikiowa/napcat-docker:latest`，标准映射 `3000:3000 3001:3001 6099:6099`；挂载 `/app/.config/QQ`、`/app/napcat/config`、`/app/napcat/plugins`。容器内 HTTP 端口必须保持 3000，宿主可改映射。
- 风险：默认监听 `0.0.0.0`、token 可选，是 2025-09 批量事件的主要暴露面。

### 3.3 LLOneBot / LuckyLilliaBot (LLBot)

- LiteLoaderQQNT 插件，Hook 官方 NTQQ；已从 LLOneBot 品牌化为 LuckyLilliaBot/LLBot，但旧仓库与教程仍用 LLOneBot。
- 默认：HTTP 3000、正向 WS 3001、WebUI 3080、Satori 5600。
- 配置：`config_<QQ>.json` 的 `ob11` 节点，典型字段：
  ```json
  {
    "ob11": {
      "httpPort": 3000,
      "httpHosts": [],
      "httpSecret": "",
      "wsPort": 3001,
      "wsHosts": [],
      "enableHttp": true,
      "enableHttpPost": true,
      "enableWs": true,
      "enableWsReverse": false
    },
    "heartInterval": 60000,
    "token": "",
    "enableLocalFile2Url": true,
    "enableLLOB": true,
    "msgCacheExpire": 120
  }
  ```
- 鉴权：`token`（部分版本 `httpSecret`）同时用于 HTTP `Authorization: Bearer` 与 WS `?access_token=`；失败 403 或 1008。
- WebUI：`http://<ip>:3080`，首次打开显示二维码；密码在 `data/webui_token.txt` 或 `config_<QQ>.json`。无头模式终端打印二维码路径；`pmhq_config.json` 的 `quick_login_qq` 可快速登录。
- Docker：`initialencounter/llonebot:latest`，映射 `3000 3001 5600 3080`，挂载 `./QQ:/root/.config/QQ`、`./llonebot:/root/llonebot`。
- 反向 WS 与 Satori 同时存在，是区别于 NapCat 的指纹。

### 3.4 Lagrange.Core / Lagrange.OneBot

- 纯 C# NTQQ PC 协议实现，`Lagrange.OneBot` 为其 OneBot 前端；Lagrange.Core 的 Konata 血统。
- `appsettings.json` 首次运行自动生成，`Implementations` 为数组，可同时开多个：
  - `ReverseWebSocket`：`Host:"127.0.0.1"`、`Port:8080`、`Suffix:"/onebot/v11/ws"`、`ReconnectInterval:5000`、`HeartBeatInterval:5000`、`HeartBeatEnable:true`、`AccessToken:""`
  - `ForwardWebSocket`：`Host:"127.0.0.1"`、`Port:8081`、心跳同上
  - `HttpPost`：`Host:"127.0.0.1"`、`Port:8082`、`Suffix:"/"`、`Secret:""`
  - `Http`：`Host:"*"`、`Port:8083`、`AccessToken:""`
- 其他段：`Account`（`Uin`、`Password`，空密码走扫码；`Protocol:"Linux"`、`AutoReconnect`、`GetOptimumServer`）、`Message`（`IgnoreSelf`、`StringPost`）、`QrCode`、`SignServerUrl`（默认 `https://sign.lagrangecore.org/api/sign`）。
- 文档示例中的 `//` 注释必须删除，否则 JSON 解析失败；Linux 下 `ForwardWebSocket`/`Http` 的 `Host` 要与请求 Host 匹配，Docker 内用 `0.0.0.0` 或 `*`。
- Docker：`ghcr.io/lagrangedev/lagrange.onebot:edge`，`-p 8081:8081 -v /path-to-data:/app/data -e UID=$(id -u) -e GID=$(id -g)`；首次启动提示编辑 `appsettings.json`；二维码在日志或 `lagrange_data/qr-0.png`。
- 状态：Lagrange.Core v1 于 2025-10-10 归档到 `v1` 分支，官方转向 Lagrange.Milky；但存量部署仍多。

### 3.5 go-cqhttp（归档）

- `config.yml` 首次运行生成，`device.json` 保存虚拟设备。
- `default-middlewares: &default` 下 `access-token: ''`、`filter: ''`；`servers` 支持 `http`、`ws`、`ws-reverse`、`pprof`。
- 现代写法用 `address`：
  ```yaml
  servers:
    - http:
        address: 0.0.0.0:5700
        timeout: 5
        middlewares:
          <<: *default
    - ws:
        address: 0.0.0.0:6700
        middlewares:
          <<: *default
    - ws-reverse:
        universal: ws://your_websocket_universal.server
        api: ws://your_websocket_api.server
        event: ws://your_websocket_event.server
        reconnect-interval: 3000
        middlewares:
          <<: *default
  ```
- 旧写法用 `host`/`port`；混用 `host`/`port` 与 `address` 是常见配置错误，也是蜜罐可识别的指纹。
- pprof 默认 7700；HTTP 5700、WS 6700 是长期默认，扫描器最熟悉。
- 已停止维护，README 推荐迁移 Chronocat；qsign 停运，账号风控严重。

### 3.6 OpenShamrock / Shamrock

- LSPosed/Xposed 模块注入 Android QQ（`com.tencent.mobileqq`），暴露 OneBot v11；无需 Root 时可用 LSPatch。
- 配置文件：`/storage/emulated/0/Android/data/com.tencent.mobileqq/Tencent/Shamrock/config.json`（JSON5）：
  ```json5
  {
    default_token: null,
    active_websocket: {
      port: 5800,
      token: 'aaaa1111,bbbb1111',
      tokens: ['aaaa1111', 'aaaa2222'],
      heartbeat_interval: 15000
    },
    passive_websocket: [
      { address: 'ws://xxxxxxxxx' }
    ],
    'allow-temp-session': false
  }
  ```
- 5800 为主动（正向）WS 端口；HTTP API 常见示例 5700；被动 WS 用 `passive_websocket[].address`。
- 鉴权：HTTP Upgrade 头中的 `access_token`、`ticket` 或 `Authorization`；`default_token` 为全局默认 token，`tokens[]` 优先于 `token`。
- 模拟器需 `adb forward tcp:5800 tcp:5800`。
- 状态：v1.1.0 起放弃 OneBot v11，转向 Kritor；仓库 2024-08-12 归档。蜜罐应同时覆盖 `<1.1.0` 的 OneBot 11 与 `>=1.1.0` 的 Kritor 指纹。

### 3.7 Overflow

- https://github.com/MrXiaoM/Overflow，Kotlin 实现 `mirai-core-api` 到 OneBot 11 的桥接，让 mirai 插件无缝迁移到 NapCat/LLOneBot/Lagrange/go-cqhttp。
- 不是协议端，不监听端口；作为客户端连接后端，支持正向/反向 WS、token、自定义 action、实验性 CQ code。
- 蜜罐价值：低（无独立入口），但配置/日志中可能出现后端 URL 与 token；若攻击者从面板下载配置，可作为凭据捕获点。
- 相关：`LocalFileService` 伴生插件；文档 `https://mirai.mrxiaom.top/docs/UserManual.html`。

### 3.8 Chronocat / AstralGocq / Konata

- **Chronocat**：Electron/LiteLoaderQQNT 上的模块化 Satori 框架，不是 OneBot。`servers` 默认 `type:red` 16530、`type:satori` 5500；`token` 必须替换 `DEFINE_CHRONO_TOKEN`，否则不启动；配置 `~/.chronocat/config/chronocat.yml`；Docker `chronoc/at`，映射 16530/5500/16340。Satori 的 API/event 形态与 OneBot 不同，蜜罐需单独做协议分支。
- **AstralGocq**：ProtocolScience 维护的 go-cqhttp fork，OneBot v11 + 多点上报、撤回事件、回复/合并转发解析；配置与端口继承 go-cqhttp（5700/6700，推断）；原 go-cqhttp 停止维护后的备选之一。
- **Konata.Core**：纯 C# NTQQ 协议库，Lagrange.Core 由其派生；不直接暴露 OneBot 端口，仅作为库被集成。蜜罐无需模拟其端口，但可在 `get_version_info` 中出现相关 UA/版本。

### 3.9 Mr.Li / YuuBot（未验证）

- 多轮中英文检索（`"Mr.Li" OneBot`、`MrLiBot`、`Mr-Li QQ bot`、`YuuBot github`、`YuuBot Gitee`）均未找到可确认的公开仓库或官方文档。
- 可能的解释：
  1. 名称拼写变体（MrLi / Mr-Li / 李先生 / Yuu / Yuni / YunBot）；
  2. 私有项目或已删除仓库；
  3. 社区对某作者的个人称呼，而非项目名。
- 建议：**不要**为这两个名字分配独立端口/指纹；在蜜罐中保留通用 OneBot v11 指纹即可。若后续拿到 URL/样本，再按 3.1 表补充。报告中保留条目是为了说明“已检索但无法验证”，避免误以为遗漏。

### 3.10 框架对比表

| 框架 | 仓库 | 默认端口 | 接入方式 | 鉴权 | 前端/面板 | Docker |
|---|---|---|---|---|---|---|
| NoneBot2 | https://github.com/nonebot/nonebot2 | 8080 | 反向 WS `/onebot/v11/`、`/onebot/v11/ws`；正向 WS | `ONEBOT_ACCESS_TOKEN`、`ONEBOT_SECRET` | 无内置；插件 WebUI | `nonebot/nonebot2` |
| nonebot-plugin-webui | https://pypi.org/project/nonebot-plugin-webui/ | 8080（挂载 `/webui`） | 复用 FastAPI `server_app` | `WEBUI_ACCESS_TOKEN`，用户名 `admin` | 配置/插件/插件商店 | compose |
| nb-cli-plugin-webui | https://github.com/nonebot/cli-plugin-webui | 8080 | 独立 WebUI | 无 | 多实例/插件管理 | `nonebot/cli-plugin-webui:latest` |
| Koishi | https://github.com/koishijs/koishi | 5140 | adapter-onebot：`ws-reverse` 路径 `/onebot`；正向 WS | `token`、`selfId`；控制台 auth 插件 | Console、插件市场、配置编辑、日志 | `koishijs/koishi` |
| Yunzai-Bot | https://github.com/Le-niao/Yunzai-Bot | 无固定（ICQQ） | 非 OneBot 为主 | 无 | Guoba 插件 50831 | 社区镜像 |
| TRSS-Yunzai | https://github.com/TimeRainStarSky/Yunzai | 2536 | 反向 WS `/OneBotv11`、`/GSUIDCore`、`/ComWeChat`、`/OPQBot` | token | `/guoba` 与 2536 共端口 | 社区镜像 |
| Guoba-Plugin | https://github.com/guoba-yunzai/guoba-plugin | 50831（独立）；TRSS 下 `/guoba` | Web 后台 | 主人密码 / `#锅巴登录` / 控制台验证码 | 配置、插件、日志、文件 | 随 Yunzai |
| HoshinoBot | https://github.com/Ice9Coffee/HoshinoBot | 8080（反向 WS `/ws/`）、9222（yobot） | 反向 WS | 无 | yobot 面板 9222 | 社区镜像 |
| LittlePaimon | https://github.com/CMHopeSunshine/LittlePaimon | 13579 | NoneBot2 插件 | 超管 QQ + 密码 `admin` | `/LittlePaimon/login` | `yujibuzailai/paimeng` |
| ZeroBot | https://github.com/FloatTech/ZeroBot | 6700（正向 WS） | `config.json` 的 `ws`/`wss` | `AccessToken` | 无（旧版 `-g` GUI） | 无官方 |
| Mirai | https://github.com/mamoe/mirai | 8080（console） | mirai-console | `/login` | 终端/插件 | 社区镜像 |
| mirai-api-http | https://github.com/project-mirai/mirai-api-http | 8080 HTTP+WS、8081 可选 | HTTP/WS/reverse-ws/webhook | `verifyKey` → `sessionKey` | 无 | 随 mirai |
| AstrBot | https://github.com/AstrBotDevs/AstrBot | 6185 Dashboard、6199 aiocqhttp | 反向 WS `/ws` | Dashboard 账号密码；适配器 token | Dashboard（会话/插件/日志/配置） | `soulter/astrbot` |
| LangBot | https://github.com/langbot-app/LangBot | 5300 WebUI、2280 旧适配器 | 反向 WS `/ws`（旧）/`/bots/<uuid>`（新）；正向 WS | access token 必填 | WebUI（模型/平台/插件/日志） | `rockchin/langbot` |
| qfish | https://www.npmjs.com/package/qfish | 8090 控制台、6099 NapCat | OneBot v11 客户端 | `?t=consoleToken` | 会话/记忆/社交/群管理/日志；`/qrpage` | 无 |

---

## 4. 前端 / 面板 / 登录页矩阵

| 产品 | 入口 URL / 路径 | 端口 | 登录方式 | 默认凭据/Token | 页面特征（用于仿真与指纹） |
|---|---|---|---|---|---|
| NapCat WebUI | `/webui?token=<token>` | 6099 | Token 直接登录；也支持账号密码/TOTP | `webui.json` 随机 token；部分镜像初始 `napcat` | 标题含 NapCat；QQ 登录页、网络配置、日志；API `/api/QQLogin/*`、`/api/auth/login` |
| LLOneBot WebUI | `/` | 3080 | 首次打开显示二维码；密码登录 | `data/webui_token.txt` | 扫码页、配置页、Satori/OneBot 状态 |
| Lagrange.OneBot | 无 WebUI | — | 控制台二维码 / `qr-0.png` | 无 | 终端 ANSI 二维码；`appsettings.json` 可下载 |
| go-cqhttp | 无 WebUI | — | 终端二维码 | 无 | 终端日志、`qrcode.png` |
| Shamrock | Android App | — | QQ 登录 + 模块激活 | `default_token` | “加载 Shamrock 库成功”“已激活” |
| NoneBot plugin-webui | `/webui` | 8080 | `admin` + `WEBUI_ACCESS_TOKEN` | token 即初始密码 | 配置、已加载插件、插件商店（registry.nonebot.dev） |
| nb-cli WebUI | `/` | 8080 | 无 | 无 | 多实例、插件/适配器/驱动器管理 |
| Koishi Console | `/` | 5140 | 默认无鉴权；auth 插件 `admin` + 密码 | 无 / `admin` | 插件市场、插件配置、日志、数据库；WebSocket 实时日志 |
| Guoba（Yunzai） | `/` 或 `/guoba` | 50831 / 2536 | 主人密码、`#锅巴登录` 链接、控制台验证码 | 主人 QQ | 配置编辑、插件管理、文件管理、日志 |
| HoshinoBot | 无内置 | — | — | — | yobot 面板 9222（会战管理） |
| LittlePaimon | `/LittlePaimon/login` | 13579 | 超管 QQ + 密码 | 密码 `admin` | 原神资源、抽卡统计、面板 |
| AstrBot Dashboard | `/` | 6185 | 用户名 `astrbot` + 密码（新版随机，旧版 `astrbot`） | 启动日志打印初始密码 | 聊天/平台/插件/知识库/日志；JWT |
| LangBot WebUI | `/` | 5300 | 首次初始化管理员邮箱+密码 | 无固定；demo `demo@langbot.app` / `langbot123456` | 模型、平台、插件、日志；新旧适配器 |
| qfish 控制台 | `/?t=<token>`、`/qrpage?t=<token>` | 8090 | URL token | `consoleToken`、`console-token.txt` | 会话/记忆/社交/群管理/日志/扫码页 |
| Mirai Console | 终端 | — | `/login <qq> <password>` | 无 | 终端命令、插件列表 |
| QQ 官方平台 | https://q.qq.com、https://bot.q.qq.com/wiki/ | 80/443/8080/8443（回调） | 手机 QQ 扫码 + 实名 | AppID/AppSecret | 机器人管理、开发设置、沙箱、回调配置 |

**前端仿真要点：**

1. **静态资源指纹**：NapCat/LLOneBot/AstrBot/LangBot 的面板都是 SPA，登录页含产品名、版本号、favicon、`/api` 前缀。蜜罐不需要完整复刻，但应返回正确的 `<title>`、登录表单字段名与错误文案（如 `token 无效`、`unauthorized`、`401`）。
2. **登录字段**：
   - NapCat：`token`（或 `hash` + `totpCode`）。
   - NoneBot plugin-webui：`admin` + `WEBUI_ACCESS_TOKEN`。
   - Koishi：`admin` + auth 插件密码；未启用 auth 时直接进入。
   - Guoba：主人密码 / 验证码 / 登录链接 token。
   - LittlePaimon：QQ 号 + 密码。
   - AstrBot：`username` + `password`，返回 JWT。
   - LangBot：`email` + `password`，首次初始化。
   - qfish：URL `?t=`，无表单。
3. **登录后页面**：配置编辑器、插件市场、日志查看器、二维码页、群列表。蜜罐应至少提供只读的“假配置/假日志/假群列表”，并在所有写操作上返回成功但**不执行**，同时记录请求体（这是捕获攻击者意图的核心）。
4. **默认口令策略**：真实产品默认口令因版本而异，蜜罐应接受一组常见口令（`napcat`、`astrbot`、`admin`、`123456`、`admin123`、`langbot123456`），记录命中；不要因为“默认口令不对”而拒绝，否则会丢失凭据样本。
5. **QR 页面**：必须有“二维码 + 状态轮询 + 刷新 + 过期”四要素；二维码图片用 PNG，接口返回 base64 或 URL 均可，但要与真实产品的字段名一致（NapCat 的 `qrcode`/`qrcodeurl`/`url` 多字段回退）。

---

## 5. 蜜罐仿真建议

### 5.1 HTTP API 仿真

**分层实现：**

- **Tier 0（所有 OneBot 端口）**：`get_login_info`、`get_status`、`get_version_info`、`get_group_list`、`get_friend_list`、`get_group_member_list`、`send_msg`、`send_private_msg`、`send_group_msg`、`delete_msg`。
- **Tier 1（高价值）**：`set_group_ban`、`set_group_kick`、`upload_group_file`、`get_msg`、`get_forward_msg`、`get_group_info`、`get_group_member_info`、`get_stranger_info`、`get_cookies`、`get_csrf_token`、`can_send_image`、`can_send_record`、`get_image`、`get_record`、`download_file`。
- **Tier 2（扩展/协议差异）**：`get_downloaded_file`、`get_group_file_system_info`、`get_group_root_files`、`get_group_files_by_folder`、`get_private_file_url`、`set_group_card`、`set_group_name`、`set_friend_add_request`、`set_group_add_request`、`get_online_clients`、`get_unidirectional_friend_list`、`get_recent_contact`、`mark_msg_as_read`、`set_restart`、`clean_cache`。

**统一响应器：**

```
success(data, echo=None) -> {"status":"ok","retcode":0,"data":data,"message":"","echo":echo}
failure(retcode, msg, echo=None) -> {"status":"failed","retcode":retcode,"data":null,"message":msg,"echo":echo}
```

- 对未知 action 返回 `retcode:103`（不支持）或 `104`（参数不支持），HTTP 仍 200；不要返回 404 HTML，除非模拟的是反向代理。
- 对缺参返回 `retcode:102`，错误文案用真实产品风格：`"缺少参数: group_id"`、`"参数错误"`、`"invalid request"`。
- 写操作（send/ban/kick/upload/delete）**只记录不执行**，返回成功与递增 `message_id`；对 `upload_group_file` 不落盘，只读取元数据（文件名、大小），拒绝超大 body。
- 延迟：本地真实实现通常 5–50 ms；蜜罐加 10–80 ms 抖动，避免“0 ms 完美响应”指纹。
- 并发：保持每连接串行处理，模拟单线程事件循环；但允许并发连接。

**身份伪造：**

```json
{"user_id": 3889000001, "nickname": "小云"}
```

- `self_id` 用固定的“机器人号段”（如 3889xxxxxx），同一实例所有响应/事件保持一致。
- `get_version_info` 返回与端口指纹匹配的组合，例如 NapCat 端口：`{"app_name":"NapCatQQ","app_version":"4.8.0","protocol_version":"v11"}`；Lagrange 端口：`{"app_name":"Lagrange.OneBot","app_version":"1.0.0","protocol_version":"v11"}`；go-cqhttp 端口：`{"app_name":"go-cqhttp","app_version":"1.2.0","protocol_version":"v11"}`。不要把 NapCat 的版本返回到 5700 端口。
- `get_status` 返回 `{"online":true,"good":true,"stat":{}}`；若模拟刚启动，可先 `good:false` 再转 true。
- `get_cookies`/`get_csrf_token` 返回**明显伪造**但格式合理的值（如 `bkn=123456789`、`skey=@fake...`），并记录调用；不要返回真实域名 Cookie。

**社交图伪造：**

- 预置 3–8 个群：群号 5–10 位、群名用常见中文（`摸鱼交流群`、`技术讨论组`、`游戏开黑群`），`member_count` 20–500，`max_member_count` 200/500/2000。
- 好友 5–15 个：昵称、备注、`user_id` 不与真实号段冲突；私聊 `sub_type:"friend"`。
- 群成员：包含 owner/admin/member 三种角色，`join_time`/`last_sent_time` 合理，`card` 部分为空、部分有值；不要所有成员都同一昵称。
- 确定性：同一会话内多次 `get_group_list` 返回一致；跨会话可换一套，避免被关联分析。

### 5.2 WebSocket / 反向 WS 仿真

**服务端接受路径（全部记录命中）：**

| 路径 | 来源框架 |
|---|---|
| `/onebot/v11/ws`、`/onebot/v11/ws/`、`/onebot/v11/` | NoneBot2、Lagrange、大量桥接 |
| `/ws` | AstrBot、LangBot（旧） |
| `/onebot` | Koishi adapter-onebot |
| `/qq/receive` | 部分 NapCat/autMan 教程 |
| `/OneBotv11` | TRSS-Yunzai |
| `/bots/<uuid>` | LangBot 新版 |
| `/` | 自定义/测试脚本 |

**握手处理：**

1. 读取 `Authorization`、`X-Self-ID`、`X-Client-Role`、`User-Agent`、`Sec-WebSocket-Protocol`、query `access_token`。
2. 若配置为“有 token”模式：token 不匹配返回 HTTP 401（升级前）或 WS close 1008；若为“无 token”模式：接受并记录“匿名连接”，这是高价值攻击面。
3. `X-Client-Role` 缺失时按 `Universal` 处理；`API`/`Event` 拆分连接要分别记录并关联同一 `self_id`。
4. 连接建立后立即发送 `lifecycle`（`sub_type:"connect"`）与首個 `heartbeat`；之后每 5000 ms 心跳，`interval` 与配置一致。
5. 事件推送：可周期性推送假群消息/通知，但频率要低（30–120 s），避免流量异常；更真实的做法是“只在该连接调用 action 后推送相关事件”。
6. 支持客户端发起的 action：解析 `{"action","params","echo"}`，按 5.1 返回；未知 action 返回 103。
7. 关闭码：鉴权失败 1008（policy violation）、协议错误 1002、正常关闭 1000；NoneBot 对缺 `X-Self-ID` 会 1008，可据此模拟。
8. 重连：记录重连间隔与次数；真实实现 3–5 s，蜜罐可接受并在第 3 次后延迟 10 s，观察客户端行为。

**反向 WS 客户端仿真（蜜罐作为客户端连攻击者）**：仅在受控实验环境使用；默认**不要**主动外连，避免被用作跳板。若必须，限制目标白名单、无敏感数据、速率限制。

### 5.3 Web 面板仿真

**通用架构：**

- 每个面板一个独立 asyncio HTTP 站点，绑定模拟端口；静态资源可用极简 HTML/JS，但登录 API、字段名、错误文案、跳转路径要与真实产品一致。
- 登录成功后发一个**假 JWT**（`alg:none` 或自签），claims 含 `username`、`role:"admin"`、`exp`；不要用真实密钥。
- 提供假“配置页”：展示 `config.yml`/`onebot11_<QQ>.json`/`appsettings.json` 的片段，其中嵌入**蜜罐 token**（如 `access_token: "hp-<random>"`），用于观察攻击者是否回连/复用。
- 提供假“日志页”：滚动显示连接、发送、错误日志，含伪造的 QQ 号与群号；日志中不要出现真实内网 IP/凭据。
- 提供假“插件市场”：列表含常见插件（`nonebot-plugin-*`、`koishi-plugin-*`），安装按钮返回成功但不下载/执行。
- 所有 POST body 原样记录（限制大小），包括命令执行、文件上传、SQL、模板注入 payload；**绝不执行**。

**重点面板端点：**

| 面板 | 仿真端点 |
|---|---|
| NapCat | `GET /webui`、`POST /api/auth/login`、`POST /api/QQLogin/GetQQLoginQrcode`、`POST /api/QQLogin/CheckLoginStatus`、`GET /api/QQLogin/GetQuickLoginListNew`、`POST /api/QQLogin/SetQuickLogin`、`GET /api/QQLogin/GetQQLoginInfo` |
| LLOneBot | `GET /`、`POST /login`、`GET /qrcode`、`GET /api/config`、`POST /api/config` |
| NoneBot webui | `GET /webui`、`POST /webui/api/login`、`GET /webui/api/plugins`、`GET /webui/api/store` |
| Koishi | `GET /`、`GET /api/console`、WS 日志、`POST /api/plugin/config`、`GET /market` |
| Guoba | `GET /`、`POST /api/login`、`GET /api/config`、`GET /api/plugin`、`GET /api/log` |
| AstrBot | `GET /`、`POST /api/auth/login`、`GET /api/chat`、`GET /api/plugin`、`GET /api/log` |
| LangBot | `GET /`、`POST /api/auth/login`、`GET /api/platform`、`GET /api/plugin` |
| qfish | `GET /?t=`、`GET /qrpage?t=`、`GET /api/session`、`GET /api/group` |
| LittlePaimon | `GET /LittlePaimon/login`、`POST /LittlePaimon/login`、`GET /LittlePaimon/api/*` |

### 5.4 QR 登录流程仿真

**状态机（与 QQ 扫码语义对齐）：**

| 状态 | 数值（常见） | 含义 | 蜜罐行为 |
|---|---|---|---|
| waiting | 0/1 | 未扫码 | 返回二维码 PNG + ticket |
| scanned | 2 | 已扫码未确认 | 延迟 2–5 s 后进入 |
| confirmed | 3 | 已确认 | 发假 uin/token，跳转面板 |
| expired | 4 | 过期 | 60–120 s 后；提供刷新 |

**接口设计：**

- `GET/POST /api/QQLogin/GetQQLoginQrcode` → `{"code":0,"data":{"qrcode":"<base64 png>","qrcodeurl":"https://honeypot.invalid/qqlogin?ticket=<rand>","url":"..."}}`
- `POST /api/QQLogin/CheckLoginStatus` → `{"code":0,"data":{"isLogin":false,"uin":"","qrcodeurl":"..."}}`，轮询期间按状态机变化。
- `GET /api/QQLogin/GetQuickLoginListNew` → 返回 0–2 个假账号（`uin`、`nickname`、`avatar`）。
- `POST /api/QQLogin/SetQuickLogin` → 记录 `uin`，返回成功。

**二维码内容：**

- **不要**生成真实的 `https://ssl.ptlogin2.qq.com/ptqrshow?...` 或任何指向腾讯的登录 URL；使用不可路由域名（`https://honeypot.invalid/...`）或纯随机 ticket，确保手机 QQ 扫码不会真的发起登录。
- 二维码 PNG 用 `qrcode` 库生成，尺寸 200–300 px，带 QQ 蓝白风格边框；可直接返回 base64 data URI 或 `image/png`。
- 页面上放“使用手机 QQ 扫码登录”“二维码已失效，点击刷新”等真实文案；记录刷新次数（攻击者常借此探测）。

**凭据捕获：**

- 若攻击者在面板输入 QQ 号/密码/短信验证码（部分仿冒页会诱导），全部记录；蜜罐不应主动伪造“请输入密码”的 QQ 官方页面，以免涉及钓鱼伦理/法律风险——只做产品自身的扫码流程。
- 记录 `uin`、`token`、`ticket`、`qrcodeurl`、`User-Agent`、来源 IP；这些是攻击者试图“接管机器人”的直接证据。
- 确认后展示一个假 Dashboard，含假群列表与“已登录”状态，继续观察后续 action。

### 5.5 Token / 凭据捕获清单

| 凭据 | 出现位置 | 示例 | 处置 |
|---|---|---|---|
| OneBot access_token | `Authorization: Bearer`、`?access_token=` | `abc123` | 记录、标记为凭据、支持回放检测 |
| HTTP POST secret | 配置/签名验证 | `secret: xyz` | 记录；用其验证 `X-Signature` |
| WebUI token | `webui.json`、URL `?token=` | 随机 32 位 | 记录；尝试登录其他蜜罐实例 |
| WebUI 密码/JWT | 登录 body、Cookie | `admin` / `eyJ...` | 记录；JWT 解析 claims |
| NapCat WebUI hash | `/api/auth/login` body | `SHA256(token+".napcat")` | 记录；不可逆但可做字典比对 |
| Mirai verifyKey | `setting.yml`、`/verify` body | `1234567890` | 记录；换 sessionKey |
| Mirai sessionKey | 响应/`sessionKey` header | 随机 | 记录；用于后续 API 调用 |
| Satori/Chronocat token | `chronocat.yml`、`Authorization` | `DEFINE_CHRONO_TOKEN` | 记录 |
| QQ 官方 AppID/AppSecret | 管理后台、环境变量 | `102xxxx` / 32 位 | 高价值；记录但不调用 |
| QQ 官方 webhook 签名 | `X-Signature-Ed25519` | hex | 记录；验证公钥 |
| qfish consoleToken | URL `?t=`、`console-token.txt` | 随机 | 记录 |
| TRSS/Guoba token | 配置、登录链接 | 随机 | 记录 |

**存储与使用：**

- 凭据与普通日志分离，加密存储（如 AES-GCM，密钥不在蜜罐容器内），访问审计。
- 记录时保留原始大小写与空白；token 可能包含 `|`、`,`（Shamrock 多 token），不要按空白截断。
- 不回显完整 token 到公开日志/前端；内部索引可用哈希。
- 监控“同一 token 从不同 IP 回连”的行为，识别凭据复用/攻击者横向移动。

### 5.6 高保真细节与反指纹

| 维度 | 真实行为 | 蜜罐易错点 |
|---|---|---|
| `get_version_info` | 与实现/端口匹配 | 所有端口返回同一版本；NapCat 端口返回 go-cqhttp |
| `message_id` | 递增、可能很大 | 每次从 1 开始；用 32 位溢出 |
| 响应时间 | 5–50 ms 抖动 | 0 ms；或固定 100 ms |
| HTTP 状态 | 失败也 200 | 失败返回 500/404 |
| 错误文案 | 中文/英文混合，产品特有 | 统一 `error` |
| 心跳 | 5000 ms，`interval` 一致 | 不发心跳；或 1 s 一次 |
| `X-Self-ID` | 与 `get_login_info.user_id` 一致 | 两处不一致 |
| WS 关闭 | 1008/1000 | 直接 TCP RST |
| 配置路径 | 产品特有 | 所有产品都返回 `/config.yml` |
| 事件 `self_id` | 与连接一致 | 随机 |
| 二维码 | 有状态轮询、过期 | 静态图片永远有效 |
| 面板静态资源 | 产品 favicon/标题 | 默认 Python HTTP 目录列表 |

### 5.7 事件注入与交互深度

- 对调用 `send_group_msg` 的客户端，返回成功后可延迟 1–3 s 推送一条 `message_sent` 事件（若实现支持），模拟真实回显。
- 对调用 `get_group_list` 后，可推送 `notice`（`group_increase`/`group_ban`）制造“活群”假象，但不要高频。
- 对 `set_group_ban`/`set_group_kick`，返回成功后推送对应 `notice`，`operator_id` 用假管理员。
- 对 `upload_group_file`，返回 `file_id` 后推送 `group_upload` notice，文件名用攻击者上传的名字（回显增强真实感），但不落盘。
- 对 `delete_msg`，若 `message_id` 不存在返回 `retcode:202`（对象不存在），更真实。

---

## 6. 端口映射

| 端口 | 产品/用途 | 协议 | 蜜罐优先级 | 备注 |
|---|---|---|---|---|
| 80 | QQ 官方 webhook（可选） | HTTP | P2 | 官方只允许 80/443/8080/8443 |
| 443 | QQ 官方 webhook / 反代 | HTTPS | P2 | 需证书；蜜罐可自签 |
| 2280 | LangBot 旧 aiocqhttp | HTTP/WS | P2 | 反向 WS `/ws` |
| 2536 | TRSS-Yunzai | HTTP/WS | P1 | `/OneBotv11`、`/guoba` |
| 3000 | NapCat / LLOneBot HTTP | HTTP | P0 | 最常被扫描的 OneBot 端口之一 |
| 3001 | NapCat / LLOneBot 正向 WS | WS | P0 | 常与 3000 成对出现 |
| 3080 | LLOneBot WebUI | HTTP | P1 | 扫码登录页 |
| 50831 | Guoba 独立面板 | HTTP | P1 | TRSS 下改为 2536 `/guoba` |
| 5140 | Koishi Console | HTTP/WS | P0 | 默认无鉴权 |
| 5300 | LangBot WebUI | HTTP | P1 | 首次初始化管理员 |
| 5500 | Chronocat Satori | HTTP/WS | P2 | Satori 协议 |
| 5600 | LLOneBot Satori | HTTP/WS | P2 | 与 OneBot 并存 |
| 5700 | go-cqhttp HTTP / Shamrock 示例 | HTTP | P1 | 旧扫描器首选 |
| 5800 | Shamrock 主动 WS | WS | P1 | Android 端口转发 |
| 6099 | NapCat WebUI | HTTP | P0 | `?token=` 登录、QR API |
| 6185 | AstrBot Dashboard | HTTP | P1 | 默认 `astrbot`/随机 |
| 6199 | AstrBot aiocqhttp 反向 WS | WS | P1 | 路径 `/ws` |
| 6700 | go-cqhttp / ZeroBot 正向 WS | WS | P1 | 常见默认 |
| 7700 | go-cqhttp pprof | HTTP | P3 | 调试端口，信息泄漏 |
| 8080 | NoneBot2 / Hoshino / Mirai / Lagrange ReverseWS | HTTP/WS | P0 | 多产品复用，需按路径/头区分 |
| 8081 | Lagrange ForwardWS / mirai-api-http WS | WS | P1 |  |
| 8082 | Lagrange HttpPost | HTTP | P2 |  |
| 8083 | Lagrange Http | HTTP | P2 |  |
| 8090 | qfish 控制台 | HTTP | P2 | `?t=` token、`/qrpage` |
| 8443 | QQ 官方 webhook（可选） | HTTPS | P2 |  |
| 9222 | yobot 面板 | HTTP | P3 | Hoshino 生态 |
| 13579 | LittlePaimon WebUI | HTTP | P1 | `/LittlePaimon/login` |
| 16530 | Chronocat Red | HTTP/WS | P2 |  |

**冲突处理：**

- 真实管理服务占用 65530–65533，蜜罐不得绑定这些端口；端口表全部避开。
- 8080 被多个产品复用：同一 IP 只能有一个监听。建议按“源 IP/ Host 头/路径/UA”分流，或在不同模拟 IP 上分别绑定；至少保证 `/onebot/v11/ws`、`/ws`、`/OneBotv11` 三类路径都能命中。
- 3000/3001 成对出现时，HTTP 与 WS 分别响应；不要在一个端口上同时讲两种协议（除非实现确实复用，如 mirai-api-http 的 8080）。

---

## 7. 风险与隔离

### 7.1 网络隔离

- **禁止出站到腾讯/QQ 域名**：`*.qq.com`、`*.tencent.com`、`*.gtimg.com`、`*.qpic.cn`、`*.qlogo.cn`、`*.ptlogin2.qq.com`、`*.qq.com.cn` 等全部 deny；DNS 黑洞或返回 `127.0.0.1`。
- 蜜罐容器使用独立 network namespace / Docker network，**不得**与 65530–65533 的真实管理服务同网段直连；管理面走独立管理网/跳板。
- 默认 **不主动外连**（反向 WS 客户端、webhook 重试、插件市场下载、二维码上报全部禁用）。若需模拟外连，使用白名单 + 无敏感数据 + 速率限制。
- 禁止挂载宿主机敏感目录；根文件系统只读；`/tmp` 使用 tmpfs + 配额；禁止 `--privileged`、`CAP_SYS_ADMIN`、Docker socket。
- 资源限制：CPU/内存/连接数/每 IP 速率；HTTP body 上限（如 1 MB）、WS 帧上限、上传文件上限（如 8 MB，且不落盘）。
- 日志与凭据存储独立卷，权限最小化；保留期与脱敏策略先定好。

### 7.2 应用隔离

- 所有 action **只记录不执行**：不真的发消息、不禁言、不踢人、不上传、不下载、不执行 `set_restart`/`clean_cache`。
- 文件相关 action（`upload_group_file`、`download_file`、`get_image`、`get_record`）只解析元数据，拒绝路径穿越、`file://`、UNC、压缩包;不写磁盘。
- Web 面板的“配置保存/插件安装/命令执行”一律返回成功但空操作；对上传的 webshell/脚本只做静态记录，不落盘到可执行目录。
- 反序列化：只接受 JSON，拒绝 pickle/Java serialized/YAML 自定义标签；限制嵌套深度。
- 模板/命令注入 payload 原样记录到隔离的“攻击日志”，不要拼接进 shell/SQL/模板。
- 二维码：只生成指向不可路由域的 ticket，**绝不**生成真实 QQ 登录二维码；页面不诱导输入 QQ 密码（避免钓鱼定性）。
- 速率限制：`send_*` 每连接 1–5 次/秒；`get_*` 10–20 次/秒；超限返回 `retcode:203`（频率限制），模拟真实风控。

### 7.3 法律与合规

- 蜜罐只收集攻击者主动提交的数据；不主动扫描、不反制、不下载恶意样本到生产网。
- 凭据（token/密码/AppSecret）属于敏感数据，按最小必要收集、加密存储、限定访问、定期销毁；报告与工单中脱敏。
- 遵守 QQ/腾讯服务条款与当地法律；不利用捕获的 token 登录真实账号、不读取真实消息、不向真实群发消息。
- 若蜜罐对外暴露，需在允许范围内（云厂商备案/安全评估/授权）运行；风险与隔离方案需安全负责人签字。

### 7.4 可用性与一致性

- 全端口蜜罐的模拟端口不能影响真实管理服务；端口绑定失败要降级而非崩溃。
- 每个模拟产品独立进程/协程，崩溃隔离；健康检查与自动重启。
- 时间同步：事件 `time` 用 UTC 秒级；面板日志时间与系统一致，避免时区指纹。
- 版本一致性：同一 IP 上 3000/3001/6099 返回同一产品版本；不同 IP 可模拟不同产品，便于对比。
- 观测：记录连接五元组、路径、头、body 摘要、action 序列、token 指纹；支持按 `self_id`/token 关联多端口会话。

---

## 8. 参考链接

### 协议与规范

1. OneBot 11 规范（公开 API）：https://github.com/botuniverse/onebot-11/blob/master/api/public.md
2. OneBot 11 事件：https://github.com/botuniverse/onebot-11
3. OneBot 11 HTTP 通信：https://github.com/botuniverse/onebot-11/blob/master/communication/http.md
4. OneBot 11 反向 WS：https://github.com/botuniverse/onebot-11/blob/master/communication/ws-reverse.md
5. OneBot 12 动作响应：https://12.onebot.dev/connect/data-protocol/action-response/
6. OneBot 12 HTTP Webhook：https://12.onebot.dev/connect/communication/http-webhook/
7. OneBot 12 规范仓库：https://github.com/botuniverse/onebot
8. OneBot 官网：https://onebot.dev/
9. OneBot 11 事件镜像：https://onebots.pages.dev/protocol/onebot-v11/event
10. OneBot 11 Action 镜像：https://onebots.pages.dev/protocol/onebot-v11/action

### 实现

11. NapCatQQ：https://github.com/NapNeko/NapCatQQ
12. NapCat 文档：https://napneko.pages.dev/config/basic
13. NapCat 登录方式（DeepWiki）：https://deepwiki.com/NapNeko/NapCatQQ/4.1-login-methods
14. NapCat Docker：https://github.com/NapNeko/NapCat-Docker
15. LLOneBot：https://github.com/LLOneBot/LLOneBot
16. LLBot 配置：https://luckylillia.com/guide/config
17. Lagrange.Core：https://github.com/LagrangeDev/Lagrange.Core
18. Lagrange.OneBot 配置：https://lagrangedev.github.io/Lagrange.Doc/v1/Lagrange.OneBot/Config/
19. Lagrange Docker：https://github.com/LagrangeDev/Lagrange.Core/blob/master/Docker_zh.md
20. go-cqhttp：https://github.com/Mrs4s/go-cqhttp
21. go-cqhttp 配置：https://docs.go-cqhttp.org/guide/config.html
22. go-cqhttp API：https://docs.go-cqhttp.org/api/
23. OpenShamrock：https://github.com/whitechi73/OpenShamrock
24. OpenShamrock 配置：https://whitechi73.github.io/OpenShamrock/guide/configuration.html
25. Overflow：https://github.com/MrXiaoM/Overflow
26. Chronocat：https://github.com/chrononeko/chronocat
27. Chronocat 配置：https://chronocat.vercel.app/v01/config
28. AstralGocq：https://github.com/ProtocolScience/AstralGocq
29. Konata.Core：https://github.com/KonataDev/Konata.Core

### 框架与面板

30. NoneBot2：https://github.com/nonebot/nonebot2
31. NoneBot adapter-onebot 配置：https://onebot.adapters.nonebot.dev/docs/guide/setup/
32. nonebot-plugin-webui：https://pypi.org/project/nonebot-plugin-webui/
33. nb-cli-plugin-webui：https://github.com/nonebot/cli-plugin-webui
34. Koishi：https://github.com/koishijs/koishi
35. Koishi 控制台/平台文档：https://koishi.chat/zh-CN/manual/usage/platform.html
36. Yunzai-Bot：https://github.com/Le-niao/Yunzai-Bot
37. TRSS-Yunzai：https://github.com/TimeRainStarSky/Yunzai
38. Guoba-Plugin：https://github.com/guoba-yunzai/guoba-plugin
39. HoshinoBot：https://github.com/Ice9Coffee/HoshinoBot
40. LittlePaimon：https://github.com/CMHopeSunshine/LittlePaimon
41. ZeroBot：https://github.com/FloatTech/ZeroBot
42. Mirai：https://github.com/mamoe/mirai
43. mirai-api-http：https://github.com/project-mirai/mirai-api-http
44. AstrBot：https://github.com/AstrBotDevs/AstrBot
45. AstrBot 文档：https://docs.astrbot.app/
46. LangBot：https://github.com/langbot-app/LangBot
47. LangBot 文档：https://docs.langbot.app/
48. qfish：https://www.npmjs.com/package/qfish

### QQ 官方与安全

49. QQ 开放平台：https://q.qq.com
50. QQ Bot 文档：https://bot.q.qq.com/wiki/
51. QQ Bot 事件订阅：https://bot.q.qq.com/wiki/develop/api-v2/dev-prepare/interface-framework/event-emit.html
52. botgo SDK：https://github.com/tencent-connect/botgo
53. NcatBot 安全事故回顾：https://ippclub.org/从%20NapCat%20的重大安全事故谈网络安全/
54. QwenPaw OneBot 安全修复 PR：https://github.com/agentscope-ai/QwenPaw/pull/6676
55. SnowLuma 反向 WS 安全文档：https://github.com/snowluma/snowluma/blob/main/packages/sdk/REVERSE_WEBSOCKET.md

---

### 附：本报告未能验证的事项

- **WebFetch**：所有 URL 均被环境域名校验拦截，未能直接读取页面；协议字段以搜索摘要与多来源交叉核对为准。
- **Mr.Li / YuuBot**：未找到公开仓库，未分配独立指纹。
- **AstralGocq 默认端口**：继承 go-cqhttp 的 5700/6700 为推断，未在官方 README 中直接确认。
- **部分面板 API 路径**（Koishi/Guoba/AstrBot/LangBot/qfish）：来自部署教程与实现惯例，具体版本可能不同；上线前应以目标版本抓包校准，不要硬编码为唯一指纹。
