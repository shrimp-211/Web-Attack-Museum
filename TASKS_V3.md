# Honeypot v3 — Task Registry (2026-12-13)

Status legend: `[ ]` pending · `[~]` in progress · `[x]` done · `[!]` blocked

> 2026-12-15 核对：长期重试 `bq2dhxi1v` 的日志曾成功返回主机名和 `uid=0(root)`，当时负载约 36；随后只读检查再次在 SSH banner 阶段超时。没有重启或清除任何远端进程，远端部署/清理仍未验证。以下旧勾选项反映历史记录，不代表本次已重新验证。

## T0 — Restore management access (BLOCKER for deployment)
- [~] Recover SSH 65530: 长期连接曾到达 root shell，返回主机名、负载约 36、内存余量约 202MB、根分区 `/dev/vda3` 40G 已 100% 使用；随后连接再次在 banner 阶段超时。尚未能执行清理或部署。
- [ ] Remove experimental `hp-vm-test` QEMU container if still present.
- [ ] Verify hp-core, hp-dyn-ssh, TACACS/MSSQL/Oracle, monitoring.
- [ ] Record host load / free memory before any new deployment.

## T1 — Minecraft ecosystem: deep research + high-fidelity honeypots
Research (agent A):
- [ ] Java server: vanilla/Paper/Spigot/Purpur, Forge/Fabric/NeoForge, proxy (Velocity/BungeeCord), status ping, login/encryption, legacy ping.
- [ ] Bedrock/RakNet (UDP 19132) ping + login.
- [ ] RCON (25575/TCP), Query (25565/UDP), JMX/Spark, panel APIs.
- [ ] Panels: Pterodactyl/Pelican, Wings, Crafty Controller, AMP, McMyAdmin, Multicraft, MineOS, TCAdmin, LinuxGSM, MCSManager, 雨云/翼龙中文面板.
- [ ] Mod/plugin web backends: Dynmap, BlueMap, squaremap, LuckPerms web, Plan/Player Analytics, DiscordSRV, GeyserMC, ViaVersion, EssentialsX, WorldGuard.
- [ ] Produce `research/mc.md` + `research/mc.json` (≥20 projects, include obscure).
Build/deploy:
- [ ] Add MC panel personas (Pterodactyl client/application API, Crafty, MCSManager, Multicraft, AMP, Dynmap/BlueMap/Plan).
- [ ] Add RCON + Query + Bedrock/RakNet simulators.
- [ ] Extend Java MC login simulation (offline/online mode, encryption request, compression, mod handshake).
- [ ] Register canonical ports and personas; wire credential capture + events.
- [ ] Deploy, verify with real protocol clients (mcstatus, rcon-cli, bedrock ping), document.

## T2 — QQ bot ecosystem: deep research + full frontend/backend honeypots
Research (agent B):
- [ ] OneBot v11/v12 implementations: NapCat, LLOneBot, Lagrange.Core/OneBot, go-cqhttp, Shamrock, Overflow, Chronocat, Astral.
- [ ] Frameworks: NoneBot2, Koishi, Yunzai-Bot, HoshinoBot, mirai, TRSS, LittlePaimon, ZeroBot.
- [ ] Web UIs/backends: Koishi Console, NoneBot manager/plugin store, Yunzai web, bot dashboards, QR login flow, HTTP/WS API, webhook.
- [ ] Protocol details: access_token, X-Self-ID, HMAC signature, WS handshake, API actions, event JSON.
- [ ] Produce `research/qqbot.md` + `research/qqbot.json` (≥20 projects).
Build/deploy:
- [ ] OneBot v11 HTTP + WS + reverse-WS simulator (send_msg, get_login_info, get_group_list, get_friend_list, upload, events).
- [ ] NapCat/LLOneBot/Lagrange web panel + QR login page personas.
- [ ] Koishi console + NoneBot dashboard personas.
- [ ] Capture access tokens, bot QQ numbers, webhook secrets; emit structured events.
- [ ] Deploy and verify with real OneBot SDK clients, document.

## T3 — AI/LLM server ecosystem: deep research + honeypots
Research (agent C):
- [ ] Inference servers: Ollama, vLLM, SGLang, LMDeploy, TGI, llama.cpp server, LocalAI, Xinference, FastChat, TensorRT-LLM, Triton.
- [ ] Web UIs: Open WebUI, text-generation-webui, LibreChat, LobeChat, Chatbox, AnythingLLM, Jan, SillyTavern.
- [ ] Platforms: Dify, Flowise, n8n, Langflow, RAGFlow, FastGPT, Coze Studio, Langfuse, Weaviate/Qdrant/Milvus, ComfyUI, SD WebUI/Forge, Fooocus, InvokeAI.
- [ ] APIs: OpenAI-compatible /v1/models, /v1/chat/completions, /api/generate, /api/tags, embeddings; auth headers; streaming SSE.
- [ ] Produce `research/ai.md` + `research/ai.json` (≥25 projects).
Build/deploy:
- [ ] OpenAI-compatible LLM API persona (models/tags/chat/completions/embeddings, SSE streaming, key capture).
- [ ] Ollama native API persona (/api/tags, /api/generate, /api/chat, /api/pull).
- [ ] Panel personas: Open WebUI, Dify, ComfyUI, text-generation-webui, LibreChat, Flowise, Langfuse, Jupyter.
- [ ] Fake GPU/model inventory; prompt capture; optional LLM-backed replies via configured endpoint.
- [ ] Deploy and verify with OpenAI SDK + ollama client, document.

## T4 — Informatics Olympiad (OI) ecosystem: deep research + honeypots
Research (agent D):
- [ ] OJ platforms: HUSTOJ, QingdaoU/OnlineJudge, DOMjudge, HydroOJ, UOJ, SYZOJ, Vijos, LibreOJ, DMOJ, Codeforces polygon-like, Judge0, MOJ.
- [ ] Judges/sandboxes: testlib, LemonLime, Cena, Arbiter, DOMjudge judgehost, isolate, go-judge.
- [ ] Contest tools: CMS (Contest Management System), DOMjudge, ICPC tools, scoreboards, registration.
- [ ] Chinese ecosystems: 洛谷, 牛客, 计蒜客, OI Wiki tools, 一本通, 题库系统.
- [ ] Produce `research/oi.md` + `research/oi.json` (≥20 projects).
Build/deploy:
- [ ] HUSTOJ/QingdaoU/DOMjudge/HydroOJ web personas: login, register, problem list, problem detail, submit, status, ranklist, admin.
- [ ] Judge API/daemon protocol personas (DOMjudge REST, HUSTOJ judge heartbeat).
- [ ] Fake problems, submissions, verdicts, users; capture credentials and source code.
- [ ] Deploy and verify with browsers/HTTP clients, document.

## T5 — Vulnerable lab range (historical; retired runtime)
> 2026-12-15: 不再自动拉取或启动真实漏洞镜像。`backends.json` 保留为禁用的历史清单，`deploy.sh` 只调用只读 `verify.py`，`merge_backends.py` 只验证/存档。运行时有旧实验室匹配策略阻止启动。新增进程内、无真实漏洞的 Harbor Notes 复核场景（18089）与合成 `/range` 练习靶场；下面旧范围框仅保留作历史记录。

Research (agent E):
- [ ] Catalog images: DVWA, OWASP Juice Shop, WebGoat, bWAPP, Mutillidae, sqli-labs, xss-labs, upload-labs, Vulhub, Vulfocus, NodeGoat, RailsGoat, WrongSecrets, Kubernetes Goat, CI/CD Goat.
- [ ] Choose 8–12 with stable images, low resource use, canonical ports.
- [ ] Design isolation: internal Docker network, no egress, read-only where possible, CPU/mem/PID limits, dedicated URL paths/ports, full logging.
Build/deploy:
- [ ] Compose/run scripts + honeypot routing so each app appears on its canonical port.
- [ ] Per-app health checks, resource limits, restart policy, monitoring.
- [ ] Deploy and verify vulnerable endpoints are reachable only through intended path; document.
- [ ] Do not expose Docker API or host filesystem; no privileged containers.

## T6 — Small realistic personal project (no intentional vulnerabilities)
- [x] 本地 Flask 网站与容器文件：笔记/搜索/分享、文件上传、登录/CSRF/限流、管理员审计、Bearer API、安全响应头。
- [x] 本地结构化 JSONL 访问/原始请求/安全/审计日志、请求 ID、时间戳归档不删除、指标；完整记录头/查询串/正文/堆栈；`hp-lumen` 收集器全量转发字段与原始行。
- [x] 本地功能、全量日志保留、归档、收集器和管理接口测试通过。
- [ ] 服务器部署、反向/直接入口规划、真实客户端验证和浏览器检查（尚未执行）。

## Research deliverables (completed 2026-12-13)
- [x] `research/mc.md` + `research/mc.json` — 52 entries, 36 searches.
- [x] `research/qqbot.md` + `research/qqbot.json` — 32 entries, 50 searches.
- [x] `research/ai.md` + `research/ai.json` — 64 entries, 33 searches.
- [x] `research/oi.md` + `research/oi.json` — 41 entries, 33 searches.
- [x] `research/labs.md` + `research/labs.json` — 25 entries, 10 selected, 39 searches.

## Implementation progress（2026-12-15 本地核对）

以上 `[ ]` 旧清单是历史草稿；当前实测状态如下，未部署前不把服务器状态计入完成。
- [x] MC：补充 Java 多字节握手/截断检查、RCON/Query 原始包与凭据采集、Query 源绑定挑战与 basic/full stat、Bedrock framing；Pterodactyl/Pelican/Wings/Crafty/MCSManager/AMP/Dynmap/BlueMap/Plan 模拟；握手/登录/Query 原始包全量保留。
- [x] QQ：OneBot v11 HTTP 与 v11/v12 WebSocket 分歧处理、v12 独立本地端口 5712 的只读 HTTP 元动作、模拟面板和只读合成长度/类型事件；完整提交参数、令牌、消息正文与响应均保留。
- [x] AI：Ollama/OpenAI 兼容接口与 SSE、vLLM 健康/版本/load、`/tokenize`、`/detokenize`、`/pooling`、`/score`、`/rerank`、`/v1/responses`（含可选 SSE）、Open WebUI/Dify/ComfyUI/text-gen/Flowise/Langfuse/LiteLLM 等模拟；完整 prompt/messages/body 保留，模型响应回显仍仅限本地样例 ID。
- [x] 分发集成：专用和共享 HTTP 端口的匹配路径在通用动态后端之前进入模拟器；普通请求仍原样回放给真实后端；回环测试覆盖 OneBot 帧、MC 完整保留、模拟网站和全量日志。
- [x] 个人站 Lumen：真实功能、安全默认值、完整原始请求/审计/异常日志、不删除归档；收集器全量转发；本地测试通过。
- [x] Harbor Notes 18089：只读复核交互场景 + 合成练习靶场 `/range`；固定假 flag/文件，不代理到真实 Lumen、不执行命令/文件/SQL。
- [x] 管理后台：新增只读“真实服务与运维”视图，后端快照/审计/容器列表；API 鉴权、字段白名单和前端脚本已用本地测试检查。
- [x] 历史靶场：改为禁用清单；只读核查、运行时防启动、文档已更新。
- [ ] 服务器部署/远端路由/远端测试（根分区 100% 满、管理 SSH 不稳定；尚未执行远端变更）。
- [ ] 既有 `tests/selftest.py` 全量运行需含 `cryptography` 的服务器环境；当前本地 Python 缺少该模块，不能报告其通过。

## Cross-cutting
- [x] 全量保留：队列满阻塞不丢弃、事件永久保留（`retention_days=0`）、HTTP/WS/UDP/MC/OneBot/AI/证据包/容器日志/PCAP 不再截断或覆盖；基于 Ctx 的 TCP 模拟器记录完整双向 `raw_stream`；凭据仍加密存储并提供完整证据导出。
- [ ] Persona/端口目录/服务器 Prometheus/仪表盘需随部署再核对；本地新端口行为和测试已就绪。
- [x] 本地回归脚本：`test_v3_local.py`、`test_dispatch_local.py`、`test_lumen_local.py`、`test_ops_local.py`、`ops_ui.js`（2026-12-15 通过）。
- [ ] 文档已记录本地增量；README/GAP_ANALYSIS 的远端既定部署描述尚未现场复核。
- [x] 清理 SSH 隧道/临时文件只针对本次资源；本地 SSH 辅助脚本和私钥不随仓库提交（默认端口 65530）。
