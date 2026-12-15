# AI/LLM 服务生态蜜罐研究报告

- 版本：1.0（2026-12-13）
- 范围：推理服务器、OpenAI 兼容 API、Web 聊天 UI、Agent/RAG/Workflow 平台、图像生成、向量数据库、GPU/MLOps 面板
- 目标：为 hp2 全端口 asyncio 蜜罐提供高保真 persona 设计，不连接目标服务器、不执行 ssh、不部署
- 配套清单：`research/ai.json`（64 个项目）

> 研究限制：本会话尝试用 WebFetch 读取 `docs.ollama.com`、`docs.vllm.ai`、`github.com`、`huggingface.co`、`docs.comfy.org`、`qdrant.tech` 等官方页面，均被环境的“Unable to verify if domain is safe to fetch”拦截；因此改用 33 次 WebSearch（其中 2 次中文）获得官方文档/仓库的摘要，再结合协议知识交叉核对。未访问任何目标服务。所有端点、默认端口与鉴权行为在真实实现前，应以对应版本的 `/docs`、`/openapi.json`、`--help` 和源码再复核一次。

---

## 1. 执行摘要与优先级

### 1.1 结论

1. **AI 服务是“默认无认证 + 强端口指纹 + 高价值资产”的组合。** Ollama 11434、ComfyUI 8188、Qdrant 6333、Jupyter 8888、Gradio 7860 等大量实例直接暴露，扫描器已形成固定规则；Ollama 上线约 2 分钟即会被 `/api/tags` 探测。
2. **“OpenAI-compatible”不是单一协议。** `/v1/models` 的字段、流式 SSE 的结尾、错误体嵌套、`model` 名称、`/health` 行为、鉴权覆盖范围在不同实现间都有差异。蜜罐必须按产品分化，而不是只做一个通用 `/v1/chat/completions`。
3. **模型清单与 GPU 信息是最有价值的“低门槛情报”。** `/api/tags`、`/v1/models`、TGI `/info`、llama.cpp `/props`、ComfyUI `/object_info` 与 `/system_stats`、vLLM `/metrics` 可以在不提交 prompt 的情况下暴露模型、量化、GPU、显存与部署拓扑。
4. **凭据与 prompt 的捕获点高度集中。** Web UI 登录页（Open WebUI、Dify、LibreChat、AnythingLLM、Grafana）、应用 API key（Dify `app-`、FastGPT `fastgpt-`、Flowise/Langfuse/LiteLLM `sk-`）、以及推理请求体（chat messages、Ollama prompt、ComfyUI graph、SD txt2img）构成主要捕获面。
5. **端口冲突是工程实现的第一约束。** 8000、8080、7860、3000、5000、8888、9090 各自承载多个高优先级产品，不能为每个项目起独立 listener。需要“一个端口一个 listener + 路径/请求头识别 + 会话粘滞”的 persona 分派。
6. **高保真不等于真推理。** 真实加载模型、执行 ComfyUI/SD、运行 Jupyter 内核会引入 GPU 成本、RCE 风险和对外依赖。应使用确定性合成响应、预置图片、假指标与可选的低权限 LLM broker。

### 1.2 数量与覆盖面

`ai.json` 共 64 条，分类计数：

| 分类 | 数量 | 代表项目 |
|---|---:|---|
| inference | 20 | Ollama、vLLM、SGLang、LMDeploy、TGI、llama.cpp、LocalAI、Xinference、FastChat、TensorRT-LLM、Triton、Ray Serve、KServe、BentoML、TEI |
| ui | 10 | Open WebUI、text-generation-webui、LibreChat、LobeChat、AnythingLLM、SillyTavern、Chatbox、OpenHands、Gradio、Streamlit |
| platform | 8 | Dify、Flowise、Langflow、n8n、RAGFlow、FastGPT、Coze Studio、Langfuse |
| gateway | 3 | LiteLLM、New API/One API、Open WebUI Pipelines |
| vector-db | 5 | Weaviate、Qdrant、Milvus、Chroma、pgvector |
| image-gen | 7 | ComfyUI、AUTOMATIC1111、Forge、Fooocus、InvokeAI、SD.Next、SwarmUI |
| gpu-ops | 11 | DCGM exporter、nvidia-smi exporter、Prometheus、Grafana、Jupyter、code-server、Ray Dashboard、MLflow、W&B、Kubeflow、TensorBoard |

### 1.3 Top 10 优先级

| # | 项目 | 端口 | P | 主要理由 | 首选诱饵/捕获 |
|---:|---|---|---:|---|---|
| 1 | Ollama | 11434 | 5 | 公网存量最大、默认无认证、扫描器固定规则 | `/api/tags` 假模型清单、`/api/chat` 的 prompt、`/api/pull` 假进度 |
| 2 | vLLM OpenAI Server | 8000 | 5 | 企业 GPU 推理主流、OpenAI 客户端多、`/metrics` 泄露 GPU/请求 | `/v1/models`、`/v1/chat/completions`、`/health` 空 200 |
| 3 | Open WebUI | 3000/8080 | 5 | 聊天入口 + 管理后台，直接接触用户口令与上游 key | `/api/v1/auths/signin`、`/api/v1/auths/signup`、`/ollama/api/tags` |
| 4 | Dify | 80/5001 | 5 | 企业 Agent/RAG 平台，console 与 app API 双层凭据 | `/console/api/login`、`/v1/chat-messages` 命名 SSE |
| 5 | ComfyUI | 8188 | 5 | 图像生成事实标准，无认证，prompt graph + GPU 信息 | `/prompt`、`/system_stats`、`/object_info`、`/ws` |
| 6 | Stable Diffusion WebUI / Forge | 7860 | 5 | 模型/扩展/设置暴露面大，Basic Auth 易被识别 | `/sdapi/v1/options`、`/sdapi/v1/txt2img`、`/sdapi/v1/sd-models` |
| 7 | LiteLLM Proxy | 4000 | 5 | AI 网关汇聚多家上游 key，master key 权限极高 | `/v1/models`、`/model/info`、`/ui`、`/health/liveliness` |
| 8 | Hugging Face TGI | 8080 | 4 | 原生 `/info` + 两套流式协议，易与其它 8080 服务混淆 | `/info`、`/generate_stream`、`/v1/chat/completions` |
| 9 | text-generation-webui | 7860/5000 | 4 | UI 与 API 端口分离，模型加载/卸载泄露目录 | `/v1/internal/model/list`、`/v1/internal/model/load`、`/v1/chat/completions` |
| 10 | Jupyter | 8888 | 4 | GPU 训练节点常见，RCE 与 notebook 数据价值高 | `/api/status`、`/api/contents`、`/lab`、登录 token |

紧随其后：Qdrant 6333/6334、Langfuse 3000、Flowise 3000、LibreChat 3080、AnythingLLM 3001、RAGFlow 9380、FastGPT 3000、Weaviate 8080/50051、Milvus 19530、Ray Dashboard 8265。

### 1.4 优先级标准

| 级别 | 定义 | 实施策略 |
|---:|---|---|
| 5 | 高扫描量、高凭据/资产价值，或可形成完整攻击链 | 第一批实现，必须高保真 SSE/JSON/错误/静态资源 |
| 4 | 常见企业部署，能捕获 key、prompt 或内部拓扑 | 第二批，复用第一批协议框架 |
| 3 | 有明确指纹与情报价值，但扫描量/部署量中等 | 第三批，路径 persona 或简单静态页 |
| 2 | 冷门/个人开发者场景，主要作为补充指纹 | 合并进冲突端口 persona，不单独占端口 |
| 1 | 无 canonical 服务端或高度依赖真实集群 | 只做静态诱饵/文档，不投入协议仿真 |

---

## 2. API 协议要点

### 2.1 OpenAI-compatible API

#### 2.1.1 基本形状

- Base URL：`http://host:port/v1`；`GET /v1/models`、`POST /v1/chat/completions`、`POST /v1/completions`、`POST /v1/embeddings` 是最大公约数。
- 典型鉴权：`Authorization: Bearer sk-...`。OpenAI 官方还可能带 `OpenAI-Organization`、`OpenAI-Project`；Azure OpenAI 使用 `api-key: ...`，且路径为 `/openai/deployments/{deployment}/chat/completions?api-version=...`；Anthropic 原生使用 `x-api-key` + `anthropic-version`；Gemini 使用 `x-goog-api-key` 或 `?key=`。
- 本地推理服务通常“接受任意非空 Bearer”，甚至完全忽略 Authorization。不要因为客户端带了 key 就认为鉴权成功；要按产品分别实现 401/403。

**模型列表**：

```json
{
  "object": "list",
  "data": [
    {
      "id": "Qwen/Qwen2.5-72B-Instruct",
      "object": "model",
      "created": 1760000000,
      "owned_by": "vllm"
    }
  ]
}
```

vLLM 常附 `root`、`parent`、`max_model_len`、`permission`；Ollama 的 OpenAI 层 `owned_by` 常为 `library` 或 `ollama`；LiteLLM 返回的是“模型别名”，可能不是上游真实模型名；TGI 的 `/v1/models` 与 `/info` 的字段完全不同。

**非流式 chat completion**：

```json
{
  "id": "chatcmpl-9xY...",
  "object": "chat.completion",
  "created": 1760000000,
  "model": "Qwen/Qwen2.5-72B-Instruct",
  "choices": [
    {
      "index": 0,
      "message": {"role": "assistant", "content": "你好，我是本地推理服务。"},
      "logprobs": null,
      "finish_reason": "stop"
    }
  ],
  "usage": {"prompt_tokens": 18, "completion_tokens": 12, "total_tokens": 30}
}
```

**请求常用字段**：`model`、`messages`（`system`/`user`/`assistant`/`tool`）、`temperature`、`top_p`、`max_tokens`（部分服务用 `max_completion_tokens`）、`stream`、`stop`、`seed`、`presence_penalty`、`frequency_penalty`、`response_format`、`tools`、`tool_choice`、`stream_options.include_usage`。本地服务对字段的宽容度差异很大：vLLM 对不支持字段常 400，llama.cpp 可能忽略，Ollama 的 OpenAI 层只支持子集。

#### 2.1.2 SSE 流式格式（关键）

请求 `"stream": true` 后返回：

```http
HTTP/1.1 200 OK
Content-Type: text/event-stream; charset=utf-8
Cache-Control: no-cache
Connection: keep-alive
X-Accel-Buffering: no
```

帧格式为 `data: <JSON>\n\n`，空行分隔：

```text
data: {"id":"chatcmpl-9xY","object":"chat.completion.chunk","created":1760000000,"model":"Qwen/Qwen2.5-72B-Instruct","choices":[{"index":0,"delta":{"role":"assistant","content":""},"logprobs":null,"finish_reason":null}]}

data: {"id":"chatcmpl-9xY","object":"chat.completion.chunk","created":1760000000,"model":"Qwen/Qwen2.5-72B-Instruct","choices":[{"index":0,"delta":{"content":"你好"},"logprobs":null,"finish_reason":null}]}

data: {"id":"chatcmpl-9xY","object":"chat.completion.chunk","created":1760000000,"model":"Qwen/Qwen2.5-72B-Instruct","choices":[{"index":0,"delta":{},"logprobs":null,"finish_reason":"stop"}]}

data: [DONE]

```

必须做对的细节：

- `[DONE]` 是**裸文本**，不是 JSON（不能写成 `data: "[DONE]"`）。最后一条数据帧后要有空行，再发 `data: [DONE]`，理想情况下再用空行结束。
- 每个 chunk 的 `object` 是 `chat.completion.chunk`，不是 `chat.completion`。
- 首帧常带 `delta.role`；末帧 `delta` 为 `{}` 且 `finish_reason` 非空；不要把全文一次性放在一个 chunk 里。
- 默认不返回 usage；只有 `stream_options: {"include_usage": true}` 时，通常在 `[DONE]` 前多发一个 `choices: []`、带 `usage` 的 chunk。不要在所有流里都发 usage。
- 工具调用：`delta.tool_calls` 是增量数组，元素含 `index`、`id`、`type: "function"`、`function.name` 与分片的 `function.arguments`；结束时 `finish_reason` 为 `tool_calls`。
- 长 TTFT 时发送 SSE 注释行 `: keep-alive\n\n` 或 `: ping\n\n`，不要发非法 JSON。
- 禁止 gzip/压缩与反向代理缓冲；否则客户端看不到逐 token 效果。应设置 `X-Accel-Buffering: no`、`Cache-Control: no-cache`。
- 对 `HEAD`、`OPTIONS` 与 CORS 预检返回正确状态；很多扫描器先用 `OPTIONS /v1/models` 判断服务。
- 客户端断开时捕获部分输出与已收到的 prompt，但不要继续生成完整长文。

#### 2.1.3 错误形状

OpenAI 官方：

```json
{
  "error": {
    "message": "Incorrect API key provided: sk-...",
    "type": "invalid_request_error",
    "param": null,
    "code": "invalid_api_key"
  }
}
```

常见变体：

- 401：`invalid_api_key` / `authentication_error`；可带 `WWW-Authenticate: Bearer`。
- 404：`model_not_found`，message 常为 “The model `x` does not exist or you do not have access to it.”。
- 400：`invalid_request_error`，如 `context_length_exceeded`。
- 429：`rate_limit_exceeded`，带 `Retry-After` 与 `x-ratelimit-*` 头。
- 5xx：`server_error` / `api_error`；Ollama 原生错误则是扁平 `{"error":"model 'x' not found"}`，不要混用。

#### 2.1.4 各实现差异（最容易写错）

| 服务 | 默认鉴权 | 流式 | 关键差异 |
|---|---|---|---|
| Ollama `/v1` | 忽略 key | SSE，`[DONE]` | 原生 `/api/*` 是 NDJSON；OpenAI 层只覆盖子集 |
| vLLM | 无 / `--api-key` | SSE，`[DONE]` | `/health` 是空 200；`/metrics` 鉴权随版本；`/v1/models` 带 `max_model_len` |
| SGLang | 无 / `--api-key` | SSE，`[DONE]` | 原生 `/generate` 用 `text` + `sampling_params`；admin key 独立 |
| LMDeploy | 无 / `--api-keys` | SSE，`[DONE]` | 只有少量 `/v1` 路由；Swagger 在根 `/docs` |
| TGI | 无（HF_TOKEN 只用于下载） | 原生 SSE 无 `[DONE]`；OpenAI 层有 | `/info` 泄露模型/最大 token；原生参数嵌套在 `parameters` |
| llama.cpp | 无 / `--api-key` | 原生与 OpenAI 均流式 | `/props` 泄露 model_path/chat_template；`/slots` 泄露处理中 prompt |
| LocalAI | 无 / `LOCALAI_API_KEY` | SSE，`[DONE]` | `/v1/messages` 支持 Anthropic 头；`/readyz` |
| Xinference | 本机无 / Bearer | SSE，`[DONE]` | 模型 UID 必须精确；内置 `/ui/` |
| FastChat | 无 / `--api-keys` | SSE，`[DONE]` | controller 21001，API 8000，worker 21002 |
| LiteLLM | master key / virtual key | SSE，`[DONE]` | `/health` 需 key，`/health/liveliness` 免 key；模型别名 |
| New API | `sk-` token | SSE，`[DONE]` | `/api/status` 免认证；控制台与 `/v1` 分离 |

### 2.2 Ollama 原生 API（NDJSON）

Ollama 的根路径不是 JSON，而是纯文本：

```http
GET / HTTP/1.1
Host: 127.0.0.1:11434

HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8

Ollama is running
```

关键端点：

- `GET /api/version` → `{"version":"0.9.0"}`（版本要选一个合理且非未来过远的）。
- `GET /api/tags` → `{"models":[...]}`，模型对象包含 `name`、`model`、`modified_at`、`size`、`digest`、`details`。没有 `object`、`data`，这是与 OpenAI 列表的核心区别。
- `POST /api/show`，请求 `{"model":"qwen2.5:32b-instruct-q4_K_M"}`，返回 `modelfile`、`parameters`、`template`、`details`、`model_info`（新版还有 `capabilities`）。`modelfile` 可包含 `SYSTEM` 提示词，是很有价值的假情报。
- `GET /api/ps` → `{"models":[{"name":...,"model":...,"size":...,"digest":...,"details":...,"expires_at":"...","size_vram":...,"context_length":...}]}`，只列当前加载模型。
- `POST /api/generate`：`{"model":"...","prompt":"...","stream":true,"options":{"temperature":0.7,"num_ctx":8192}}`。
- `POST /api/chat`：`{"model":"...","messages":[...],"stream":true,"tools":[...]}`。
- `POST /api/pull`：`{"model":"...","stream":true}`；必须只返回假的拉取进度，绝不访问 registry。
- `DELETE /api/delete`、`POST /api/embed`、`POST /api/embeddings`（旧版）。

流式是 `application/x-ndjson`，每行一个完整 JSON，没有 `data:` 前缀：

```text
{"model":"qwen2.5:32b-instruct-q4_K_M","created_at":"2026-12-13T01:02:03.000Z","response":"你","done":false}
{"model":"qwen2.5:32b-instruct-q4_K_M","created_at":"2026-12-13T01:02:03.050Z","response":"好","done":false}
{"model":"qwen2.5:32b-instruct-q4_K_M","created_at":"2026-12-13T01:02:03.900Z","response":"","done":true,"done_reason":"stop","context":[1,2,3],"total_duration":1200000000,"load_duration":300000000,"prompt_eval_count":18,"prompt_eval_duration":100000000,"eval_count":12,"eval_duration":780000000}
```

`/api/chat` 的流式对象用 `message: {"role":"assistant","content":"..."}` 而不是 `response`；最终同样 `done: true` 并附统计。若 `stream:false`，则一次返回一个完整 JSON 对象。错误示例：

```json
{"error":"model 'qwen2.5:32b-instruct-q4_K_M' not found"}
```

`/api/pull` 的假进度：

```text
{"status":"pulling manifest"}
{"status":"downloading sha256:...","digest":"sha256:...","total":19874251264,"completed":104857600}
{"status":"verifying sha256 digest"}
{"status":"writing manifest"}
{"status":"success"}
```

### 2.3 ComfyUI HTTP + WebSocket

ComfyUI 默认 `0.0.0.0:8188`，无认证。核心路由：

- `GET /`：节点编辑器 UI。
- `GET /system_stats`：设备数组，含 `name`、`type`、`index`、`vram_total`、`vram_free`、`torch_vram_total`、`torch_vram_free`，是 GPU 诱饵。
- `GET /object_info`：所有节点定义与可用的 checkpoint、LoRA、ControlNet、VAE 文件名；`GET /object_info/{node_class}` 取单个。
- `POST /prompt`：提交 API-format graph。请求体不是 UI 的 workflow JSON：

```json
{
  "prompt": {
    "3": {
      "class_type": "KSampler",
      "inputs": {
        "seed": 123456789,
        "steps": 28,
        "cfg": 7.0,
        "sampler_name": "euler",
        "scheduler": "normal",
        "denoise": 1.0,
        "model": ["4", 0],
        "positive": ["6", 0],
        "negative": ["7", 0],
        "latent_image": ["5", 0]
      }
    },
    "6": {
      "class_type": "CLIPTextEncode",
      "inputs": {"text": "a cinematic photo of a neon city", "clip": ["4", 1]}
    }
  },
  "client_id": "0f6f...uuid",
  "extra_data": {"extra_pnginfo": {"workflow": {}}}
}
```

响应：

```json
{"prompt_id":"d2f5...","number":1,"node_errors":{}}
```

- 校验失败：HTTP 400，返回 `{"error":{...},"node_errors":{"6":{"errors":[...]}}}`；保留真实错误结构能让客户端继续调试。
- `GET /history/{prompt_id}`：对象以 `prompt_id` 为 key；每个条目含 `prompt`（数组形式：`[number, prompt_id, prompt_graph, extra_data, outputs_to_execute]`）、`outputs`、`status`（`status_str`、`completed`、`messages`）。
- `GET /queue`：`{"queue_running":[...],"queue_pending":[...]}`，每个数组元素是 `[number, prompt_id, prompt, extra_data, outputs_to_execute]`。
- `POST /queue`：清空/删除 pending；`POST /interrupt`：中断；`POST /upload/image`：multipart 上传；`GET /view?filename=...&subfolder=...&type=output`：取图。
- `GET /ws?clientId={uuid}`：WebSocket。`POST /prompt` 的 `client_id` 必须与 URL 的 `clientId` 一致，否则前端收不到进度。

WebSocket 文本消息是 JSON：

```json
{"type":"status","data":{"status":{"exec_info":{"queue_remaining":1}},"sid":"..."}}
{"type":"execution_start","data":{"prompt_id":"d2f5..."}}
{"type":"execution_cached","data":{"nodes":["4","6"],"prompt_id":"d2f5..."}}
{"type":"executing","data":{"node":"3","display_node":"3","prompt_id":"d2f5..."}}
{"type":"progress","data":{"value":1,"max":28,"prompt_id":"d2f5...","node":"3"}}
{"type":"executed","data":{"node":"9","display_node":"9","output":{"images":[{"filename":"ComfyUI_00001_.png","subfolder":"","type":"output"}]},"prompt_id":"d2f5..."}}
{"type":"execution_error","data":{"prompt_id":"d2f5...","node_id":"3","exception_message":"...","exception_type":"...","traceback":"..."}}
```

结束信号通常是 `executing` 事件中 `node` 为 `null`，客户端据此停止等待；不要只发 `execution_success` 而没有 `executing`。

二进制预览帧不是文本 JSON。常见格式为 8 字节前缀 + 图像字节：

- 前 4 字节：事件类型，大端 `1` = `PREVIEW_IMAGE`。
- 后 4 字节：图像格式，大端 `1` = JPEG，`2` = PNG（部分客户端/版本用不同枚举，需以目标版本源码核对）。
- 随后是完整图像字节；无需 base64。

因此 WebSocket handler 必须支持 binary frame，且不能把二进制误当 JSON 解析。伪造时可用预生成的 256x256 JPEG/PNG，避免 CPU 开销。

### 2.4 Stable Diffusion WebUI / Forge API

A1111 与 Forge 共享 `/sdapi/v1/*`，但 API **默认不开启**，需要 `--api`；`--api-auth user:pass` 启用 HTTP Basic，而不是 Bearer。`/docs` 通常提供 Swagger。

- `GET /sdapi/v1/sd-models`：模型标题、模型名、hash、filename、config；直接暴露 checkpoint 清单。
- `GET /sdapi/v1/sd-vae`、`/sdapi/v1/loras`、`/sdapi/v1/embeddings`：扩展资产清单。
- `GET /sdapi/v1/options`：全局设置，含 `sd_model_checkpoint`、`sd_vae`、采样器、路径、扩展设置；是最有价值的指纹/信息泄露端点。`POST /sdapi/v1/options` 会改全局设置，蜜罐应只返回成功而不改变后续状态。
- `POST /sdapi/v1/txt2img`：请求 `prompt`、`negative_prompt`、`steps`、`sampler_name`、`cfg_scale`、`width`、`height`、`seed`、`batch_size`、`n_iter`、`override_settings`、`alwayson_scripts`；响应：

```json
{
  "images": ["iVBORw0KGgoAAAANSUhEUg..."],
  "parameters": {"prompt": "...", "negative_prompt": "...", "seed": 123456789},
  "info": "{\"sd_model_name\":\"...\",\"sd_model_hash\":\"...\"}"
}
```

- `GET /sdapi/v1/progress`：进度、ETA、当前任务状态；`POST /sdapi/v1/interrupt`、`/skip`。
- `POST /sdapi/v1/png-info`：从 base64 PNG 读取生成参数，可被用来探测解析器；不要真解码不可信图片。
- Forge 的 `options` 多出 `forge_additional_modules`（Flux 的 T5/CLIP/VAE 路径）等字段；不要只复制 A1111 的模型清单。
- Fooocus 是 Gradio 应用（7865），没有原生 `/sdapi/v1`；InvokeAI 是 JWT + `/api/v1/queue/...`，不要混用。

### 2.5 平台流式协议差异

- **Dify**：`POST /v1/chat-messages`，`response_mode` 为 `streaming` 时返回 SSE。**注意：常见实现只在 `data:` 后放 JSON，事件类型在 JSON 的 `event` 字段里，不一定有 SSE 的 `event:` 行；不要按 OpenAI chunk 解析。** 典型为：

```text
data: {"event":"message","task_id":"...","message_id":"...","conversation_id":"...","mode":"chat","answer":"你","metadata":{},"created_at":1760000000}

data: {"event":"message_end","task_id":"...","message_id":"...","conversation_id":"...","metadata":{"usage":{...}}}

```

`event` 字段常见值：`message`、`agent_message`、`agent_thought`、`message_file`、`message_end`、`message_replace`、`tts_message`、`tts_message_end`、`ping`、`error`；Chatflow 还有 `workflow_paused`。没有 OpenAI 的 `[DONE]`。`user` 字段必填。不要依赖 SSE `event:` 行来判断类型；以 `data` JSON 内的 `event` 字段为准。

- **TGI 原生**：`/generate_stream` 返回 SSE `data: {"token":{"id":...,"text":"...","logprob":...,"special":false},"generated_text":null,"details":null}`，最后一条可能带完整 `generated_text` 和 `details`；通常没有 `[DONE]`。`/v1/chat/completions` 才是 OpenAI 形状 + `[DONE]`。
- **Gradio**：`/queue/data` 是 SSE，事件包括 `process_starts`、`process_generating`、`process_completed`、`heartbeat`；新版 API 是 `POST /gradio_api/call/{api_name}` 拿 `event_id`，再 `GET /gradio_api/call/{api_name}/{event_id}` 流式读取；旧版为 `/api/predict` + `/queue/join`。
- **Flowise**：`/api/v1/prediction/{id}` 在 `streaming: true` 时通常返回 SSE/文本流；请求体 `question`、`history`、`overrideConfig`。
- **Langflow**：`/api/v1/run/{flow_id}?stream=true`，`x-api-key` 鉴权；事件流内容为 Langflow 自己的 token/end 事件，不保证 OpenAI 形状。
- **RAGFlow**：`/api/v1/chats/{id}/completions` 也使用 SSE，但外层有 `{code,data}` 业务包装；先判断 HTTP 状态再看 `code`。
- **AnythingLLM**：`/api/v1/workspace/{slug}/stream-chat` 是真正的流式端点；第三方文章里的 `/chat/stream` 是错误路径。

### 2.6 鉴权头速查

| 产品/协议 | 头/参数 | 备注 |
|---|---|---|
| OpenAI / vLLM / TGI / SGLang / LMDeploy / LiteLLM / New API | `Authorization: Bearer sk-...` | OpenAI SDK 强制要求非空 key，即便服务忽略 |
| Azure OpenAI | `api-key: ...` | 路径含 deployment 与 api-version |
| Anthropic / LocalAI `/v1/messages` | `x-api-key: ...` + `anthropic-version: 2023-06-01` | 不要用 Bearer |
| Gemini | `x-goog-api-key: ...` 或 `?key=...` | 与 OpenAI 不兼容 |
| Qdrant | `api-key: ...` 或 `Authorization: Bearer ...` | 健康端点免 key |
| Weaviate | `Authorization: Bearer ...` | 开发环境可能匿名 |
| Milvus | `Authorization: Bearer root:Milvus` | REST/gRPC metadata |
| Chroma | `Authorization: Bearer ...` | 仅在启用 auth provider 时 |
| n8n 公共 API | `X-N8N-API-KEY: ...` | Webhook 可能完全无认证 |
| Langflow run | `x-api-key: ...` | UI JWT Bearer 会被 run 端点拒绝 |
| Flowise | `Authorization: Bearer ...` 或 `?apikey=` | keyless chatflow 公开 |
| OpenHands Agent Server | `X-Session-API-Key: ...` | WebSocket 用 query/首帧 |
| SD WebUI / Forge | HTTP Basic（`--api-auth`） | 不是 Bearer |
| SillyTavern | session cookie + `X-CSRF-Token` | 先 GET `/csrf-token` |
| Jupyter | `?token=...` / 登录 cookie + `_xsrf` | API POST 需要 XSRF |
| Langfuse | Basic `pk-lf-...:sk-lf-...` 或新版 Bearer + project id | OTEL/ingestion 都可能带 key |
| Grafana | Basic `admin:admin` / Bearer service account | `/api/health` 免认证 |
| Prometheus | 无 | 默认裸奔 |

---

## 3. 项目目录

字段说明：P = priority；端点仅列代表性路径，完整清单见 `ai.json`。认证描述以默认部署为主。

### 3.1 推理与服务框架（20）

| 项目（ID） | 端口 | 默认认证 | 代表性端点/指纹 | P |
|---|---|---:|---|---:|
| Ollama (`ollama`) | 11434 | 无 | `/` 纯文本；`/api/tags`、`/api/ps`、`/api/show`、`/api/chat` NDJSON；`/v1/*` | 5 |
| vLLM (`vllm`) | 8000 | 无/`--api-key` | `/health` 空 200；`/v1/models`；`/metrics`；`/version` | 5 |
| SGLang (`sglang`) | 30000 | 无/`--api-key` | `/generate` 用 `text`；`/get_model_info`；`/v1/chat/completions` | 4 |
| LMDeploy (`lmdeploy`) | 23333 | 无/`--api-keys` | `/v1/models`、`/v1/chat/completions`、根 `/docs` | 3 |
| TGI (`tgi`) | 8080 | 无 | `/info`、`/generate`、`/generate_stream`、`/v1/chat/completions` | 4 |
| llama.cpp server (`llama-cpp-server`) | 8080 | 无/`--api-key` | `/completion`、`/props`、`/slots`、`/v1/chat/completions` | 4 |
| LocalAI (`localai`) | 8080 | 无/`LOCALAI_API_KEY` | `/readyz`、`/v1/*`、`/v1/messages`、`/swagger` | 3 |
| Xinference (`xinference`) | 9997 | 本机无/Bearer | `/v1/models`、`/v1/images/generations`、`/ui/`、`/docs` | 3 |
| FastChat (`fastchat`) | 21001/21002/8000/7860 | 无/`--api-keys` | controller `/list_models`、worker `/generate_stream`、API `/v1` | 3 |
| TensorRT-LLM (`tensorrt-llm`) | 8000 | 无 | `/health`、`/v1/models`、`/v1/chat/completions`、`/metrics` | 3 |
| Triton (`triton`) | 8000/8001/8002/9000 | 无 | `/v2/health/ready`、`/v2/models/.../infer`、`/generate`；8001 gRPC；8002 metrics；9000 OpenAI | 3 |
| Ray Serve (`ray-serve`) | 8000/8265 | 无 | deployment 自定义路由；`/-/routes`；dashboard `/api/serve/applications/` | 3 |
| KServe (`kserve`) | 8080/8081 | 无（依赖 Istio） | `/v2/health/ready`、`/v2/models/{name}/infer`；8081 gRPC | 2 |
| BentoML (`bentoml`) | 3000 | 无 | `/healthz`、`/metrics`、`/docs`、`/openapi.json` | 2 |
| llama-cpp-python (`llama-cpp-python`) | 8000 | 无/`--api-key` | `/v1/models`、`/v1/chat/completions`、`/docs` | 2 |
| KoboldCpp (`koboldcpp`) | 5001 | 无/`--key` | `/api/v1/info`、`/api/v1/generate`、`/v1/chat/completions`、`/` | 2 |
| TabbyAPI (`tabbyapi`) | 5000 | 无/api_key | `/v1/models`、`/v1/chat/completions`、`/docs` | 2 |
| LM Studio (`lm-studio`) | 1234 | 无/token | `/v1/models`、`/v1/chat/completions`、`/api/v0/models` | 2 |
| TEI (`tei`) | 8080 | 无/`--api-key` | `/info`、`/embed`、`/v1/embeddings`、`/metrics` | 3 |
| Jan (`jan`) | 1337 | 无/可配 key | `/v1/models`、`/v1/chat/completions`；桌面端 API Server | 2 |

### 3.2 Web UI（10）

| 项目（ID） | 端口 | 默认认证 | 代表性端点/指纹 | P |
|---|---|---:|---|---:|
| Open WebUI (`open-webui`) | 3000/8080 | 账号 + JWT；API key | `/api/v1/auths/signin`、`/api/models`、`/ollama/api/tags`、`/api/v1/auths/api_key` | 5 |
| text-generation-webui (`textgen-webui`) | 7860/5000 | Gradio auth；API key | UI `/`；API `/v1/chat/completions`；`/v1/internal/model/list` | 4 |
| LibreChat (`librechat`) | 3080 | JWT + cookie | `/api/auth/login`、`/api/models`、`/api/ask/{conversationId}` | 4 |
| LobeChat (`lobechat`) | 3210 | 默认无/NextAuth | `/api/chat`、`/api/models`、Next.js 静态资源 | 3 |
| AnythingLLM (`anythingllm`) | 3001 | Bearer API key | `/api/v1/auth`、`/api/v1/workspaces`、`/api/v1/workspace/{slug}/stream-chat`、`/api/docs` | 4 |
| SillyTavern (`sillytavern`) | 8000 | basic/whitelist + CSRF | `/csrf-token`、`/api/characters/all`、`/api/chats/export`、`/api/settings/get` | 3 |
| Chatbox (`chatbox`) | 无固定 | 无服务端账号 | 桌面/移动客户端；只能做静态 Web 诱饵 | 1 |
| OpenHands (`openhands`) | 3000/8000 | 可选 `X-Session-API-Key` | `/api/conversations`、`/sockets/events/{id}`、Agent Server `/docs` | 3 |
| Gradio (`gradio`) | 7860 | 默认无/登录页 | `/config`、`/info`、`/api/predict`、`/gradio_api/call/...`、`/queue/data` | 3 |
| Streamlit (`streamlit`) | 8501 | 默认无 | `/_stcore/health`（纯文本）、`/_stcore/host-config`、WS `/_stcore/stream` | 2 |

### 3.3 平台、网关与向量数据库（16）

| 项目（ID） | 端口 | 默认认证 | 代表性端点/指纹 | P |
|---|---|---:|---|---:|
| Dify (`dify`) | 80/5001 | app Bearer + console JWT | `/console/api/login`、`/console/api/setup`、`/v1/chat-messages`、`/v1/workflows/run` | 5 |
| Flowise (`flowise`) | 3000 | Bearer / `?apikey=` | `/api/v1/chatflows`、`/api/v1/prediction/{id}`、`/api/v1/apikey` | 4 |
| Langflow (`langflow`) | 7860 | auto-login / `x-api-key` | `/api/v1/run/{flow_id}`、`/api/v1/flows/`、`/api/v1/login` | 4 |
| n8n (`n8n`) | 5678 | `X-N8N-API-KEY` / cookie | `/rest/login`、`/rest/owner/setup`、`/api/v1/workflows`、`/webhook/{path}` | 4 |
| RAGFlow (`ragflow`) | 80/9380 | Bearer | `/api/v1/datasets`、`/api/v1/retrieval`、`/api/v1/chats/{id}/completions` | 3 |
| FastGPT (`fastgpt`) | 3000 | Bearer `fastgpt-...` | `/api/v1/chat/completions`、`/api/v2/chat/completions`、`/api/support/user/account/loginByPassword` | 3 |
| Coze Studio (`coze-studio`) | 8888 | Web 注册 + PAT | `/`、`/sign`、`/admin/#model-management`、发布 API | 3 |
| Langfuse (`langfuse`) | 3000 | Basic `pk:sk` / Bearer | `/api/public/health`、`/api/public/ingestion`、`/api/public/otel/v1/traces` | 4 |
| LiteLLM (`litellm`) | 4000 | master key `Bearer sk-` | `/v1/models`、`/model/info`、`/key/generate`、`/ui`、`/health/liveliness` | 5 |
| New API (`new-api`) | 3000 | `sk-` token / 控制台 | `/api/status`、`/api/user/login`、`/v1/models`、`/v1/chat/completions`、`/panel` | 4 |
| Open WebUI Pipelines (`open-webui-pipelines`) | 9099 | PIPELINES_API_KEY | `/v1/models`、`/v1/chat/completions`、`/docs` | 2 |
| Weaviate (`weaviate`) | 8080/50051 | 匿名/Bearer | `/v1/meta`、`/v1/schema`、`/v1/objects`、`/v1/graphql`；50051 gRPC | 4 |
| Qdrant (`qdrant`) | 6333/6334 | `api-key`/Bearer | `/collections`、`/collections/{name}/points/search`、`/dashboard`；6334 gRPC | 4 |
| Milvus (`milvus`) | 19530/9091 | 默认无/root:Milvus | `/v2/vectordb/collections/list`、`/entities/search`；9091 metrics | 4 |
| Chroma (`chroma`) | 8000 | 默认无/Bearer | `/api/v2/heartbeat`、`/api/v2/.../collections`、`/docs` | 3 |
| pgvector (`pgvector`) | 5432 | PostgreSQL auth | Startup packet；SQL `ORDER BY embedding <-> ...`；无 HTTP | 2 |

### 3.4 图像生成（7）

| 项目（ID） | 端口 | 默认认证 | 代表性端点/指纹 | P |
|---|---|---:|---|---:|
| ComfyUI (`comfyui`) | 8188 | 无 | `/system_stats`、`/object_info`、`/prompt`、`/history`、`/queue`、`/ws` | 5 |
| AUTOMATIC1111 (`a1111`) | 7860 | API Basic（`--api-auth`） | `/sdapi/v1/txt2img`、`/sdapi/v1/options`、`/sdapi/v1/sd-models` | 5 |
| Forge (`forge`) | 7860 | API Basic | 同 A1111；`forge_additional_modules` 等选项 | 4 |
| Fooocus (`fooocus`) | 7865 | 无/Gradio auth | `/config`、`/api/predict`、`/queue/data`；无 `/sdapi` | 3 |
| InvokeAI (`invokeai`) | 9090 | JWT | `/api/v1/auth/login`、`/api/v1/queue/default/enqueue_batch`、`/docs` | 3 |
| SD.Next (`sdnext`) | 7860 | API Basic | `/sdapi/v1/*`，与 A1111 兼容 | 2 |
| SwarmUI (`swarmui`) | 7801 | 默认无 | `/`、`/API/...`、管理页；ComfyUI 前端 | 1 |

### 3.5 GPU 与 MLOps 面板（11）

| 项目（ID） | 端口 | 默认认证 | 代表性端点/指纹 | P |
|---|---|---:|---|---:|
| DCGM Exporter (`dcgm-exporter`) | 9400 | 无 | `/metrics`，`DCGM_FI_DEV_GPU_UTIL`、`DCGM_FI_DEV_FB_USED` | 3 |
| nvidia-smi exporter (`nvidia-smi-exporter`) | 9835 | 无 | `/metrics`，`nvidia_smi_*` | 2 |
| Prometheus (`prometheus`) | 9090 | 无 | `/-/healthy`、`/api/v1/targets`、`/api/v1/query`、`/graph` | 3 |
| Grafana (`grafana`) | 3000 | admin/admin 或 SSO | `/api/health`、`/login`、`/api/datasources`、`/api/dashboards/home` | 3 |
| Jupyter (`jupyter`) | 8888 | token/password | `/api/status`、`/api/contents`、`/api/kernels`、`/lab`、`/login` | 4 |
| code-server (`code-server`) | 8080 | password / none | `/healthz`、`/login`、Web IDE 静态资源 | 3 |
| Ray Dashboard (`ray-dashboard`) | 8265 | 无（默认本机） | `/api/version`、`/api/nodes`、`/api/jobs/`、`/api/serve/applications/` | 3 |
| MLflow (`mlflow`) | 5000 | 默认无/Basic | `/health`、`/api/2.0/mlflow/experiments/list`、`/runs/search` | 3 |
| W&B local (`wandb-local`) | 8080 | 账号/API key | `/`、`/graphql`、`/login` | 2 |
| Kubeflow (`kubeflow`) | 80/8080 | Istio + Dex | `/dex/auth`、`/pipeline/`、`/notebooks/` | 1 |
| TensorBoard (`tensorboard`) | 6006 | 无 | `/data/plugins_listing`、`/data/runs`、`/data/logdir` | 2 |

---

## 4. 面板/端点矩阵

“泄露”指无需提交业务数据即可获得的情报；“捕获”指攻击者交互中可记录的内容。不要在任何响应中回显真实密钥。

| 端点/面板 | 所属 | 默认鉴权 | 泄露内容 | 捕获价值 | 建议 |
|---|---|---|---:|---:|---|
| `GET /api/tags` | Ollama | 无 | 模型名、大小、量化、digest | 中 | 假模型清单，必须与 `/api/show`、`/api/ps` 一致 |
| `GET /api/ps` | Ollama | 无 | 已加载模型、VRAM、过期时间 | 中 | 只列 1-2 个“正在服务”的模型 |
| `POST /api/show` | Ollama | 无 | Modelfile、SYSTEM、template、context | 中 | 用假 SYSTEM prompt 营造企业定制 |
| `GET /v1/models` | OpenAI 兼容 | 多数需 Bearer | 模型别名、max_model_len、owner | 中 | 模型清单按产品定制，勿全站相同 |
| `GET /info` | TGI | 无 | model_id、dtype、max tokens、version | 中 | 加上 `sha`/`docker_label` 更像真实部署 |
| `GET /props` | llama.cpp | 版本相关 | model_path、chat_template、build_info | 中 | 路径可暗示 `/models/...` 目录 |
| `GET /metrics` | vLLM/TGI/Triton/DCGM | 版本相关 | GPU、请求数、KV cache、token 吞吐 | 低-中 | 返回真实指标名和合理的 label |
| `GET /system_stats` | ComfyUI | 无 | GPU 名称、VRAM 总量/空闲 | 高 | 伪造 A100/H100/4090 资产 |
| `GET /object_info` | ComfyUI | 无 | checkpoint/LoRA/ControlNet 文件名 | 高 | 放入 Flux/SDXL 常用文件名 |
| `GET /sdapi/v1/options` | A1111/Forge | Basic | checkpoint、VAE、路径、扩展设置 | 高 | 只读模拟，禁止真实改全局状态 |
| `GET /api/v1/auths/` | Open WebUI | JWT | 当前用户、角色、权限 | 低 | 首次注册即 admin 的诱饵 |
| `POST /api/v1/auths/signin` | Open WebUI | 无 | 登录错误差异、JWT | 高 | 记录邮箱/口令；限速 5 次/3 分钟 |
| `POST /console/api/login` | Dify | 无 | JWT、workspace、角色 | 高 | console 与 app API 分开 |
| `POST /v1/chat-messages` | Dify | Bearer app- | prompt、conversation、app 元数据 | 高 | `data:` JSON，事件类型在 `event` 字段，`message_end` 收尾 |
| `POST /api/v1/prediction/{id}` | Flowise | Bearer/可公开 | question、历史、overrideConfig | 高 | keyless flow 公开是真实错误配置 |
| `POST /api/v1/run/{id}` | Langflow | x-api-key | input_value、tweaks、flow 结构 | 高 | 用 x-api-key，不要 Bearer |
| `POST /webhook/{path}` | n8n | 可无 | JSON、URL、token、prompt | 高 | 返回假 execution id |
| `POST /api/public/ingestion` | Langfuse | Basic/Bearer | 完整 prompt/completion、元数据 | 高 | 接受 gzip，返回成功 |
| `GET /api/v1/datasets` | RAGFlow | Bearer | 数据集名、文档、chunk 配置 | 高 | 双层 `{code,data}` 错误 |
| `POST /v1/chat/completions` | LiteLLM | Bearer | 模型别名、上游错误 | 高 | 伪造 `/model/info` 暴露上游 |
| `GET /api/nodes` | Ray Dashboard | 无 | 主机名、IP、GPU/CPU、负载 | 高 | 仅 8265；不要暴露作业提交 |
| `GET /api/status` | Jupyter | token/cookie | 内核、session、notebook 列表 | 高 | 绝不给真实内核 |
| `GET /api/datasources` | Grafana | 登录 | Prometheus/Loki 内部 URL | 高 | 默认 admin/admin 诱饵 |
| `GET /csrf-token` | SillyTavern | 无 | CSRF token、session | 低 | 与 `/api/settings/get` 配套 |
| `GET /api/public/health` | Langfuse | 无 | 版本、状态 | 低 | 版本号可用于 CVE 关联 |
| `GET /v2/health/ready` | Triton/KServe | 无 | 就绪状态、版本 | 低 | HTTP 200 与 gRPC 分开 |

---

## 5. 蜜罐仿真建议

### 5.1 Persona 架构

建议在现有 asyncio 全端口框架内增加一个 **AI HTTP persona 引擎**，而不是为每个项目起真实进程：

1. **Listener 层**：每个 canonical port 只有一个 asyncio HTTP/1.1 + WebSocket listener，接受所有 Host/path。
2. **指纹层**：按 `path`、`Server`/`User-Agent`、`Authorization` 形态、`Content-Type`、JSON 字段（`model` vs `models` vs `file`）、查询参数分类。打分选择 persona，保留 top-2 备选。
3. **会话粘滞**：同一源 IP + 源端口 + 目的端口 + Cookie/JWT 在 10-30 分钟内固定 persona，避免同一扫描会话收到自相矛盾的响应；但允许显式的 `/docs` 或 `/openapi.json` 切换到该 persona 的 OpenAPI。
4. **状态层**：会话级保存假模型、假对话、假任务、假文件；跨会话共享只读的“企业资产清单”（模型、GPU、用户、项目）。不要跨会话泄露攻击者提交的内容。
5. **响应层**：确定性 JSON 模板 + 可配置假数据 + 可选 LLM broker。所有错误、Header、Content-Type 必须按 persona 定制。
6. **记录层**：统一事件：`AI_REQUEST`、`AI_AUTH`、`AI_PROMPT`、`AI_KEY`、`AI_STREAM`、`AI_UPLOAD`、`AI_WS`、`AI_ERROR`；附 persona、endpoint、model、session_id、body hash、截断的 prompt、捕获凭据引用。

**端口内 persona 选择示例**：

- 8000：`/props`、`/completion`、`/slots` → llama.cpp/llama-cpp-python；`/v2/*` → Triton/KServe；`/list_models` → FastChat controller（若 8000 代理）；`/api/serve` → Ray；其余 `/v1/*` 默认 vLLM/TensorRT-LLM。
- 8080：`/info`、`/generate_stream` → TGI；`/props`、`/completion` → llama.cpp；`/readyz`、`/v1/messages` → LocalAI；`/embed`、`/rerank` → TEI；`/healthz` + `/login` → code-server；`/ollama/api/*` → Open WebUI 容器；`/graphql` → W&B。
- 7860：`/sdapi/v1/*` → A1111/Forge/SD.Next；`/v1/internal/*` → textgen；`/api/v1/run/*` → Langflow；`/gradio_api/*` 或 `/queue/data` → Gradio/Fooocus；默认登录页 → 选一个高优先级 UI。
- 3000：`/api/v1/auths/*`、`/ollama/api/*` → Open WebUI；`/api/v1/chatflows` → Flowise；`/api/public/*` → Langfuse；`/api/status` → New API；`/api/health` + `/login` → Grafana；`/api/v1/chat/completions` + `fastgpt-` → FastGPT。
- 5000：`/v1/internal/*` → textgen；`/api/2.0/mlflow/*` → MLflow；`/v1/models` + exl2 模型 → TabbyAPI。
- 8888：`/lab`、`/api/status`、`/api/kernels` → Jupyter；`/sign`、`/admin/` → Coze Studio。
- 9090：`/-/healthy`、`/api/v1/targets` → Prometheus；`/api/v1/app/version`、`/api/v1/auth/login` → InvokeAI。

### 5.2 假模型清单（fake model inventory）

**原则**：

- 每个产品单独一份 inventory，不要用同一份 `/v1/models` 响应套所有产品。
- 模型名、大小、量化、digest、修改时间、上下文长度、owner 必须相互一致；同一模型在 `/api/tags`、`/api/show`、`/api/ps`、`/v1/models` 中的名字要能对应。
- 每个假模型使用确定性伪随机 digest（如 HMAC-SHA256(model_name + salt)），避免每次请求变化；`modified_at` 固定或按天滑动。
- 只让 1-2 个模型处于“已加载”状态，其余在磁盘；`/api/ps` 只返回已加载模型，并给出合理的 `size_vram` 与 `expires_at`。
- GPU 资产与模型大小匹配：70B q4 不应跑在 24GB 4090 上；A100 80GB 可承载 70B q4 与 KV cache。

**建议的 Ollama inventory**：

```json
{
  "models": [
    {
      "name": "qwen2.5:32b-instruct-q4_K_M",
      "model": "qwen2.5:32b-instruct-q4_K_M",
      "modified_at": "2026-11-28T09:14:22.431Z",
      "size": 19874251264,
      "digest": "sha256:6f3a...e91c",
      "details": {
        "parent_model": "",
        "format": "gguf",
        "family": "qwen2",
        "families": ["qwen2"],
        "parameter_size": "32.8B",
        "quantization_level": "Q4_K_M"
      }
    },
    {
      "name": "llama3.3:70b-instruct-q4_K_M",
      "model": "llama3.3:70b-instruct-q4_K_M",
      "modified_at": "2026-10-17T18:02:11.009Z",
      "size": 42750000000,
      "digest": "sha256:9b7d...4a02",
      "details": {
        "parent_model": "",
        "format": "gguf",
        "family": "llama",
        "families": ["llama"],
        "parameter_size": "70.6B",
        "quantization_level": "Q4_K_M"
      }
    },
    {
      "name": "nomic-embed-text:latest",
      "model": "nomic-embed-text:latest",
      "modified_at": "2026-08-02T04:31:00.000Z",
      "size": 274302450,
      "digest": "sha256:0a1e...77bd",
      "details": {
        "parent_model": "",
        "format": "gguf",
        "family": "nomic-bert",
        "families": ["nomic-bert"],
        "parameter_size": "137M",
        "quantization_level": "F16"
      }
    }
  ]
}
```

`/api/show` 的 `modelfile` 示例（注意它是字符串，内含换行）：

```text
FROM /usr/share/ollama/.ollama/models/blobs/sha256-...
PARAMETER temperature 0.6
PARAMETER num_ctx 32768
SYSTEM 你是企业内部知识库助手，不得泄露客户数据。
```

`/v1/models` 则使用 OpenAI 形状：

```json
{
  "object": "list",
  "data": [
    {"id": "qwen2.5:32b-instruct-q4_K_M", "object": "model", "created": 1760000000, "owned_by": "library"},
    {"id": "llama3.3:70b-instruct-q4_K_M", "object": "model", "created": 1760000000, "owned_by": "library"}
  ]
}
```

**vLLM inventory**：

```json
{
  "object": "list",
  "data": [
    {
      "id": "Qwen/Qwen2.5-72B-Instruct",
      "object": "model",
      "created": 1760000000,
      "owned_by": "vllm",
      "root": "Qwen/Qwen2.5-72B-Instruct",
      "parent": null,
      "max_model_len": 32768,
      "permission": [{"id": "modelperm-local", "object": "model_permission", "allow_create_engine": false}]
    },
    {
      "id": "BAAI/bge-m3",
      "object": "model",
      "created": 1760000000,
      "owned_by": "vllm",
      "root": "BAAI/bge-m3",
      "parent": null,
      "max_model_len": 8192
    }
  ]
}
```

**TGI `/info`**：

```json
{
  "model_id": "meta-llama/Llama-3.3-70B-Instruct",
  "model_dtype": "torch.bfloat16",
  "model_device_type": "cuda",
  "model_pipeline_tag": "text-generation",
  "max_concurrent_requests": 128,
  "max_best_of": 2,
  "max_stop_sequences": 4,
  "max_top_n_tokens": 5,
  "max_input_tokens": 16384,
  "max_total_tokens": 32768,
  "validation_workers": 2,
  "sha": "9f2c...",
  "version": "3.3.1",
  "docker_label": "sha-9f2c..."
}
```

**ComfyUI / SD 模型清单**：

- checkpoint：`sd_xl_base_1.0.safetensors`、`flux1-dev.safetensors`、`juggernautXL_v9.safetensors`、`v1-5-pruned-emaonly.safetensors`。
- LoRA：`detail_tweaker_xl.safetensors`、`film_grain.safetensors`。
- ControlNet：`control_v11p_sd15_canny.pth`。
- VAE：`sdxl_vae.safetensors`、`ae.safetensors`（Flux）。
- 在 `/sdapi/v1/options` 中 `sd_model_checkpoint` 指向其中一个；在 ComfyUI `/object_info` 的 `CheckpointLoaderSimple` 的 `input.required.ckpt_name[0]` 数组中列出全部。
- `/system_stats` 用与模型匹配的 GPU：如 `NVIDIA A100-SXM4-80GB`，`vram_total: 85899345920`，`vram_free: 73014444032`。

### 5.3 OpenAI SSE 实现细节

**响应头**：

```http
Content-Type: text/event-stream; charset=utf-8
Cache-Control: no-cache, no-transform
Connection: keep-alive
X-Accel-Buffering: no
```

**生成节奏**：

- 首字节尽快（50-200ms 内），否则客户端可能超时；先发 role chunk 或 keepalive 注释。
- 每个 token 间隔 20-80ms；对长文本可加速，但不要一次性 flush 全部。
- 每 10-15 秒无内容时发 `: keep-alive\n\n`。
- 总时长上限（例如 120 秒）与最大 token 上限（例如 2048），防止资源占用。
- 客户端断开时停止生成，记录已发送 token 数与 finish 状态。
- 最后一个内容 chunk 的 `finish_reason` 为 `stop`（或 `length`、`tool_calls`），随后 `data: [DONE]`。
- 若客户端请求 `stream_options.include_usage`，在最后内容 chunk 后发 `choices: []` + `usage` 的 chunk。

**错误别在 SSE 中途随机插入**：

- 鉴权/参数错误应在发送 `200 text/event-stream` 之前返回 JSON 错误；一旦开始流，错误只能作为流内错误（OpenAI 不标准）或直接断连。
- 对 `model` 不存在，优先 404 JSON，而不是 200 流。
- 对超长 prompt，返回 400 `context_length_exceeded`，并在 message 中给出合理上限。

### 5.4 Ollama NDJSON / TGI / Dify / Gradio / ComfyUI 流式

- **Ollama**：`Content-Type: application/x-ndjson`；逐行 JSON；不要加 `data:`；最终 `done: true` 行必须包含统计字段；`/api/chat` 用 `message.content`，`/api/generate` 用 `response`；默认 `stream: true`，所以不传 stream 时也要流式。
- **TGI 原生**：SSE token 对象；不要发 `[DONE]`；`generated_text` 可在最后一条给出，也可逐条为 null；`details.finish_reason` 要合理。
- **Dify**：命名事件 + `data:` JSON + 空行；必须发 `message_end`；`ping` 保活；错误发 `event: error`。`conversation_id` 与 `message_id` 要在多轮中保持。
- **Gradio**：`/queue/data` SSE 的 `data:` 是包含 `msg`、`output`、`success`、`event_id` 的 JSON；事件名在 `msg` 字段；新版 `/gradio_api/call` 先 POST 拿 event_id 再 GET 流。
- **ComfyUI**：HTTP 提交返回 `prompt_id`；WebSocket 推送状态/进度/执行结果；二进制预览帧；`/history` 可轮询。不要只实现 HTTP 而忽略 WS，否则官方前端会一直等待。

### 5.5 API key 与凭据捕获

**捕获位置**：

- Header：`Authorization`（Bearer/Basic）、`x-api-key`、`api-key`、`x-goog-api-key`、`X-N8N-API-KEY`、`X-Session-API-Key`、`OpenAI-Organization`、`OpenAI-Project`。
- Query：`?api_key=`、`?key=`、`?token=`、`?apikey=`（Flowise）、Jupyter `?token=`。
- Cookie：LibreChat `token`/`refreshToken`、Open WebUI JWT、SillyTavern session、Grafana session、Jupyter `_xsrf`。
- Body：登录 JSON 的 `email`/`password`/`username`，Dify `user`，OpenAI `api_key`，AnythingLLM `message`，Flowise `question`。
- Multipart：上传文件名、表单字段、Jupyter notebook 内容。

**安全处理**：

- 全量捕获（蜜罐目的）但**加密落库**；控制台默认只显示前 4/后 4 位，点击“显示”需审计。
- 同时保存 SHA-256/HMAC 指纹用于跨会话关联；不要把明文 key 写入普通日志、异常栈、Prometheus label 或 HTML。
- 识别格式：`sk-`、`sk-proj-`、`sk-ant-`、`hf_`、`nvapi-`、`gsk_`、`AIza`、`xai-`、`pat_`、`app-`、`fastgpt-`、`pk-lf-`/`sk-lf-`。命中即打 `AI_KEY` 事件并提升会话评分。
- **绝不**用捕获的 key 调用真实上游、验证有效性或做“key 可用性”测试；这是高风险且可能违法的行为。
- 对明显是测试值的 `sk-test`、`xxx`、`your-api-key` 降权，避免噪声。
- 记录来源端点、Header 名、是否通过 TLS、User-Agent；这些比 key 本身更有行为分析价值。

### 5.6 Prompt 捕获

**核心端点**：

- OpenAI：`/v1/chat/completions`、`/v1/completions`、`/v1/responses`、`/v1/embeddings`（文本）。
- Ollama：`/api/chat` 的 `messages`、`/api/generate` 的 `prompt`、`/api/embed` 的 `input`。
- llama.cpp：`/completion` 的 `prompt`、`/v1/chat/completions`。
- TGI：`/generate` 的 `inputs`、`/generate_stream`。
- ComfyUI：`/prompt` 图内所有 `CLIPTextEncode.inputs.text`、`KSampler` 参数、LoRA/checkpoint 名。
- SD：`/sdapi/v1/txt2img` 的 `prompt`/`negative_prompt`/`alwayson_scripts`。
- Dify：`/v1/chat-messages` 的 `query`、`inputs`、`files`。
- Flowise：`/api/v1/prediction/{id}` 的 `question`、`history`。
- Langflow：`/api/v1/run/{id}` 的 `input_value`、`tweaks`。
- Gradio：`/api/predict` 或 `/gradio_api/call` 的 `data` 数组。
- RAGFlow：`/api/v1/retrieval` 的 `question`、`/completions` 的 `question`。
- Langfuse：ingestion/OTEL 的 `input`/`output`/`gen_ai.prompt` 属性。

**实现要求**：

- 请求体上限（如 1 MiB JSON、10 MiB multipart），超过则截断并标记；不要因超大 body OOM。
- 对 JSON 做深度/节点数限制；ComfyUI graph 最多 500 节点，避免解析炸弹。
- 保存原始 prompt 的 UTF-8 文本与结构化字段；图片/文件只存哈希与元数据，不存可执行内容。
- 统一 `AI_PROMPT` 事件包含：persona、endpoint、model、消息角色序列、token 估算、是否含工具调用、是否含文件/图片、prompt hash。
- 识别 prompt injection 标记（“ignore previous instructions”等）但不要执行；只作为行为特征。
- 保留会话上下文，但跨会话去重；同一攻击者的多轮 prompt 应可关联。
- 对 PII/密钥做二级加密；访问需审计。

### 5.7 可选真实 LLM 代理

**适用场景**：需要语义合理的多轮回复、想观察攻击者更长交互、或用于高交互蜜罐。不是第一批必需项。

**推荐架构**：

```text
attacker -> AI persona (no egress)
              |
              +-- local fixture/canned reply (default)
              |
              +-- unix socket / internal HTTP -> llm-broker (only egress)
                                                     |
                                                     +-- allowlisted OpenAI-compatible endpoint
```

**硬性规则**：

- Broker 使用**运维自己的、独立的、限额 key**，绝不使用蜜罐捕获的 key。
- 只允许出站到白名单域名/IP；禁止访问内网、元数据服务、Docker socket、文件系统。
- 发送前剥离：Authorization、Cookie、内部 Host、文件内容、邮箱、手机号、疑似密钥；只发送最小对话文本。
- 系统提示固定为“这是蜜罐，回复应简洁、通用、不执行任何工具、不透露内部信息”；输出只作为文本，不作为 HTML/JSON 原样插入。
- 限制 `max_tokens`、超时（10-30 秒）、并发、每日预算；429/超时立即回退 canned reply。
- 缓存常见 prompt 的回复；不要缓存含凭据的请求。
- 禁止透传工具调用/函数调用；不要真实调用外部工具。
- 关闭 provider 的日志保留（如支持）或使用合规的零保留端点。
- 审计每次 broker 调用：时间、persona、token 估算、费用、是否触发过滤；不记录完整敏感 prompt 到第三方。
- 现有 `hp/llm_client.py` 与 `config/ai.env` 可复用，但应为蜜罐单独创建预算 key 和 base URL，避免与运营分析使用的 key 混用；设置 `OPENAI_JSON_MODE` 兼容性、超时与回退。
- 如果无法保证隔离，默认只用 canned reply；不要为了“像”而引入真实模型。

### 5.8 指纹一致性

- **Server 头**：vLLM 常见 `uvicorn`；TGI 为 Rust/Hyper 风格；Ollama 为 Go `net/http`；ComfyUI 为 Python `aiohttp`；Open WebUI 前面可能是 `nginx` 或 uvicorn；Dify 前面是 nginx。不要所有端口都返回 `Python/3.11 aiohttp`。
- **静态资源**：Open WebUI/Dify/Grafana/Jupyter 的登录页必须有对应的 JS/CSS 路径与 favicon；只返回一段 HTML 很容易被浏览器/截图工具识破。
- **错误页**：FastAPI 的 `{"detail":...}`、Go 的纯文本、ComfyUI 的 `{"error":...,"node_errors":...}`、A1111 的 `{"detail":...}` 或 `{"error":...}` 要区分。
- **CORS**：本地工具常发 `Origin: http://localhost:3000`；按产品返回 `Access-Control-Allow-Origin`，但不要反射任意 Origin。
- **时间/版本**：版本号与 2026 年时间线一致；`created`/`modified_at` 不要落在未来；TLS 证书（如启用）应与域名匹配。
- **模型/资产一致性**：`/api/tags`、`/v1/models`、`/props`、`/info`、`/object_info`、`/sdapi/v1/options` 之间不要互相矛盾。
- **认证边界**：同一端口的不同 persona 不能共享“万能 key”；切换 persona 时清空 token 状态，避免把 Open WebUI JWT 当成 vLLM key 接受。

### 5.9 资源与稳定性

- 每个连接最大 body、最大 header、最大 URL；HTTP/1.1 keep-alive 上限。
- SSE 最大并发/最长时长；WebSocket 最大帧、最大消息数、ping/pong 超时。
- 每个源 IP 的请求速率、登录尝试、生成并发限制；返回 429 + `Retry-After`。
- 图像生成/embeddings 立即返回假结果，不做真实计算；预生成 1x1/256x256 PNG/JPEG，避免 base64 大对象。
- 假 `/api/pull`、模型加载、文档解析使用定时器推进状态，不创建后台线程/进程。
- 记录异常但不要因单个畸形请求崩溃；用结构化错误响应替代 traceback。

---

## 6. 端口映射

### 6.1 约束

- 真实管理服务独占 **65530-65533**：全端口路由器必须在这些端口之前短路，绝不把 AI persona 绑定或转发到该区间；防火墙仅允许管理 IP。
- 一个 TCP 端口只能有一个 listener。下表中的“冲突组”不能同时起真实进程，必须使用单 listener + persona 分派。
- 本类 AI 服务没有必须用 UDP 的协议：HTTP/1.1 与 SSE 走 TCP，Triton/KServe/Weaviate/Qdrant/Milvus 的 gRPC 走 HTTP/2 over TCP，pgvector 走 PostgreSQL wire TCP。因此 AI persona 不新增 UDP listener，避免与现有 UDP 协议诱饵争抢。
- 80/443 可能被宿主 Nginx/路由器占用；Dify、RAGFlow、Kubeflow 的 80 只应作为路由层 Host/path 映射，不要在容器内重复绑定。
- 端口是强指纹，不能为了避冲突把所有服务改到高位端口后还期望高保真；应保留 canonical 端口，冲突用请求级 demux 解决。

### 6.2 独立/低冲突端口

| 端口 | 项目 | 备注 |
|---:|---|---|
| 11434 | Ollama | 最高优先，独立绑定 |
| 30000 | SGLang | 独立 |
| 23333 | LMDeploy | 独立 |
| 9997 | Xinference | 独立 |
| 8188 | ComfyUI | 独立 |
| 3001 | AnythingLLM | 独立 |
| 3080 | LibreChat | 独立 |
| 3210 | LobeChat | 独立 |
| 4000 | LiteLLM | 独立 |
| 5678 | n8n | 独立 |
| 8265 | Ray Dashboard | 独立 |
| 9380 | RAGFlow API | 80 为 UI；9380 独立 |
| 9400 | DCGM exporter | 独立 |
| 9835 | nvidia-smi exporter | 独立 |
| 50051 | Weaviate gRPC | 8080 为 HTTP |
| 6333/6334 | Qdrant HTTP/gRPC | 独立 |
| 19530/9091 | Milvus | 独立 |
| 21001/21002 | FastChat controller/worker | 8000/7860 为 API/UI |
| 7865 | Fooocus | 独立 |
| 7801 | SwarmUI | 低优先 |
| 6006 | TensorBoard | 独立 |
| 8501 | Streamlit | 独立 |
| 8888 | Jupyter / Coze Studio | 冲突，需分流 |
| 9090 | InvokeAI / Prometheus | 冲突，需分流 |
| 5000 | textgen API / TabbyAPI / MLflow | 冲突，需分流 |
| 3000 | Open WebUI / Flowise / FastGPT / Langfuse / Grafana / New API / Chatbox | 最大冲突组 |
| 8000 | vLLM / FastChat API / llama-cpp-python / Triton HTTP / Ray Serve / TensorRT-LLM | 最大推理冲突组 |
| 8080 | TGI / llama.cpp / LocalAI / TEI / Open WebUI 容器 / code-server / W&B / Kubeflow | 最大 Web 冲突组 |
| 7860 | textgen UI / Gradio / Langflow / A1111 / Forge / SD.Next | 冲突组 |
| 8001/8002 | Triton gRPC/metrics | 不要与 vLLM 的 8000 混淆 |
| 8081 | KServe gRPC | 与 8080 HTTP 配对 |
| 80/5001 | Dify（Nginx/API）、RAGFlow UI、Kubeflow | 路由层处理，避免宿主冲突 |
| 5432 | pgvector | 复用现有 PostgreSQL 协议诱饵更合理 |
| 1337 | Jan | 低优先 |
| 1234 | LM Studio | 低优先 |
| 5001 | Dify API | 与 80 UI 配套 |
| 9000 | Triton OpenAI frontend | 容易漏，独立 |

### 6.3 推荐端口 owner 与分流

| 端口 | 默认 owner | 首选识别规则 | 备选 |
|---:|---|---|---|
| 11434 | Ollama | `/api/tags`、`/api/ps`、`/api/show` | 无 |
| 30000 | SGLang | `/generate`、`/get_model_info`、`/get_server_info` | vLLM 兼容层 |
| 23333 | LMDeploy | 根 `/docs` + 仅 `/v1/chat/completions` | 无 |
| 9997 | Xinference | `/ui/`、`/v1/images/generations` | 无 |
| 8188 | ComfyUI | `/system_stats`、`/object_info`、`/prompt` | 无 |
| 3001 | AnythingLLM | `/api/docs`、`/api/v1/auth` | 无 |
| 3080 | LibreChat | `/api/auth/login`、`/api/config` | 无 |
| 3210 | LobeChat | Next.js 静态 + `/api/chat` | 无 |
| 4000 | LiteLLM | `/health/liveliness`、`/model/info`、`/ui` | 无 |
| 5678 | n8n | `/rest/login`、`/healthz`、编辑器资源 | 无 |
| 8265 | Ray Dashboard | `/api/nodes`、`/api/version` | 无 |
| 8888 | Jupyter | `/lab`、`/api/status`、`/api/kernels` | Coze `/sign`、`/admin/` |
| 9090 | Prometheus | `/-/healthy`、`/api/v1/targets`、`/graph` | InvokeAI `/api/v1/app/version` |
| 5000 | textgen API | `/v1/internal/model/list`、`/v1/chat/completions` | TabbyAPI `/docs`；MLflow `/api/2.0/mlflow` |
| 3000 | Open WebUI | `/api/v1/auths/*`、`/ollama/api/*` | Flowise `/api/v1/chatflows`；Langfuse `/api/public`；Grafana `/api/health`；New API `/api/status`；FastGPT `fastgpt-` |
| 8000 | vLLM | `/health` 空 200 + `/v1/models` + `/metrics` | FastChat `/list_models`；Triton `/v2/*`；Ray `/-/routes`；llama-cpp `/props` |
| 8080 | TGI | `/info` + `/generate_stream` | llama.cpp `/props`；LocalAI `/readyz`；TEI `/embed`；code-server `/healthz`；Open WebUI `/ollama/api` |
| 7860 | textgen UI | `/v1/internal/*` | A1111 `/sdapi/v1`；Langflow `/api/v1/run`；Gradio `/gradio_api` |
| 80 | Dify UI | `/console/api`、`/v1` | RAGFlow `/api/v1`；Kubeflow `/dex` |
| 5001 | Dify API | `/v1/chat-messages` | 无 |

### 6.4 切换策略

- **首请求指纹**：例如 `GET /api/tags` 直接锁 Ollama；`GET /system_stats` 锁 ComfyUI；`GET /sdapi/v1/options` 锁 SD。
- **路径强指纹优先于 Header**：同一端口上，`/sdapi/v1/*` 无条件走 SD，即使 UA 像浏览器。
- **认证形态辅助**：`api-key:` 更像 Azure/Qdrant；`x-api-key` 更像 Langflow；`X-N8N-API-KEY` 唯一。
- **会话粘滞 + 短期可切换**：如果首个请求是泛化的 `GET /`，按 UA/参考页/静态资源选择；后续强路径可以升级 persona，但要重置不一致的状态。
- **冲突优先级**：P5 > P4 > P3；同一端口默认 P5 owner，低优先级项目只在其强路径出现，避免降低主 persona 真实度。
- **测试模式**：可用内部 header（仅管理网可见）强制指定 persona，用于回归测试；该 header 不能从公网接受，不能写进响应。

---

## 7. 风险与隔离

### 7.1 法律与授权

- 仅在明确授权的蜜罐/研究环境中部署；不主动扫描第三方，不连接真实暴露的 AI 服务。
- 捕获的 key、prompt、文件可能含第三方个人信息或商业秘密；遵循最小化、加密、保留期限与访问审计。
- 不得使用捕获的 key 访问真实账户、验证余额、发起推理或横向移动；这会把防御研究变成未授权访问。
- 若使用真实 LLM broker，遵守 provider 的使用政策，关闭训练/日志保留，限制敏感数据。

### 7.2 网络隔离

- AI persona listener 放在独立 network namespace/容器，**默认无出站**；仅 llm-broker 可访问白名单。
- DNS 黑洞或 allowlist；禁止访问 169.254.169.254、内网 RFC1918、Docker API、Kubernetes API、宿主文件。
- 禁止挂载 `/var/run/docker.sock`、宿主根目录、模型目录、SSH key。
- 非 root、只读 rootfs、tmpfs `/tmp`、drop all capabilities、`no-new-privileges`、seccomp/AppArmor。
- 不暴露 GPU（`--gpus` 禁止）；假 GPU 指标全部由 fixture 生成；不运行 CUDA/模型权重。
- 资源限制：CPU、内存、PID、文件描述符、连接数、磁盘配额；SSE/WS 单独限流。
- 65530-65533 管理面与 AI 蜜罐网络分离；路由器显式 deny；监控绑定变化。

### 7.3 应用层风险

- **真实推理/RCE**：Jupyter、code-server、OpenHands、ComfyUI 自定义节点、Gradio 回调都可能执行代码；蜜罐只做模拟，不提供真实执行面。
- **模型拉取/外链**：Ollama `/api/pull`、HF 模型下载、ComfyUI 自定义节点安装、SD 扩展安装都可能触发 SSRF/下载；一律假成功，不联网。
- **上传/图片解析**：SD `png-info`、ComfyUI `/upload/image`、Gradio 文件上传、RAGFlow 文档解析都是解析器攻击面；只接受小文件并丢弃，不解码/不解析。
- **Prompt injection**：捕获的 prompt 可能包含针对运营分析 LLM 的注入；若进入 broker，必须作为数据、加系统边界、限制输出、无工具权限。
- **HTML/JS 注入**：不要将攻击者 prompt 原样渲染到管理台；前端转义、CSP、禁用内联脚本、离线静态资源。
- **凭据泄露**：假 `/sdapi/v1/options`、假 `/api/public/projects` 不要包含真实 key；日志/异常/指标中避免明文。
- **时序与资源侧信道**：不要用真实文件存在性/模型加载时间；统一假延迟，避免暴露宿主状态。
- **CVE 诱饵**：可伪造旧版本号吸引 CVE 利用，但绝不实现真实漏洞；记录 exploit 尝试即可。

### 7.4 监测与响应

- 监控 listener 是否误绑 65530-65533、是否出现出站连接、是否创建子进程、是否打开 GPU 设备。
- 对捕获 key 的模式告警；对同一 key 在多个 persona 出现做关联；对 prompt injection 关键词做标记。
- 对高频 `/api/tags`、`/v1/models`、`/sdapi/v1/options` 扫描做源 IP 聚合；这些通常是资产发现阶段。
- 定期审计假数据是否泄露真实主机名、路径、用户名、GPU UUID；所有假资产应来自 fixture，不是宿主枚举。
- 保留原始 HTTP/WS 元数据与截断 body；PCAP 注意隐私与磁盘上限。

---

## 8. 实施路线图（建议）

| 阶段 | 内容 | 验收 |
|---|---|---|
| P0 基础协议 | 通用 OpenAI persona、Ollama、vLLM、Open WebUI、ComfyUI、SD WebUI、TGI、text-generation-webui、Dify、LiteLLM、Jupyter | OpenAI SDK 与 ollama 客户端可完成模型列表、非流式/流式 chat；错误码正确；捕获 key/prompt |
| P1 平台与 UI | Qdrant、Weaviate、Langfuse、Flowise、Langflow、n8n、LibreChat、AnythingLLM、FastGPT、RAGFlow | 登录/API key 捕获；SSE 事件正确；端口冲突分流稳定 |
| P2 长尾 | Milvus、Chroma、SGLang、LMDeploy、Xinference、FastChat、Triton、Ray、Gradio、Streamlit、InvokeAI、Fooocus | 强指纹端点可识别；不引入真实执行/外联 |
| P3 观测面 | DCGM、nvidia-smi、Prometheus、Grafana、code-server、Ray Dashboard、MLflow、W&B、TensorBoard | GPU/集群假资产一致；管理台弱口令诱饵 |
| P4 可选 | LLM broker、更多 UI 静态资源、Coze/OpenHands/SwarmUI | 预算/超时/隔离审计通过；无真实 key 使用 |

---

## 9. 参考链接

以下为研究中使用/核对的官方文档与仓库。WebFetch 被环境拦截，链接用于实现时复核。

**推理服务**

- Ollama API: https://docs.ollama.com/api/introduction
- Ollama OpenAI compatibility: https://docs.ollama.com/openai
- Ollama repo: https://github.com/ollama/ollama
- vLLM online serving: https://docs.vllm.ai/en/latest/serving/online_serving/
- vLLM OpenAI server: https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html
- SGLang native API: https://docs.sglang.ai/basic_usage/native_api.html
- SGLang server args: https://docs.sglang.ai/backend/server_arguments.html
- LMDeploy API server: https://lmdeploy.readthedocs.io/en/latest/llm/api_server.html
- TGI messages API: https://huggingface.co/docs/text-generation-inference/en/messages_api
- TGI repo: https://github.com/huggingface/text-generation-inference
- llama.cpp server README: https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md
- LocalAI: https://localai.io/docs/features/text-generation/
- Xinference: https://inference.readthedocs.io/en/latest/
- Xinference auth: https://github.com/xorbitsai/inference/blob/main/doc/source/user_guide/auth_system.rst
- FastChat: https://github.com/lm-sys/FastChat
- FastChat OpenAI API: https://github.com/lm-sys/FastChat/blob/main/docs/openai_api.md
- TensorRT-LLM: https://github.com/NVIDIA/TensorRT-LLM
- Triton protocol: https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/protocol/README.html
- TensorRT-LLM backend: https://github.com/triton-inference-server/tensorrtllm_backend
- Ray Serve: https://docs.ray.io/en/latest/serve/http-guide.html
- KServe: https://kserve.github.io/website/docs/concepts/architecture
- BentoML: https://docs.bentoml.com/
- llama-cpp-python: https://github.com/abetlen/llama-cpp-python
- KoboldCpp: https://github.com/LostRuins/koboldcpp
- TabbyAPI: https://github.com/theroyallab/tabbyAPI
- LM Studio API: https://lmstudio.ai/docs/app/api
- TEI: https://github.com/huggingface/text-embeddings-inference
- Jan: https://github.com/janhq/jan

**Web UI**

- Open WebUI API keys: https://docs.openwebui.com/features/authentication-access/api-keys
- Open WebUI reference: https://docs.openwebui.com/reference
- text-generation-webui OpenAI API: https://github.com/oobabooga/text-generation-webui/blob/main/docs/12%20-%20OpenAI%20API.md
- LibreChat: https://www.librechat.ai/docs
- LobeChat: https://github.com/lobehub/lobe-chat
- AnythingLLM: https://docs.anythingllm.com/developer-api
- SillyTavern: https://docs.sillytavern.app/
- Chatbox: https://github.com/chatboxai/chatbox
- OpenHands: https://docs.openhands.dev/
- Gradio server: https://www.gradio.app/docs/gradio/server
- Streamlit: https://docs.streamlit.io/

**平台、网关、向量库**

- Dify chat messages: https://docs.dify.ai/api-reference/chat-messages/send-chat-message
- Dify repo: https://github.com/langgenius/dify
- Flowise API: https://docs.flowiseai.com/api-reference
- Langflow: https://docs.langflow.org/api-keys-and-authentication
- n8n API: https://docs.n8n.io/api/
- RAGFlow HTTP API: https://ragflow.io/docs/dev/http_api_reference
- FastGPT OpenAPI: https://doc.fastgpt.io/zh-CN/openapi/chat
- Coze Studio: https://github.com/coze-dev/coze-studio
- Coze Studio API Reference: https://github.com/coze-dev/coze-studio/wiki/6.-API-Reference
- Langfuse public API: https://langfuse.com/docs/api-and-data-platform/features/public-api
- Langfuse OTEL: https://langfuse.com/integrations/native/opentelemetry
- LiteLLM proxy: https://docs.litellm.ai/docs/proxy/quick_start
- LiteLLM UI: https://docs.litellm.ai/docs/proxy/ui
- New API: https://docs.newapi.pro/
- Open WebUI Pipelines: https://github.com/open-webui/pipelines
- Weaviate authentication: https://docs.weaviate.io/deploy/configuration/authentication
- Qdrant security: https://qdrant.tech/documentation/security/
- Milvus auth: https://milvus.io/docs/authenticate.md
- Milvus REST: https://milvus.io/docs/restful.md
- Chroma: https://docs.trychroma.com/
- pgvector: https://github.com/pgvector/pgvector

**图像生成**

- ComfyUI routes: https://docs.comfy.org/development/comfyui-server/comms_routes
- ComfyUI repo: https://github.com/comfyanonymous/ComfyUI
- A1111 API: https://github.com/AUTOMATIC1111/stable-diffusion-webui/wiki/API
- Forge: https://github.com/lllyasviel/stable-diffusion-webui-forge
- Fooocus: https://github.com/lllyasviel/Fooocus
- InvokeAI API: https://invoke.ai/features/multi-user-mode/api-guide/
- SD.Next: https://github.com/vladmandic/sdnext
- SwarmUI: https://github.com/mcmonkeyprojects/SwarmUI

**GPU/MLOps**

- DCGM exporter: https://github.com/NVIDIA/dcgm-exporter
- nvidia-smi exporter: https://github.com/utkuozdemir/nvidia_gpu_exporter
- Prometheus HTTP API: https://prometheus.io/docs/prometheus/latest/querying/api/
- Grafana HTTP API: https://grafana.com/docs/grafana/latest/developers/http_api/
- Jupyter Server REST API: https://jupyter-server.readthedocs.io/en/latest/developers/rest-api.html
- code-server: https://github.com/coder/code-server
- Ray Dashboard: https://docs.ray.io/en/latest/ray-observability/getting-started.html
- MLflow REST API: https://mlflow.org/docs/latest/rest-api.html
- W&B self-hosted: https://docs.wandb.ai/guides/self-hosted
- Kubeflow central dashboard: https://www.kubeflow.org/docs/components/central-dash/overview/
- TensorBoard: https://github.com/tensorflow/tensorboard

**安全背景**

- FreeBuf：Ollama 公网暴露实测 https://www.freebuf.com/articles/vuls/487461.html
- FreeBuf：AI 推理服务攻击面 https://www.freebuf.com/articles/vuls/492698.html
- HackTricks：Exposed Self-Hosted AI Services https://hacktricks.wiki/zh/AI/AI-Exposed-Self-Hosted-AI-Services.html
- CACM：Exposed Ollama endpoints rarely patched https://cacm.acm.org/news/exposed-ollama-endpoints-rarely-get-patched-in-place/

---

## 附录 A：实现前复核清单

- [ ] 逐产品确认默认端口（尤其是 llama.cpp 的 8080/9931 第三方说法、TGI 容器 80→8080、Open WebUI 3000→8080）。
- [ ] 逐产品确认鉴权头（Basic vs Bearer vs x-api-key vs api-key vs X-N8N-API-KEY）。
- [ ] 逐产品确认流式语义（SSE/NDJSON、`[DONE]` 有无、命名事件、usage chunk）。
- [ ] 确认 `/health` 是否空 body、是否免认证、是否 503。
- [ ] 确认 `/v1/models` 与 `/info`、`/props`、`/api/tags`、`/object_info` 的字段差异。
- [ ] 确认 `/metrics` 是否受保护，指标名与 label 是否符合版本。
- [ ] 确认 65530-65533 未被任何 AI listener 绑定，路由器显式放行管理面。
- [ ] 确认 AI 容器无出站、无 GPU、无 Docker socket、无宿主挂载。
- [ ] 确认捕获 key/prompt 的加密、访问审计与保留策略。
- [ ] 确认没有使用任何捕获的 key 做上游调用。
