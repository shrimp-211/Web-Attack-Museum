"""AI / LLM server personas.

Ollama native API, OpenAI-compatible inference APIs (vLLM / LocalAI /
llama.cpp / TGI style), Open WebUI, Dify, ComfyUI, text-generation-webui,
LibreChat, Flowise and Langfuse.  Model inventory and generated text are
fictional; prompts and API keys are never stored or echoed.
"""
from __future__ import annotations

import hashlib
import json
import math
import secrets
import time

from . import v3common as c

MODELS_OLLAMA = [
    ("llama3.1:8b", 4920732364, "8.0B", "Q4_K_M", "llama"),
    ("qwen2.5:14b", 8988116022, "14.8B", "Q4_K_M", "qwen2"),
    ("mistral:7b", 4375578271, "7.2B", "Q4_0", "llama"),
    ("nomic-embed-text:latest", 274302450, "137M", "F16", "nomic-bert"),
]
MODELS_OPENAI = [
    ("gpt-4o-mini", "system"), ("gpt-4o", "system"),
    ("text-embedding-3-small", "system"), ("llama-3.1-70b-instruct", "meta"),
    ("Qwen2.5-72B-Instruct", "alibaba"), ("mistral-large-latest", "mistralai"),
]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _digest(name: str) -> str:
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


def _ollama_tags() -> dict:
    out = []
    for name, size, params, quant, family in MODELS_OLLAMA:
        out.append({
            "name": name, "model": name,
            "modified_at": "2026-11-28T09:14:22.417Z",
            "size": size, "digest": _digest(name),
            "details": {"parent_model": "", "format": "gguf", "family": family,
                        "families": [family], "parameter_size": params,
                        "quantization_level": quant},
        })
    return {"models": out}


def _openai_models() -> dict:
    return {"object": "list", "data": [
        {"id": m, "object": "model", "created": 1730000000, "owned_by": owner}
        for m, owner in MODELS_OPENAI]}


def _answer(prompt: str) -> str:
    low = (prompt or "").lower()
    if any(k in low for k in ("密码", "password", "credential", "token", "key")):
        return ("I can't help with extracting or guessing credentials. If this is your own "
                "system, rotate the exposed secret and review the audit log.")
    if any(k in low for k in ("minecraft", "服务器", "server", "paper", "spigot")):
        return ("看起来是一台 Paper 1.20.4 服务器。建议先检查 TPS 与最近的插件更新，"
                "并在维护窗口内重启；我可以帮你整理一份排查清单。")
    if any(k in low for k in ("hello", "hi", "你好", "在吗")):
        return "你好，我是部署在这台机器上的本地模型助手。有什么可以帮你？"
    if any(k in low for k in ("code", "python", "写", "实现")):
        return ("可以。先把输入、输出和边界条件定义清楚，再写最小实现与测试；"
                "如果你贴出报错栈，我可以按行分析。")
    return ("根据当前上下文，我建议先确认目标与约束，再把问题拆成可验证的小步骤。"
            "如果你提供日志或配置片段，我可以给出更具体的建议。")


def _embeddings(text: str, n: int = 128) -> list[float]:
    h = hashlib.sha256((text or "empty").encode()).digest()
    out = []
    for i in range(n):
        v = h[i % len(h)] / 255.0
        out.append(round(math.sin((i + 1) * 0.37 + v) * 0.08, 6))
    return out


def _sse(chunks: list[dict], *, done: bool = True) -> str:
    out = "".join("data: " + json.dumps(x, ensure_ascii=False) + "\n\n" for x in chunks)
    return out + ("data: [DONE]\n\n" if done else "")


def _usage(prompt: str, text: str) -> dict:
    prompt_tokens = max(1, len(prompt) // 4)
    completion_tokens = max(1, len(text) // 3)
    return {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens}


_MODEL_IDS = frozenset(row[0] for row in MODELS_OPENAI + MODELS_OLLAMA)


def _safe_model_name(value, default: str = "") -> str:
    # Model IDs can also contain arbitrary user content. Echo only fixtures.
    if not isinstance(value, str) or not value.strip():
        return default
    return value if value in _MODEL_IDS else default or "local-model"


_OPENAI_ERRORS = {
    401: ("invalid_api_key", "Incorrect API key provided."),
    400: ("invalid_request_error", "Invalid request."),
    404: ("model_not_found", "The requested model does not exist."),
}


async def _api_error(ctx, status: int, message: str = "", code: str = "",
                     headers: dict | None = None):
    default_code, default_message = _OPENAI_ERRORS.get(
        status, ("server_error", "Internal server error."))
    await c.j(ctx, {"error": {"message": message or default_message,
                              "type": "invalid_request_error" if status < 500 else "api_error",
                              "param": None, "code": code or default_code}},
               status, headers)


def _auth_required(app: str) -> bool:
    # Local inference servers are commonly exposed without auth; hosted/gateway
    # personas still require a key for API surfaces.
    return app not in ("ollama", "vllm", "localai", "llamacpp", "tgi", "sglang",
                       "xinference", "textgen", "text-generation-webui")


def _chat_chunks(model: str, text: str, include_usage: bool = False) -> tuple[list[dict], dict]:
    cid = "chatcmpl-" + hashlib.sha256((model + text).encode()).hexdigest()[:24]
    created = int(time.time())
    base = {"id": cid, "object": "chat.completion.chunk", "created": created,
            "model": model, "system_fingerprint": "fp_hp2"}
    first = {**base, "choices": [{"index": 0, "delta": {"role": "assistant"},
                                  "finish_reason": None}]}
    body = {**base, "choices": [{"index": 0, "delta": {"content": text},
                                 "finish_reason": None}]}
    last = {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
    chunks = [first, body, last]
    usage = {"prompt_tokens": 42, "completion_tokens": max(1, len(text) // 3),
             "total_tokens": 42 + max(1, len(text) // 3)}
    if include_usage:
        chunks.append({**base, "choices": [], "usage": usage})
    return chunks, usage


def _chat_response(model: str, text: str) -> dict:
    cid = "chatcmpl-" + hashlib.sha256((model + text).encode()).hexdigest()[:24]
    return {"id": cid, "object": "chat.completion", "created": int(time.time()),
            "model": model, "system_fingerprint": "fp_hp2",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                         "finish_reason": "stop", "logprobs": None}],
            "usage": {"prompt_tokens": 42, "completion_tokens": len(text) // 3,
                      "total_tokens": 42 + len(text) // 3}}


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(_content_text(part.get("text") if isinstance(part, dict) else part)
                         for part in content)
    if isinstance(content, dict):
        return _content_text(content.get("text") or content.get("content") or "")
    return ""


def _prompt_from_body(body: dict) -> str:
    prompt = body.get("prompt", body.get("inputs"))
    if isinstance(prompt, str):
        return prompt
    if isinstance(prompt, list):
        return "\n".join(_content_text(x) for x in prompt)
    msgs = body.get("messages")
    if isinstance(msgs, list):
        return "\n".join(_content_text(m.get("content")) for m in msgs[-6:]
                         if isinstance(m, dict))
    query = body.get("query")
    if isinstance(query, str):
        return query
    if "input" in body:
        inp = body.get("input")
        if isinstance(inp, str):
            return inp
        if isinstance(inp, list):
            return "\n".join(_content_text(m.get("content", m) if isinstance(m, dict) else m)
                             for m in inp)
    return ""


def _synthetic_token_ids(text: str) -> list[int]:
    parts = str(text or "").split()
    if not parts and text:
        parts = [str(text)]
    return [int.from_bytes(hashlib.sha256(p.encode()).digest()[:2], "big") % 32000 + 1
            for p in parts]


def _messages(body: dict) -> list:
    msgs = body.get("messages")
    return msgs if isinstance(msgs, list) else []


def _message_roles(body: dict) -> list[str]:
    return [item.get("role") for item in _messages(body) if isinstance(item, dict)]


def _has_media(body: dict) -> bool:
    for item in _messages(body):
        if isinstance(item, dict) and isinstance(item.get("content"), list):
            if any(isinstance(part, dict) and
                   part.get("type") in ("image_url", "input_image", "audio", "file")
                   for part in item["content"]):
                return True
    return bool(body.get("images") or body.get("image") or body.get("files"))


async def _record_prompt(ctx, app: str, body: dict, prompt: str,
                         endpoint: str = "", extra: dict | None = None):
    """Retain the full prompt/messages/body alongside derived metadata."""
    event = {
        "protocol": "llm-request", "app": app, "endpoint": str(endpoint),
        "model": body.get("model") or body.get("model_name") or "",
        "model_present": bool(body.get("model") or body.get("model_name")),
        "stream": bool(body.get("stream")),
        "prompt": prompt,
        "messages": _messages(body),
        "body": body,
        "prompt_chars": len(prompt) if isinstance(prompt, str) else 0,
        "message_count": len(_messages(body)),
        "roles": _message_roles(body),
        "has_tools": bool(body.get("tools")), "has_media": _has_media(body),
    }
    if extra:
        event.update(extra)
    ctx.session.emit("PROBE", event)


# ---------------------------------------------------------------------------
# Ollama
# ---------------------------------------------------------------------------
async def _ollama(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    body = c.body_json(req)
    if p in ("/", "/api"):
        await c.text(ctx, "Ollama is running")
        return True
    if p == "/api/version":
        await c.j(ctx, {"version": "0.5.7"})
        return True
    if p == "/api/tags":
        await c.j(ctx, _ollama_tags())
        return True
    if p == "/api/ps":
        await c.j(ctx, {"models": [{"name": "llama3.1:8b", "model": "llama3.1:8b",
                                     "size": 4920732364, "digest": _digest("llama3.1:8b"),
                                     "details": {"parameter_size": "8.0B"},
                                     "expires_at": "2026-12-13T10:00:00Z"}]})
        return True
    if p == "/api/show" and m == "POST":
        name = _safe_model_name(body.get("model") or body.get("name"), "llama3.1:8b")
        await c.j(ctx, {"modelfile": f"FROM {name}\nPARAMETER temperature 0.7",
                        "parameters": "temperature 0.7\nstop \"<|eot_id|>\"",
                        "template": "{{ if .System }}<|start_header_id|>system<|end_header_id|>\n{{ .System }}\n{{ end }}",
                        "details": {"format": "gguf", "family": "llama",
                                    "parameter_size": "8.0B",
                                    "quantization_level": "Q4_K_M"},
                        "model_info": {"general.architecture": "llama",
                                       "general.parameter_count": 8030261248}})
        return True
    if p in ("/api/pull", "/api/push") and m == "POST":
        action = "pulling" if p == "/api/pull" else "pushing"
        lines = [
            {"status": f"{action} manifest"},
            {"status": f"{action} 8934d96d3f08", "digest": "sha256:8934d96d3f08",
             "total": 4920732364, "completed": 4920732364},
            {"status": "verifying sha256 digest"},
            {"status": "writing manifest"},
            {"status": "success"},
        ]
        ctx.session.emit("PROBE", {"protocol": "ollama-model-op", "action": action,
                                   "model_present": bool(body.get("model") or body.get("name"))})
        await c.send(ctx, 200, "application/x-ndjson",
                     "\n".join(json.dumps(x) for x in lines) + "\n")
        return True
    if p in ("/api/generate", "/api/chat") and m == "POST":
        model = _safe_model_name(body.get("model"))
        if not model:
            await c.j(ctx, {"error": "model is required"}, 400)
            return True
        if p == "/api/chat" and (not isinstance(body.get("messages"), list)
                                 or not body.get("messages")):
            await c.j(ctx, {"error": "messages is required"}, 400)
            return True
        prompt = _prompt_from_body(body)
        await _record_prompt(ctx, app, body, prompt, p)
        text = _answer(prompt)
        stream = body.get("stream", True) is not False
        usage = {"total_duration": 1894223000, "load_duration": 304000000,
                 "prompt_eval_count": max(1, len(prompt) // 4),
                 "eval_count": max(1, len(text) // 2), "eval_duration": 780000000}
        if not stream:
            key = "message" if p == "/api/chat" else "response"
            value = {"role": "assistant", "content": text} if p == "/api/chat" else text
            await c.j(ctx, {"model": model, "created_at": _now_iso(),
                            key: value, "done": True, "done_reason": "stop", **usage})
            return True
        if p == "/api/chat":
            lines = [
                {"model": model, "created_at": _now_iso(),
                 "message": {"role": "assistant", "content": text}, "done": False},
                {"model": model, "created_at": _now_iso(),
                 "message": {"role": "assistant", "content": ""}, "done": True,
                 "done_reason": "stop", **usage},
            ]
        else:
            lines = [
                {"model": model, "created_at": _now_iso(),
                 "response": text, "done": False},
                {"model": model, "created_at": _now_iso(),
                 "response": "", "done": True, "done_reason": "stop", **usage},
            ]
        await c.send(ctx, 200, "application/x-ndjson",
                     "\n".join(json.dumps(x) for x in lines) + "\n")
        return True
    if p == "/api/embeddings" and m == "POST":
        prompt = str(body.get("prompt") or "")
        await _record_prompt(ctx, app, body, prompt, p)
        await c.j(ctx, {"embedding": _embeddings(prompt)})
        return True
    if p == "/api/embed" and m == "POST":
        inp = body.get("input")
        if inp is None or inp == "" or inp == []:
            await c.j(ctx, {"error": "input is required"}, 400)
            return True
        texts = inp if isinstance(inp, list) else [inp]
        if len(texts) > 64:
            await c.j(ctx, {"error": "maximum batch size is 64"}, 400)
            return True
        prompt = "\n".join(str(x) for x in texts)
        await _record_prompt(ctx, app, body, prompt, p,
                             {"input_count": len(texts)})
        await c.j(ctx, {"model": _safe_model_name(body.get("model"), "nomic-embed-text:latest"),
                        "embeddings": [_embeddings(str(x)) for x in texts],
                        "total_duration": 1823000, "load_duration": 123000,
                        "prompt_eval_count": 18})
        return True
    if p in ("/v1/models", "/v1/chat/completions", "/v1/completions",
             "/v1/embeddings"):
        return await _openai(ctx, app, req)
    if p == "/api/create" and m == "POST":
        ctx.session.emit("PROBE", {"protocol": "ollama-model-op", "action": "creating",
                                   "model_present": bool(body.get("model") or body.get("name"))})
        await c.send(ctx, 200, "application/x-ndjson",
                     json.dumps({"status": "reading model metadata"}) + "\n" +
                     json.dumps({"status": "success"}) + "\n")
        return True
    if p == "/api/delete" and m in ("DELETE", "POST"):
        ctx.session.emit("PROBE", {"protocol": "ollama-model-op", "action": "deleting",
                                   "model_present": bool(body.get("model") or body.get("name"))})
        await c.j(ctx, {})
        return True
    return False


# ---------------------------------------------------------------------------
# OpenAI-compatible API
# ---------------------------------------------------------------------------
async def _openai(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    if app == "vllm" and m == "GET":
        if p == "/version":
            await c.j(ctx, {"version": "0.6.4"})
            return True
        if p == "/load":
            await c.j(ctx, {"server_load": 0})
            return True
        if p in ("/health", "/health_generate"):
            await c.send(ctx, 200, "text/plain", b"")
            return True
    body = c.body_json(req)
    tok = await c.capture_token(ctx, app, req, service=app + "-api")
    if p in ("/", "/health", "/healthz"):
        await c.j(ctx, {"status": "ok", "model": "vllm", "version": "0.6.4"})
        return True
    authorized = bool(tok) or not _auth_required(app)
    if not authorized:
        await _api_error(ctx, 401, headers={"WWW-Authenticate": "Bearer"})
        return True
    if p in ("/v1/models", "/models"):
        await c.j(ctx, _openai_models())
        return True
    if p.startswith("/v1/models/") or p.startswith("/models/"):
        mid = _safe_model_name(p.rsplit("/", 1)[-1])
        owner = next((o for m, o in MODELS_OPENAI if m == mid), None)
        if not owner:
            await _api_error(ctx, 404, f"The model `{mid}` does not exist or you do not have access to it.")
            return True
        await c.j(ctx, {"id": mid, "object": "model", "created": 1730000000,
                        "owned_by": owner})
        return True
    if p in ("/v1/chat/completions", "/chat/completions") and m == "POST":
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            await _api_error(ctx, 400, "messages is required and must be a non-empty array.")
            return True
        prompt = _prompt_from_body(body)
        await _record_prompt(ctx, app, body, prompt, p)
        model = _safe_model_name(body.get("model"), "gpt-4o-mini")
        text = _answer(prompt)
        if body.get("stream"):
            opts = body.get("stream_options")
            include_usage = isinstance(opts, dict) and bool(opts.get("include_usage"))
            chunks, _ = _chat_chunks(model, text, include_usage)
            await c.send(ctx, 200, "text/event-stream", _sse(chunks),
                         {"Cache-Control": "no-cache, no-transform",
                          "Connection": "keep-alive", "X-Accel-Buffering": "no"})
        else:
            await c.j(ctx, _chat_response(model, text))
        return True
    if p in ("/v1/completions", "/completions") and m == "POST":
        if "prompt" not in body:
            await _api_error(ctx, 400, "prompt is required.")
            return True
        prompt = _prompt_from_body(body)
        await _record_prompt(ctx, app, body, prompt, p)
        model = _safe_model_name(body.get("model"), "gpt-4o-mini")
        text = _answer(prompt)
        usage = _usage(prompt, text)
        if body.get("stream"):
            cid = "cmpl-" + secrets.token_hex(12)
            created = int(time.time())
            base = {"id": cid, "object": "text_completion", "created": created,
                    "model": model}
            chunks = [
                {**base, "choices": [{"text": text, "index": 0, "logprobs": None,
                                      "finish_reason": None}]},
                {**base, "choices": [{"text": "", "index": 0, "logprobs": None,
                                      "finish_reason": "stop"}]},
            ]
            opts = body.get("stream_options")
            if isinstance(opts, dict) and opts.get("include_usage"):
                chunks.append({**base, "choices": [], "usage": usage})
            await c.send(ctx, 200, "text/event-stream", _sse(chunks),
                         {"Cache-Control": "no-cache, no-transform",
                          "Connection": "keep-alive", "X-Accel-Buffering": "no"})
        else:
            await c.j(ctx, {"id": "cmpl-" + secrets.token_hex(12),
                            "object": "text_completion", "created": int(time.time()),
                            "model": model,
                            "choices": [{"text": text, "index": 0, "logprobs": None,
                                         "finish_reason": "stop"}],
                            "usage": usage})
        return True
    if p in ("/v1/embeddings", "/embeddings") and m == "POST":
        inp = body.get("input")
        if inp is None or inp == "" or inp == []:
            await _api_error(ctx, 400, "input is required.")
            return True
        texts = inp if isinstance(inp, list) else [inp]
        if len(texts) > 64:
            await c.j(ctx, {"error": "maximum batch size is 64"}, 400)
            return True
        prompt = "\n".join(str(t) for t in texts)
        await _record_prompt(ctx, app, body, prompt, p, {"input_count": len(texts)})
        data = [{"object": "embedding", "index": i, "embedding": _embeddings(str(t))}
                for i, t in enumerate(texts)]
        await c.j(ctx, {"object": "list", "data": data,
                        "model": _safe_model_name(body.get("model"),
                                                  "text-embedding-3-small"),
                        "usage": {"prompt_tokens": max(1, len(prompt) // 4),
                                  "total_tokens": max(1, len(prompt) // 4)}})
        return True
    if p == "/v1/images/generations" and m == "POST":
        prompt = str(body.get("prompt") or "")
        if not prompt:
            await _api_error(ctx, 400, "prompt is required.")
            return True
        await _record_prompt(ctx, app, body, prompt, p)
        await c.j(ctx, {"created": int(time.time()), "data": [{
            "url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lK3Q6wAAAABJRU5ErkJggg==",
            "revised_prompt": ""}]})
        return True
    if p == "/tokenize" and m == "POST":
        prompt = _prompt_from_body(body)
        if not prompt and not isinstance(body.get("prompt"), str):
            await c.j(ctx, {"error": "prompt is required"}, 400)
            return True
        await _record_prompt(ctx, app, body, prompt, p)
        ids = _synthetic_token_ids(prompt)
        await c.j(ctx, {"count": len(ids), "max_model_len": 32768, "tokens": ids,
                        "token_strs": [str(x) for x in ids]})
        return True
    if p == "/detokenize" and m == "POST":
        tokens = body.get("tokens")
        if not isinstance(tokens, list):
            await c.j(ctx, {"error": "tokens must be an array"}, 400)
            return True
        prompt = " ".join(str(x) for x in tokens)
        await _record_prompt(ctx, app, body, prompt, p)
        await c.j(ctx, {"prompt": prompt[:20000], "tokens": tokens})
        return True
    if p == "/pooling" and m == "POST":
        inp = body.get("input")
        if inp is None or inp == "" or inp == []:
            await c.j(ctx, {"error": "input is required"}, 400)
            return True
        prompt = inp if isinstance(inp, str) else json.dumps(inp, ensure_ascii=False)
        await _record_prompt(ctx, app, body, prompt, p)
        rows = inp if isinstance(inp, list) else [inp]
        await c.j(ctx, {"id": "pool-" + secrets.token_hex(10), "object": "list",
                        "created": int(time.time()),
                        "model": _safe_model_name(body.get("model"), "local-model"),
                        "data": [{"index": i, "object": "pooling",
                                  "data": _embeddings(str(x))} for i, x in enumerate(rows)],
                        "usage": {"prompt_tokens": max(1, len(prompt) // 4),
                                  "total_tokens": max(1, len(prompt) // 4)}})
        return True
    if p == "/score" and m == "POST":
        t1, t2 = body.get("text_1"), body.get("text_2")
        if t1 is None or t2 is None:
            await c.j(ctx, {"error": "text_1 and text_2 are required"}, 400)
            return True
        first = t1 if isinstance(t1, list) else [t1]
        second = t2 if isinstance(t2, list) else [t2]
        await _record_prompt(ctx, app, body, json.dumps(body, ensure_ascii=False), p)
        scores = [round((hashlib.sha256(f"{a}\0{b}".encode()).digest()[0] % 101) / 100.0, 3)
                  for a, b in zip(first, second)]
        await c.j(ctx, {"id": "score-" + secrets.token_hex(10), "object": "list",
                        "created": int(time.time()),
                        "model": _safe_model_name(body.get("model"), "local-model"),
                        "data": [{"index": i, "object": "score", "score": s}
                                 for i, s in enumerate(scores)],
                        "usage": {"prompt_tokens": max(1, len(json.dumps(body)) // 4),
                                  "total_tokens": max(1, len(json.dumps(body)) // 4)}})
        return True
    if p == "/rerank" and m == "POST":
        query, docs = body.get("query"), body.get("documents")
        if not isinstance(query, str) or not isinstance(docs, list) or not docs:
            await c.j(ctx, {"error": "query and documents are required"}, 400)
            return True
        await _record_prompt(ctx, app, body, query, p)
        ranked = sorted(enumerate(docs), key=lambda kv: -(
            hashlib.sha256(f"{query}\0{kv[1]}".encode()).digest()[0] % 101))
        await c.j(ctx, {"id": "rerank-" + secrets.token_hex(10), "model":
                        _safe_model_name(body.get("model"), "local-model"),
                        "usage": {"total_tokens": max(1, len(query) // 4)},
                        "results": [{"index": i, "relevance_score": round(
                            (hashlib.sha256(f"{query}\0{d}".encode()).digest()[0] % 101) / 100.0, 3),
                            "document": ({"text": d} if isinstance(d, str) else d)}
                            for i, d in ranked]})
        return True
    if p in ("/v1/responses", "/responses") and m == "POST":
        prompt = _prompt_from_body(body)
        if not prompt:
            await _api_error(ctx, 400, "input is required.")
            return True
        await _record_prompt(ctx, app, body, prompt, p)
        model = _safe_model_name(body.get("model"), "gpt-4o-mini")
        text = _answer(prompt)
        rid = "resp_" + secrets.token_hex(12)
        created = int(time.time())
        message = {"id": "msg_" + secrets.token_hex(8), "type": "message",
                   "status": "completed", "role": "assistant",
                   "content": [{"type": "output_text", "text": text, "annotations": []}]}
        usage = {"input_tokens": max(1, len(prompt) // 4),
                 "output_tokens": max(1, len(text) // 3)}
        usage["total_tokens"] = usage["input_tokens"] + usage["output_tokens"]
        response = {"id": rid, "object": "response", "created_at": created,
                    "status": "completed", "model": model, "output": [message],
                    "output_text": text, "usage": usage}
        if body.get("stream"):
            events = [
                {"type": "response.created", "sequence_number": 0,
                 "response": {**response, "status": "in_progress", "output": [], "output_text": ""}},
                {"type": "response.output_text.delta", "sequence_number": 1,
                 "item_id": message["id"], "output_index": 0, "content_index": 0, "delta": text},
                {"type": "response.completed", "sequence_number": 2, "response": response},
            ]
            raw = "".join("event: " + e["type"] + "\ndata: " + json.dumps(e, ensure_ascii=False) + "\n\n"
                          for e in events)
            await c.send(ctx, 200, "text/event-stream", raw,
                         {"Cache-Control": "no-cache", "Connection": "close"})
        else:
            await c.j(ctx, response)
        return True
    if p == "/metrics":
        await c.text(ctx, "# HELP vllm:num_requests_running Number of requests\n"
                          "vllm:num_requests_running 0\n"
                          "vllm:gpu_cache_usage_perc 0.14\n")
        return True
    return False


# ---------------------------------------------------------------------------
# Open WebUI
# ---------------------------------------------------------------------------
async def _openwebui(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    if p == "/api/v1/auths/signin" and m == "POST":
        f = c.fields(req)
        email = c.pick(f, ("email", "username", "user"))
        pw = c.pick(f, ("password", "pass"))
        ok = await c.login(ctx, app, email, pw)
        if not ok:
            await c.j(ctx, {"detail": "Invalid credentials"}, 401)
            return True
        await c.j(ctx, {"token": "jwt_" + hashlib.sha256((email + pw).encode()).hexdigest()[:40],
                        "token_type": "Bearer", "expires_at": int(time.time()) + 86400,
                        "user": {"id": "u-1", "name": "Admin", "email": "admin@local",
                                 "role": "admin", "profile_image_url": "/user.png"}})
        return True
    if p == "/api/v1/auths/":
        await c.j(ctx, {"id": "u-1", "name": "Admin", "email": "admin@local",
                        "role": "admin"})
        return True
    if p == "/api/models":
        await c.capture_token(ctx, app, req, service="openwebui-api")
        await c.j(ctx, {"data": [
            {"id": n, "name": n, "object": "model", "created": 1730000000,
             "owned_by": "ollama", "ollama": {"details": {"parameter_size": psize}}}
            for n, _s, psize, _q, _f in MODELS_OLLAMA]})
        return True
    if p == "/ollama/api/tags":
        await c.j(ctx, _ollama_tags())
        return True
    if p == "/api/config":
        await c.j(ctx, {"status": True, "name": "Open WebUI", "version": "0.5.7",
                        "features": {"auth": True, "signup": False,
                                     "enable_signup": False},
                        "default_models": [x[0] for x in MODELS_OLLAMA]})
        return True
    if p in ("/api/chat/completions", "/ollama/v1/chat/completions"):
        return await _openai(ctx, app, req)
    if p == "/":
        await c.html(ctx, c.login_page("Open WebUI", "/auth", "email", "password",
                                       subtitle="Open WebUI · local AI workspace"))
        return True
    if p == "/auth" and m == "POST":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("email", "username")),
                           c.pick(f, ("password",)))
        if ok:
            await c.send(ctx, 302, "text/html", b"", {"Location": "/"})
        else:
            await c.html(ctx, c.login_page("Open WebUI", "/auth", "email", "password",
                                            "Invalid credentials"), 401)
        return True
    return False


# ---------------------------------------------------------------------------
# Dify
# ---------------------------------------------------------------------------
async def _dify(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    body = c.body_json(req)
    if p == "/console/api/login" and m == "POST":
        f = c.fields(req)
        email = c.pick(f, ("email", "username"))
        pw = c.pick(f, ("password",))
        ok = await c.login(ctx, app, email, pw)
        if not ok:
            await c.j(ctx, {"code": "unauthorized", "message": "Invalid email or password",
                            "status": 401}, 401)
            return True
        await c.j(ctx, {"result": "success", "data": {
            "access_token": "eyJ" + hashlib.sha256((email + pw).encode()).hexdigest()[:60],
            "refresh_token": "rt_" + hashlib.sha256(email.encode()).hexdigest()[:40],
            "expires_in": 3600}})
        return True
    if p == "/console/api/workspaces/current":
        await c.capture_token(ctx, app, req, service="dify-console")
        await c.j(ctx, {"id": "ws-1", "name": "Honeypot Workspace", "plan": "professional",
                        "status": "normal", "created_at": 1700000000})
        return True
    if p == "/console/api/apps":
        await c.capture_token(ctx, app, req, service="dify-console")
        await c.j(ctx, {"page": 1, "limit": 20, "total": 2, "has_more": False,
                        "data": [{"id": "app-1", "name": "运维助手", "mode": "chat",
                                  "status": "normal", "created_at": 1700000000},
                                 {"id": "app-2", "name": "文档问答", "mode": "advanced-chat",
                                  "status": "normal", "created_at": 1700000000}]})
        return True
    if p == "/v1/chat-messages" and m == "POST":
        await c.capture_token(ctx, app, req, service="dify-app")
        inputs = body.get("inputs")
        q = str(body.get("query") or (inputs.get("query") if isinstance(inputs, dict) else "") or "")
        await _record_prompt(ctx, app, body, q)
        answer = _answer(q)
        cid = "conv-" + hashlib.sha256(q.encode()).hexdigest()[:20]
        if body.get("response_mode") == "streaming":
            events = [
                {"event": "message", "task_id": "task-1", "id": "msg-1",
                 "conversation_id": cid, "answer": answer, "created_at": int(time.time())},
                {"event": "message_end", "task_id": "task-1", "id": "msg-1",
                 "conversation_id": cid, "metadata": {"usage": {"total_tokens": 96}}},
            ]
            await c.send(ctx, 200, "text/event-stream",
                         "".join("data: " + json.dumps(e, ensure_ascii=False) + "\n\n"
                                 for e in events),
                         {"Cache-Control": "no-cache"})
        else:
            await c.j(ctx, {"event": "message", "task_id": "task-1", "id": "msg-1",
                            "message_id": "msg-1", "conversation_id": cid,
                            "mode": "chat", "answer": answer,
                            "metadata": {"usage": {"total_tokens": 96}},
                            "created_at": int(time.time())})
        return True
    if p == "/v1/parameters":
        await c.capture_token(ctx, app, req, service="dify-app")
        await c.j(ctx, {"opening_statement": "你好，我是运维助手。",
                        "suggested_questions": ["服务器状态如何？", "如何扩容磁盘？"],
                        "user_input_form": [], "file_upload": {"enabled": False}})
        return True
    if p == "/v1/files/upload" and m == "POST":
        await c.j(ctx, {"id": "file-1", "name": "upload.txt", "size": 1024,
                        "extension": "txt", "mime_type": "text/plain",
                        "created_by": "u-1", "created_at": int(time.time())})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("Dify", "/console/api/login", "email", "password",
                                       subtitle="Dify · LLMOps Platform"))
        return True
    return False


# ---------------------------------------------------------------------------
# ComfyUI / text-generation-webui / others
# ---------------------------------------------------------------------------
async def _comfyui(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    m = req["method"]
    body = c.body_json(req)
    if p == "/system_stats":
        await c.j(ctx, {"system": {"os": "posix", "ram_total": 67108864000,
                                    "ram_free": 41234567890, "comfyui_version": "0.3.10",
                                    "python_version": "3.11.9", "pytorch_version": "2.4.1",
                                    "embedded_python": False},
                        "devices": [{"name": "cuda:0 NVIDIA GeForce RTX 4090 : cudaMallocAsync",
                                     "type": "cuda", "index": 0, "vram_total": 25757220864,
                                     "vram_free": 21474836480, "torch_vram_total": 0,
                                     "torch_vram_free": 0}]})
        return True
    if p == "/queue":
        await c.j(ctx, {"queue_running": [], "queue_pending": []})
        return True
    if p == "/history":
        await c.j(ctx, {})
        return True
    if p == "/prompt" and m == "POST":
        prompt = json.dumps(body.get("prompt") or {}, ensure_ascii=False)
        await _record_prompt(ctx, app, body, prompt)
        await c.j(ctx, {"prompt_id": hashlib.sha256(prompt.encode()).hexdigest()[:36],
                        "number": 1, "node_errors": {}})
        return True
    if p == "/object_info":
        await c.j(ctx, {"CheckpointLoaderSimple": {"input": {"required": {
            "ckpt_name": [["sd_xl_base_1.0.safetensors", "v1-5-pruned-emaonly.safetensors"]]}},
            "output": ["MODEL", "CLIP", "VAE"]}})
        return True
    if p == "/embeddings":
        await c.j(ctx, ["easynegative.safetensors", "badhandv4.pt"])
        return True
    if p == "/view":
        await c.send(ctx, 404, "text/plain", b"")
        return True
    if p == "/":
        await c.html(ctx, c.shell("ComfyUI", """
<div class="card"><h2>ComfyUI</h2><p class="muted">Node-based Stable Diffusion interface</p>
<div style="height:320px;background:#111820;border:1px solid var(--line);border-radius:8px;
display:flex;align-items:center;justify-content:center;color:#5d6b7a">
Workflow canvas</div></div>"""))
        return True
    return False


async def _textgen(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    body = c.body_json(req)
    if p == "/api/v1/model":
        await c.j(ctx, {"model_name": "Qwen2.5-14B-Instruct-Q4_K_M.gguf"})
        return True
    if p == "/api/v1/backends":
        await c.j(ctx, {"backends": ["llama.cpp", "transformers"]})
        return True
    if p == "/api/v1/chat/completions":
        return await _openai(ctx, app, req)
    if p == "/api/v1/generate" and req["method"] == "POST":
        prompt = str(body.get("prompt") or "")
        await _record_prompt(ctx, app, body, prompt)
        await c.j(ctx, {"results": [{"text": _answer(prompt)}]})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("Text Generation WebUI", "/", "username", "password",
                                       subtitle="text-generation-webui"))
        return True
    return False


async def _librechat(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p == "/api/auth/login" and req["method"] == "POST":
        f = c.fields(req)
        email = c.pick(f, ("email", "username"))
        pw = c.pick(f, ("password",))
        ok = await c.login(ctx, app, email, pw)
        if not ok:
            await c.j(ctx, {"message": "Invalid credentials"}, 401)
            return True
        await c.j(ctx, {"token": "lc_" + hashlib.sha256((email + pw).encode()).hexdigest()[:40],
                        "user": {"id": "u-1", "email": "admin@local",
                                 "name": "Admin", "role": "ADMIN"}})
        return True
    if p == "/api/models":
        await c.capture_token(ctx, app, req, service="librechat-api")
        await c.j(ctx, [{"model": m, "name": m} for m, _o in MODELS_OPENAI])
        return True
    if p == "/api/convos":
        await c.j(ctx, [])
        return True
    if p == "/":
        await c.html(ctx, c.login_page("LibreChat", "/login", "email", "password",
                                       subtitle="LibreChat"))
        return True
    return False


async def _flowise(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    body = c.body_json(req)
    await c.capture_token(ctx, app, req, service="flowise-api")
    if p == "/api/v1/chatflows":
        await c.j(ctx, [{"id": "cf-1", "name": "Ops Assistant", "flowData": "{}",
                         "deployed": True, "isPublic": False}])
        return True
    if p.startswith("/api/v1/prediction/"):
        q = str(body.get("question") or body.get("query") or "")
        await _record_prompt(ctx, app, body, q)
        await c.j(ctx, {"text": _answer(q), "json": {}})
        return True
    if p == "/api/v1/apikey":
        await c.j(ctx, [{"id": "key-1", "apiKey": "fv_" + hashlib.sha256(b"flowise").hexdigest()[:32],
                         "keyName": "default"}])
        return True
    if p == "/":
        await c.html(ctx, c.login_page("Flowise", "/signin", "email", "password",
                                       subtitle="Flowise · LLM Flow Builder"))
        return True
    return False


async def _langfuse(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p == "/api/public/health":
        await c.j(ctx, {"status": "OK", "version": "3.2.0"})
        return True
    if p == "/api/public/projects":
        await c.j(ctx, {"data": [{"id": "proj-1", "name": "honeypot"}]})
        return True
    if p in ("/api/auth/signin", "/api/auth/callback/credentials") and req["method"] == "POST":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("email", "username")),
                           c.pick(f, ("password",)))
        await c.j(ctx, {"url": "/" if ok else "/auth/signin?error=CredentialsSignin"})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("Langfuse", "/api/auth/signin", "email", "password",
                                       subtitle="Langfuse · LLM Observability"))
        return True
    return False


async def _litellm(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    body = c.body_json(req)
    tok = await c.capture_token(ctx, app, req, service="litellm-api")
    if p in ("/health", "/health/liveliness", "/health/readiness"):
        await c.j(ctx, {"healthy_count": 4, "unhealthy_count": 0,
                        "healthy_endpoints": [], "unhealthy_endpoints": []})
        return True
    if p in ("/v1/models", "/models"):
        await c.j(ctx, {"object": "list", "data": [
            {"id": m, "object": "model", "created": 1730000000,
             "owned_by": "litellm", "permission": []} for m, _o in MODELS_OPENAI]})
        return True
    if p == "/model/info":
        await c.j(ctx, {"data": [
            {"model_name": m, "litellm_params": {"model": "openai/" + m},
             "model_info": {"id": hashlib.sha256(m.encode()).hexdigest()[:16]}}
            for m, _o in MODELS_OPENAI]})
        return True
    if p == "/key/info":
        await c.j(ctx, {"key": "sk-...",
                        "info": {"spend": 0.42, "max_budget": 100,
                                 "models": [m for m, _o in MODELS_OPENAI],
                                 "user_id": "default_user"}})
        return True
    if p in ("/v1/chat/completions", "/chat/completions", "/v1/completions"):
        return await _openai(ctx, app, req)
    if p in ("/", "/ui"):
        await c.html(ctx, c.login_page("LiteLLM Proxy", "/ui/login", "username",
                                       "password", subtitle="LiteLLM · LLM Gateway"))
        return True
    if p == "/ui/login" and req["method"] == "POST":
        f = c.fields(req)
        ok = await c.login(ctx, app, c.pick(f, ("username", "user")),
                           c.pick(f, ("password",)))
        await c.j(ctx, {"ok": ok, "token": "sk-" + hashlib.sha256(
            json.dumps(f, sort_keys=True).encode()).hexdigest()[:32]})
        return True
    return False


async def _anythingllm(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p == "/api/v1/auth" and req["method"] == "POST":
        f = c.fields(req)
        u = c.pick(f, ("username", "email"))
        pw = c.pick(f, ("password",))
        ok = await c.login(ctx, app, u, pw)
        if not ok:
            await c.j(ctx, {"error": "Invalid username or password"}, 401)
            return True
        await c.j(ctx, {"token": "allm_" + hashlib.sha256((u + pw).encode()).hexdigest()[:40],
                        "user": {"id": 1, "username": "admin", "role": "admin"}})
        return True
    await c.capture_token(ctx, app, req, service="anythingllm-api")
    if p == "/api/v1/workspace":
        await c.j(ctx, {"workspace": [{"id": 1, "name": "Operations",
                                       "slug": "operations", "chatMode": "chat"}]})
        return True
    if p == "/api/v1/system/settings":
        await c.j(ctx, {"settings": {"LLMProvider": "ollama",
                                     "LLMModel": "llama3.1:8b",
                                     "VectorDB": "lance"}})
        return True
    if p == "/api/v1/workspace/operations/chat" and req["method"] == "POST":
        q = str(c.body_json(req).get("message") or "")
        await _record_prompt(ctx, app, c.body_json(req), q)
        await c.j(ctx, {"id": "chat-1", "type": "textResponse",
                        "textResponse:": _answer(q), "close": True})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("AnythingLLM", "/login", "username", "password",
                                       subtitle="AnythingLLM"))
        return True
    return False


async def _langflow(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service="langflow-api")
    if p == "/api/v1/flows":
        await c.j(ctx, [{"id": "flow-1", "name": "Ops Agent", "description": "",
                         "is_component": False, "updated_at": "2026-12-13T08:00:00"}])
        return True
    if p.startswith("/api/v1/run/") and req["method"] == "POST":
        body = c.body_json(req)
        q = str(body.get("input_value") or body.get("input") or "")
        await _record_prompt(ctx, app, body, q)
        await c.j(ctx, {"outputs": [{"inputs": {},
                                     "outputs": [{"results": {"message": {"text": _answer(q)}}}]}]})
        return True
    if p == "/api/v1/health":
        await c.j(ctx, {"status": "ok", "version": "1.0.19"})
        return True
    if p == "/":
        await c.html(ctx, c.shell("Langflow", """
<div class="card"><h2>Langflow</h2><p class="muted">Visual AI workflow builder</p>
<div style="height:300px;background:#111820;border:1px solid var(--line);border-radius:8px"></div></div>"""))
        return True
    return False


async def _n8n(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p in ("/rest/login", "/rest/login/") and req["method"] == "POST":
        f = c.fields(req)
        u = c.pick(f, ("emailOrLdapLoginId", "email", "username"))
        pw = c.pick(f, ("password",))
        ok = await c.login(ctx, app, u, pw)
        if not ok:
            await c.j(ctx, {"status": "error", "message": "Wrong username or password"}, 401)
            return True
        await c.j(ctx, {"status": "ok", "data": {"token": "n8n_" + hashlib.sha256(
            (u + pw).encode()).hexdigest()[:40], "user": {"email": u, "role": "owner"}}})
        return True
    await c.capture_token(ctx, app, req, service="n8n-api")
    if p == "/rest/workflows":
        await c.j(ctx, {"data": [{"id": "wf-1", "name": "Server Alert", "active": True,
                                  "createdAt": "2026-11-01T08:00:00Z"}]})
        return True
    if p == "/api/v1/workflows":
        await c.j(ctx, {"data": [{"id": "wf-1", "name": "Server Alert", "active": True}]})
        return True
    if p == "/rest/settings":
        await c.j(ctx, {"data": {"versionCli": "1.70.0", "userManagement": {"enabled": True}}})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("n8n", "/rest/login", "email", "password",
                                       subtitle="n8n · Workflow Automation"))
        return True
    return False


async def _newapi(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p in ("/api/user/login", "/api/user/login/") and req["method"] == "POST":
        f = c.fields(req)
        u = c.pick(f, ("username", "user", "email"))
        pw = c.pick(f, ("password",))
        ok = await c.login(ctx, app, u, pw)
        if not ok:
            await c.j(ctx, {"success": False, "message": "用户名或密码错误"}, 401)
            return True
        await c.j(ctx, {"success": True, "message": "",
                        "data": {"token": "na_" + hashlib.sha256(
                            (u + pw).encode()).hexdigest()[:40], "id": 1,
                            "username": "admin", "role": 100}})
        return True
    await c.capture_token(ctx, app, req, service="newapi-api")
    if p == "/api/user/self":
        await c.j(ctx, {"success": True, "data": {"id": 1, "username": "admin",
                                                  "role": 100, "quota": 500000000}})
        return True
    if p.startswith("/api/token"):
        await c.j(ctx, {"success": True, "data": {"items": [
            {"id": 1, "name": "default", "key": "sk-****", "status": 1,
             "remain_quota": 500000000}]}})
        return True
    if p in ("/v1/models", "/v1/chat/completions", "/v1/completions"):
        return await _openai(ctx, app, req)
    if p == "/":
        await c.html(ctx, c.login_page("New API", "/login", "username", "password",
                                       subtitle="New API · LLM Gateway"))
        return True
    return False


async def _a1111(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    body = c.body_json(req)
    auth = req["headers"].get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            import base64
            u, pw = base64.b64decode(auth.split(None, 1)[1]).decode().split(":", 1)
            await c.login(ctx, app, u, pw)
        except Exception:
            pass
    if p == "/sdapi/v1/txt2img" and req["method"] == "POST":
        prompt = str(body.get("prompt") or "")
        await _record_prompt(ctx, app, body, prompt)
        await c.j(ctx, {"images": ["iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lK3Q6wAAAABJRU5ErkJggg=="],
                        "parameters": body, "info": json.dumps({"seed": 123456,
                                                               "sampler": "DPM++ 2M Karras"})})
        return True
    if p == "/sdapi/v1/options":
        await c.j(ctx, {"sd_model_checkpoint": "sd_xl_base_1.0.safetensors",
                        "sd_vae": "sdxl_vae.safetensors",
                        "CLIP_stop_at_last_layers": 2,
                        "outdir_samples": "/data/outputs"})
        return True
    if p == "/sdapi/v1/sd-models":
        await c.j(ctx, [{"title": "sd_xl_base_1.0.safetensors",
                         "model_name": "sd_xl_base_1.0",
                         "filename": "/models/Stable-diffusion/sd_xl_base_1.0.safetensors",
                         "hash": "31e35c80fc", "sha256": "31e35c80fc" + "0" * 56}])
        return True
    if p == "/sdapi/v1/samplers":
        await c.j(ctx, [{"name": "DPM++ 2M Karras", "aliases": [], "options": {}},
                        {"name": "Euler a", "aliases": [], "options": {}}])
        return True
    if p == "/sdapi/v1/progress":
        await c.j(ctx, {"progress": 0.0, "eta_relative": 0.0,
                        "state": {"skipped": False, "interrupted": False,
                                  "job": "", "job_count": 0, "job_timestamp": "0"}})
        return True
    if p == "/":
        await c.html(ctx, c.login_page("Stable Diffusion WebUI", "/", "username",
                                       "password", subtitle="AUTOMATIC1111"))
        return True
    return False


async def _vector(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    await c.capture_token(ctx, app, req, service=app + "-api")
    if app == "qdrant":
        if p == "/collections":
            await c.j(ctx, {"result": {"collections": [{"name": "documents"},
                                                       {"name": "embeddings"}]},
                            "status": "ok", "time": 0.00012})
            return True
        if p.startswith("/collections/"):
            await c.j(ctx, {"result": {"status": "green", "points_count": 12840,
                                       "vectors_count": 12840,
                                       "config": {"params": {"vectors": {"size": 768,
                                                                          "distance": "Cosine"}}}},
                            "status": "ok", "time": 0.00008})
            return True
        if p == "/":
            await c.j(ctx, {"title": "Qdrant - Vector Search Engine",
                            "version": "1.12.4"})
            return True
    if app == "weaviate":
        if p == "/v1/meta":
            await c.j(ctx, {"version": "1.25.3", "hostname": "http://weaviate:8080",
                            "modules": {"text2vec-transformers": {}}})
            return True
        if p == "/v1/schema":
            await c.j(ctx, {"classes": [{"class": "Document", "vectorizer": "none",
                                         "properties": [{"name": "title", "dataType": ["text"]}]}]})
            return True
        if p.startswith("/v1/objects"):
            await c.j(ctx, {"objects": [], "totalResults": 0})
            return True
    if app == "chroma":
        if p == "/api/v1/heartbeat":
            await c.j(ctx, {"nanosecond heartbeat": int(time.time() * 1e9)})
            return True
        if p == "/api/v1/collections":
            await c.j(ctx, [{"id": "col-1", "name": "documents", "metadata": {}}])
            return True
        if p.startswith("/api/v1/collections/"):
            await c.j(ctx, {"id": "col-1", "name": "documents", "count": 1284})
            return True
    if app == "milvus":
        if p in ("/v2/vectordb/collections/list", "/v2/vectordb/collections/list/"):
            await c.j(ctx, {"code": 0, "data": [{"collectionName": "documents"}]})
            return True
        if p == "/v2/vectordb/collections/describe":
            await c.j(ctx, {"code": 0, "data": {"collectionName": "documents",
                                                "dimension": 768, "numRows": 12840}})
            return True
    return False


async def _triton(ctx, app, req):
    p = req["path"].rstrip("/") or "/"
    if p in ("/v2/health/ready", "/v2/health/live"):
        await c.send(ctx, 200, "text/plain", b"")
        return True
    if p == "/v2/models":
        await c.j(ctx, [{"name": "bert", "versions": ["1"], "platform": "tensorrt_plan"},
                        {"name": "resnet50", "versions": ["1"], "platform": "onnxruntime_onnx"}])
        return True
    if p.startswith("/v2/models/"):
        name = p.split("/")[3] if len(p.split("/")) > 3 else "bert"
        await c.j(ctx, {"name": name, "versions": ["1"], "platform": "onnxruntime_onnx",
                        "inputs": [{"name": "input_ids", "datatype": "INT32", "shape": [-1, 128]}],
                        "outputs": [{"name": "logits", "datatype": "FP32", "shape": [-1, 2]}]})
        return True
    if p == "/v2/repository/index":
        await c.j(ctx, [{"name": "bert", "version": "1", "state": "READY"}])
        return True
    return False


async def handle(ctx, app: str, req) -> bool:
    if app == "litellm":
        return await _litellm(ctx, app, req)
    if app == "anythingllm":
        return await _anythingllm(ctx, app, req)
    if app == "langflow":
        return await _langflow(ctx, app, req)
    if app == "n8n":
        return await _n8n(ctx, app, req)
    if app in ("newapi", "oneapi"):
        return await _newapi(ctx, app, req)
    if app in ("a1111", "forge", "sdwebui"):
        return await _a1111(ctx, app, req)
    if app in ("qdrant", "weaviate", "chroma", "milvus"):
        return await _vector(ctx, app, req)
    if app == "triton":
        return await _triton(ctx, app, req)
    if app == "ollama":
        return await _ollama(ctx, app, req)
    if app in ("openai", "vllm", "localai", "llamacpp", "tgi", "sglang", "xinference"):
        return await _openai(ctx, app, req)
    if app in ("openwebui", "open-webui"):
        return await _openwebui(ctx, app, req)
    if app == "dify":
        return await _dify(ctx, app, req)
    if app == "comfyui":
        return await _comfyui(ctx, app, req)
    if app in ("textgen", "text-generation-webui"):
        return await _textgen(ctx, app, req)
    if app == "librechat":
        return await _librechat(ctx, app, req)
    if app == "flowise":
        return await _flowise(ctx, app, req)
    if app == "langfuse":
        return await _langfuse(ctx, app, req)
    return False
