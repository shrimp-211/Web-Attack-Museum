"""Minimal OpenAI-compatible Chat Completions client (stdlib only).

Works with OpenAI and compatible gateways (DeepSeek, Qwen, vLLM, Ollama, ...)
via OPENAI_BASE_URL / OPENAI_API_KEY / OPENAI_MODEL. No streaming.
"""
from __future__ import annotations

import json
import os
import shlex
import urllib.error
import urllib.request

DEFAULT_BASE = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
_override: dict = {}


class LLMError(RuntimeError):
    pass


def _cfg() -> tuple[str, str, str]:
    base = (_override.get("base_url") or os.environ.get("OPENAI_BASE_URL")
            or DEFAULT_BASE).rstrip("/")
    if "api_key" in _override and _override["api_key"] is not None:
        key = _override["api_key"]
    else:
        key = os.environ.get("OPENAI_API_KEY") or os.environ.get("HP_LLM_API_KEY") or ""
    model = (_override.get("model") or os.environ.get("OPENAI_MODEL")
             or os.environ.get("HP_LLM_MODEL") or DEFAULT_MODEL)
    return base, key, model


def configured() -> bool:
    return bool(_cfg()[1])


def current_key() -> str:
    return _cfg()[1]


def load_env_file(path) -> dict:
    """Load OPENAI_* / HP_* values from ai.env (container-friendly)."""
    loaded = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if not (k.startswith("OPENAI_") or k.startswith("HP_")):
                    continue
                try:
                    parts = shlex.split(v.strip())
                    val = parts[0] if parts else ""
                except ValueError:
                    val = v.strip().strip("'\"")
                os.environ[k] = val
                loaded[k] = val
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return loaded


def apply_config(*, base_url=None, api_key=None, model=None,
                 json_mode=None, auth_header=None):
    if base_url is not None:
        _override["base_url"] = str(base_url).strip().rstrip("/")
    if api_key is not None:
        _override["api_key"] = str(api_key).strip()
    if model is not None:
        _override["model"] = str(model).strip()
    if json_mode is not None:
        _override["json_mode"] = bool(json_mode)
    if auth_header is not None:
        _override["auth_header"] = str(auth_header).strip()


def json_mode() -> bool:
    if "json_mode" in _override:
        return bool(_override["json_mode"])
    return os.environ.get("OPENAI_JSON_MODE", "1").lower() not in ("0", "false", "no", "off")


def auth_header() -> str:
    return (_override.get("auth_header")
            or os.environ.get("OPENAI_AUTH_HEADER", "Authorization"))


def describe() -> dict:
    base, key, model = _cfg()
    return {"provider": "openai", "configured": bool(key), "key_set": bool(key),
            "base_url": base, "model": model, "json_mode": json_mode(),
            "auth_header": auth_header()}


def save_env(path, *, base_url: str, api_key: str, model: str,
             json_mode: bool, auth_header_name: str):
    lines = [
        f"OPENAI_BASE_URL={shlex.quote(base_url)}",
        f"OPENAI_MODEL={shlex.quote(model)}",
        f"OPENAI_JSON_MODE={'1' if json_mode else '0'}",
        f"OPENAI_AUTH_HEADER={shlex.quote(auth_header_name)}",
    ]
    if api_key:
        lines.append(f"OPENAI_API_KEY={shlex.quote(api_key)}")
    text = "\n".join(lines) + "\n"
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _models_endpoint(base: str) -> str:
    b = base.rstrip("/")
    if "chat/completions" in b:
        b = b.split("/chat/completions")[0]
    if "?" in b:
        b = b.split("?", 1)[0]
    return b + "/models"


def list_models(*, base_url: str | None = None, api_key: str | None = None,
                timeout: float = 8.0) -> list[str]:
    base, key, _ = _cfg()
    if base_url:
        base = base_url.rstrip("/")
    if api_key is not None and api_key != "":
        key = api_key
    if not key:
        raise LLMError("OPENAI_API_KEY not configured")
    url = _models_endpoint(base)
    headers = {"Accept": "application/json"}
    if auth_header().lower() == "api-key":
        headers["api-key"] = key
    else:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise LLMError(f"HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise LLMError(f"request failed: {exc}") from exc
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise LLMError("invalid model-list JSON") from exc
    items = obj.get("data") if isinstance(obj, dict) else obj
    if not isinstance(items, list):
        raise LLMError("unexpected model-list shape")
    out = []
    for item in items:
        if isinstance(item, dict):
            mid = item.get("id") or item.get("name") or item.get("model")
        else:
            mid = str(item)
        if mid:
            out.append(str(mid))
    return sorted(set(out))


def _endpoint(base: str) -> str:
    if "chat/completions" in base:
        return base
    if "?" in base:
        path, query = base.split("?", 1)
        return path + "/chat/completions?" + query
    return base + "/chat/completions"


def _extract_json(text: str) -> dict:
    s = (text or "").strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[1] if "\n" in s else s
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3]
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    start = s.find("{")
    if start >= 0:
        try:
            obj, _ = json.JSONDecoder().raw_decode(s[start:])
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    raise LLMError("model did not return a JSON object")


def _post(url: str, body: dict, key: str, timeout: float) -> dict:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth_header().lower() == "api-key":
        headers["api-key"] = key
    else:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise LLMError(f"HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise LLMError(f"request failed: {exc}") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise LLMError(f"invalid JSON response: {raw[:200]!r}") from exc


def chat_json(system: str, user: str, schema: dict | None = None, *,
              model: str | None = None, timeout: float = 6.0,
              max_tokens: int = 700) -> dict:
    base, key, default_model = _cfg()
    if not key:
        raise LLMError("OPENAI_API_KEY not configured")
    model = model or default_model
    sys = system
    if schema:
        sys += ("\nReturn ONLY a JSON object that validates against this JSON Schema:\n"
                + json.dumps(schema, ensure_ascii=False))
    base_body = {
        "model": model,
        "messages": [
            {"role": "system", "content": sys},
            {"role": "user", "content": user},
        ],
        "max_tokens": int(max_tokens),
        "stream": False,
    }
    if json_mode():
        base_body["response_format"] = {"type": "json_object"}
    url = _endpoint(base)
    body = dict(base_body)
    resp = None
    for attempt in range(3):
        try:
            resp = _post(url, body, key, timeout)
            break
        except LLMError as exc:
            msg = str(exc)
            changed = False
            if "response_format" in msg and "response_format" in body:
                body.pop("response_format", None)
                changed = True
            if "max_tokens" in msg and "max_tokens" in body:
                body["max_completion_tokens"] = body.pop("max_tokens")
                changed = True
            if not changed or attempt >= 2:
                raise
    if resp is None:
        raise LLMError("empty response")
    try:
        choice = resp["choices"][0]
        msg = choice.get("message", {})
        content = msg.get("content")
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        if not isinstance(content, str) or not content.strip():
            raise LLMError("empty completion")
        data = _extract_json(content)
    except LLMError:
        raise
    except Exception as exc:
        raise LLMError(f"unexpected completion shape: {exc}") from exc
    return {"data": data, "model": resp.get("model") or model,
            "usage": resp.get("usage") or {}}
