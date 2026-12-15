"""Dispatcher for the v3 web personas.

Kept separate from :mod:`apps` so the large branded-application catalogue stays
readable.  ``apps.handle_api`` calls :func:`handle` first and falls through to
the legacy personas when no v3 app matches.
"""
from __future__ import annotations

from . import v3ai, v3mc, v3oi, v3qq

MC_APPS = {"pterodactyl", "pelican", "pterodactyl-wings", "crafty", "mcsmanager",
           "multicraft", "amp", "mineos", "dynmap", "bluemap", "plan"}
QQ_APPS = {"onebot", "onebot12", "napcat", "llonebot", "llonebot-webui", "lagrange",
           "koishi", "nonebot", "yunzai", "astrbot"}
AI_APPS = {"ollama", "openai", "vllm", "localai", "llamacpp", "tgi", "sglang",
           "xinference", "openwebui", "open-webui", "dify", "comfyui", "textgen",
           "text-generation-webui", "librechat", "flowise", "langfuse",
           "litellm", "anythingllm", "langflow", "n8n", "newapi", "oneapi",
           "a1111", "forge", "sdwebui", "qdrant", "weaviate", "chroma",
           "milvus", "triton"}
OI_APPS = {"hustoj", "qingdaou", "qingdao-oj", "domjudge", "hydrooj", "hydro",
           "uoj", "syzoj", "vijos", "libreoj", "dmoj", "judge0"}


async def handle(ctx, app: str, req) -> bool:
    if app in MC_APPS:
        return await v3mc.handle(ctx, app, req)
    if app in QQ_APPS:
        return await v3qq.handle(ctx, app, req)
    if app in AI_APPS:
        return await v3ai.handle(ctx, app, req)
    if app in OI_APPS:
        return await v3oi.handle(ctx, app, req)
    return False
