"""
High-performance Ollama integration for Mac M5 Pro.
Tuned for Apple Silicon Metal acceleration with 128K context.
"""
import os
import requests
from typing import Any, Dict, Generator, Optional
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("CYREX_MODEL", "qwen2.5")

# ── High-spec configuration for M5 Pro ──────────────────────
# qwen2.5:3B KV-cache cost: ~56KB/token → 32K ctx ≈ 1.8GB KV cache (safe)
# To use a larger model (llama3.1:8b) set env: CYREX_NUM_CTX=65536
_NUM_CTX = int(os.environ.get("CYREX_NUM_CTX", "32768"))

OLLAMA_OPTIONS = {
    "num_ctx": _NUM_CTX,        # 32K safe for 3B models; increase via env for 8B+
    "temperature": 0.35,        # Slightly higher for more natural, human-like text
    "top_p": 0.9,               # Wider nucleus sampling for fluent responses
    "repeat_penalty": 1.1,      # Mild anti-repeat — don't over-constrain creativity
    "num_thread": 16,           # Full M5 Pro thread count
    "num_predict": 4096,        # Full detailed responses
    "num_gpu": 999,             # Full Metal GPU offload on Apple Silicon
}


# Cached health status to avoid repeated HTTP checks within short windows
_health_cache: dict = {"alive": None, "checked_at": 0}


def is_ollama_alive() -> bool:
    import time
    now = time.time()
    if _health_cache["alive"] is not None and (now - _health_cache["checked_at"]) < 5:
        return _health_cache["alive"]
    try:
        r = requests.get(f"{OLLAMA_URL}/api/tags", timeout=3)
        alive = r.status_code == 200
    except Exception as e:
        print(f"[Ollama Health Check Failed] {e}")
        alive = False
    _health_cache["alive"] = alive
    _health_cache["checked_at"] = now
    return alive


def _model_defaults(model_name: str) -> dict:
    """
    Scale context and output token budget to the model size so larger models
    can leverage their full capacity on Apple Silicon.
    """
    name = (model_name or "").lower()
    if any(tag in name for tag in ("7b", "8b", "13b", "70b", "llama3")):
        return {"num_ctx": 65536, "num_predict": 8192}
    # Default / small models (3b, 3B, etc.)
    return {"num_ctx": 32768, "num_predict": 4096}


def get_llm(streaming: bool = False, extra_options: dict = None, model_name: str = MODEL) -> ChatOllama:
    """Returns a high-performance ChatOllama instance tuned for the model size."""
    opts = {**OLLAMA_OPTIONS, **_model_defaults(model_name)}
    if extra_options:
        opts.update(extra_options)

    return ChatOllama(
        model=model_name,
        base_url=OLLAMA_URL,
        streaming=streaming,          # ← was silently ignored before
        temperature=opts.get("temperature", 0.35),
        top_p=opts.get("top_p", 0.9),
        repeat_penalty=opts.get("repeat_penalty", 1.1),
        num_ctx=opts.get("num_ctx", 32768),
        num_predict=opts.get("num_predict", 4096),
        num_gpu=opts.get("num_gpu", 999),
    )


def get_llm_heavy(streaming: bool = False, model_name: str = MODEL) -> ChatOllama:
    """Returns a ChatOllama tuned for long-form report generation (8K output)."""
    return get_llm(streaming=streaming, extra_options={
        "num_predict": 8192,
        "temperature": 0.08,
    }, model_name=model_name)


async def achat(
    system_prompt: str,
    user_message: str,
    context: str = "",
    options_override: Optional[Dict[str, Any]] = None,
    timeout_seconds: int = 300,
    model_name: str = MODEL,
) -> str:
    """ASYNCHRONOUS single-turn inference."""
    full_user = f"{context}\n\n{user_message}" if context else user_message
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=full_user)
    ]
    llm = get_llm(streaming=False, extra_options=options_override, model_name=model_name)
    response = await llm.ainvoke(messages)
    return response.content


async def amicro_chat(user_message: str, context: str = "") -> str:
    """ASYNCHRONOUS fast micro-reasoning step narration."""
    return await achat(
        system_prompt=(
            "You are Cyrex, a cybersecurity forensic agent. "
            "Return one plain sentence describing the current step. "
            "Use 10 to 30 words. No markdown, no bullets, no preamble."
        ),
        user_message=user_message,
        context=context,
        options_override={
            "num_predict": 150,
            "temperature": 0.05,
            "num_ctx": 4096,
        }
    )


async def astream_chat(system_prompt: str, user_message: str, model_name: str = MODEL):
    """ASYNCHRONOUS streaming inference."""
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_message)
    ]
    llm = get_llm(streaming=True, model_name=model_name)
    async for chunk in llm.astream(messages):
        yield chunk.content


async def astream_chat_heavy(system_prompt: str, user_message: str, model_name: str = MODEL):
    """ASYNCHRONOUS streaming with heavy (8K output) config for reports."""
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_message)
    ]
    llm = get_llm_heavy(streaming=True, model_name=model_name)
    async for chunk in llm.astream(messages):
        yield chunk.content


# Sync functions for compatibility with sync tool code
def chat(
    system_prompt: str,
    user_message: str,
    context: str = "",
    options_override: Optional[Dict[str, Any]] = None,
    timeout_seconds: int = 300,
    model_name: str = MODEL,
) -> str:
    """Single-turn inference (sync)."""
    full_user = f"{context}\n\n{user_message}" if context else user_message
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=full_user)
    ]
    llm = get_llm(streaming=False, extra_options=options_override, model_name=model_name)
    response = llm.invoke(messages)
    return response.content


def micro_chat(user_message: str, context: str = "") -> str:
    """Quick one-sentence response for step narration."""
    return chat(
        system_prompt=(
            "You are Cyrex, a cybersecurity agent. "
            "Return one concise sentence. No markdown."
        ),
        user_message=user_message,
        context=context,
        options_override={"num_predict": 150}
    )


def stream_chat(system_prompt: str, user_message: str, model_name: str = MODEL) -> Generator[str, None, None]:
    messages = [SystemMessage(content=system_prompt), HumanMessage(content=user_message)]
    llm = get_llm(streaming=True, model_name=model_name)
    for chunk in llm.stream(messages):
        yield chunk.content
