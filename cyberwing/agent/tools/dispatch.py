"""dispatch_specialist — the subagent router (WP5).

The main agent calls one tool, `dispatch_specialist(task, file_id)`. This routes
the task to a specialist DOMAIN, binds only that domain's 2-4 tools, and runs a
short bounded loop in an ISOLATED context (its own message list). The main agent
never sees the intermediate turns — only the compact result. That context
isolation is the whole point: the planner's window stays small and its
tool-selection stays accurate because it only ever chooses among the 5 core tools.

Degradation (Invariant 6): if the local model is unavailable or the loop errors,
fall back to running the domain's primary specialist deterministically.
"""
from __future__ import annotations

import re
from typing import Optional

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.runnables.config import RunnableConfig

from agent.tools._shared import resolve_manifest_file, session_files
from agent.tools.specialists import SPECIALIST_DOMAINS

MAX_SUBAGENT_CALLS = 3


# ── Domain routing ───────────────────────────────────────────
_DOMAIN_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("email",     ("email", "eml", "phish", "sender", "spf", "dkim", "header", "spoof")),
    ("network",   ("pcap", "packet", "network capture", "traffic", "conversation", "port")),
    ("malware",   ("malware", "virus", "binary", "executable", "macro", "entropy", "yara", "payload")),
    ("financial", ("transaction", "bank", "upi", "money", "amount", "transfer", "fraud", "account", "csv")),
    ("logs",      ("log", "syslog", "apache", "event", "auth.log", "timeline")),
    ("document",  ("pdf", "resume", "document", "report file")),
    ("attribution", ("geoip", "geo", "locate", "attribute", "ip address", "watchlist", "repeat offender")),
    ("scoring",   ("risk score", "severity", "law", "legal", "section", "ipc", "it act", "bns", "penalty")),
    ("report",    ("generate report", "pdf report", "docx", "export report", "make a report")),
]

_EXT_DOMAIN = {
    ".eml": "email", ".pcap": "network", ".pcapng": "network",
    ".exe": "malware", ".dll": "malware", ".doc": "malware", ".docx": "document",
    ".csv": "financial", ".pdf": "document",
    ".log": "logs", ".txt": "logs", ".json": "logs",
}


def route_domain(task: str, file_id: Optional[str], config: RunnableConfig) -> str:
    """Pick the specialist domain from the task text, then the file extension."""
    t = (task or "").lower()
    scores: dict[str, int] = {}
    for domain, kws in _DOMAIN_KEYWORDS:
        hits = sum(1 for kw in kws if kw in t)
        if hits:
            scores[domain] = hits
    if scores:
        return max(scores, key=scores.get)

    # Fall back to the referenced file's type.
    if file_id:
        p = resolve_manifest_file(file_id, config)
        if p and p.suffix.lower() in _EXT_DOMAIN:
            return _EXT_DOMAIN[p.suffix.lower()]
    # Last resort: infer from the single uploaded file, else attribution.
    files = session_files(config)
    if len(files) == 1:
        ext = "." + str(files[0].get("name", "")).rsplit(".", 1)[-1].lower()
        if ext in _EXT_DOMAIN:
            return _EXT_DOMAIN[ext]
    return "attribution"


def _first_file_of_domain(domain: str, config: RunnableConfig) -> Optional[str]:
    exts = [e for e, d in _EXT_DOMAIN.items() if d == domain]
    for f in session_files(config):
        name = str(f.get("name", ""))
        if any(name.lower().endswith(e) for e in exts):
            return name
    files = session_files(config)
    return str(files[0].get("name")) if files else None


def _deterministic_fallback(domain: str, task: str, file_id: Optional[str], config: RunnableConfig) -> str:
    """Run the domain's primary tool directly — used when the sub-LLM is unavailable."""
    tools = SPECIALIST_DOMAINS.get(domain, [])
    if not tools:
        return f"No specialist available for domain '{domain}'."
    primary = tools[0]
    schema_fields = set(getattr(primary, "args", {}) or {})
    try:
        if "file_name" in schema_fields:
            fname = file_id or _first_file_of_domain(domain, config)
            if not fname:
                return f"[{domain}] needs a file but none is available in this session."
            return str(primary.invoke({"file_name": fname}, config))
        if "ip" in schema_fields:
            m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", task or "")
            return str(primary.invoke({"ip": m.group(0)}, config)) if m else "[attribution] no IP in task."
        if "ioc_value" in schema_fields:
            return str(primary.invoke({"ioc_value": task.strip()}, config))
        return f"[{domain}] specialist '{primary.name}' needs structured input the dispatcher can't infer."
    except Exception as e:  # noqa: BLE001
        return f"[{domain}] specialist error: {e}"


_SUB_SYSTEM = (
    "You are a focused forensic specialist. You have a SMALL set of tools for exactly one "
    "domain. Use them to complete the task, then reply with a concise factual summary "
    "(3-6 lines) of what you found. Do not speculate beyond the tool outputs. "
    "If a tool needs a file name, use the one named in the task."
)


def run_dispatch(task: str, file_id: Optional[str], config: RunnableConfig, model_name: str = "qwen2.5") -> str:
    """Execute a specialist domain in an isolated bounded loop; return a compact result."""
    domain = route_domain(task, file_id, config)
    tools = SPECIALIST_DOMAINS.get(domain, [])
    if not tools:
        return f"No specialist domain matched '{task[:60]}'."

    try:
        from llm.ollama_client import get_llm, is_ollama_alive
        if not is_ollama_alive():
            return f"[domain: {domain}]\n" + _deterministic_fallback(domain, task, file_id, config)

        by_name = {t.name: t for t in tools}
        llm = get_llm(streaming=False, model_name=model_name).bind_tools(tools)
        file_hint = f" The relevant file is '{file_id}'." if file_id else ""
        messages = [
            SystemMessage(content=_SUB_SYSTEM),
            HumanMessage(content=f"Domain: {domain}. Task: {task}.{file_hint}"),
        ]

        calls_made = 0
        for _ in range(MAX_SUBAGENT_CALLS + 1):
            resp: AIMessage = llm.invoke(messages, config)
            messages.append(resp)
            tool_calls = getattr(resp, "tool_calls", None) or []
            if not tool_calls or calls_made >= MAX_SUBAGENT_CALLS:
                text = resp.content if isinstance(resp.content, str) else ""
                if text.strip():
                    return f"[domain: {domain}]\n{text.strip()}"
                break
            for tc in tool_calls:
                calls_made += 1
                tool = by_name.get(tc["name"])
                if tool is None:
                    out = f"Tool {tc['name']} not in this specialist's toolset."
                else:
                    try:
                        out = str(tool.invoke(tc.get("args", {}), config))
                    except Exception as e:  # noqa: BLE001
                        out = f"tool error: {e}"
                messages.append(ToolMessage(content=out[:6000], tool_call_id=tc.get("id", "")))

        # No usable narrative from the sub-LLM — return the raw specialist result.
        return f"[domain: {domain}]\n" + _deterministic_fallback(domain, task, file_id, config)
    except Exception as e:  # noqa: BLE001
        return f"[domain: {domain}] dispatch failed ({e}); " + _deterministic_fallback(domain, task, file_id, config)
