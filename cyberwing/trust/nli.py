"""Entailment judge for Rubric 3 (WP8) — offline, dependency-free.

Interface: a judge is `Callable[[premise, hypothesis], (Verdict, score)]`.

Default implementation is a **local-LLM judge** (Ollama, already required by the
platform). Rule #7 amendment: the spec named a ~110M HuggingFace NLI model (HHEM),
but that pulls in torch/transformers (~2GB) and a first-use download that violates
the offline test guard. The LLM judge keeps the platform at zero new dependencies and
100% offline. The signature is identical, so a vendored HHEM can drop in later.

The judge answers ONE question: does the PREMISE (evidence span) entail the CLAIM?
It must not use outside knowledge — only what the span literally supports.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Tuple

Judge = Callable[[str, str], Tuple[str, float]]

_SYSTEM = (
    "You are a strict factual-entailment checker for a forensic tool. You are given a "
    "PREMISE (a verbatim span of evidence) and a CLAIM. Decide ONLY whether the premise "
    "logically supports the claim, using NOTHING but the premise text — no outside "
    "knowledge, no assumptions about roles or intent.\n"
    "- SUPPORTED: the premise states or directly implies the claim.\n"
    "- CONTRADICTED: the premise states the opposite of the claim.\n"
    "- UNSUPPORTED: the premise neither supports nor contradicts it (e.g. the value "
    "appears but the asserted ROLE/RELATION/QUANTITY is not in the premise).\n"
    'Reply with ONLY a JSON object: {"verdict": "SUPPORTED|UNSUPPORTED|CONTRADICTED", '
    '"score": <0.0-1.0 confidence that the claim is supported>}.'
)

_EXAMPLES = (
    'Example — PREMISE: "12:04 DNS query for 185.220.101.5 from workstation-7"  '
    'CLAIM: "185.220.101.5 is the command-and-control server."  '
    '-> {"verdict":"UNSUPPORTED","score":0.1}  (a DNS query does not make it C2).\n'
    'Example — PREMISE: "txn A2 ₹40,000 to acct 555 FAILED"  '
    'CLAIM: "₹4,20,000 was transferred across 12 transactions."  '
    '-> {"verdict":"UNSUPPORTED","score":0.05}.\n'
    'Example — PREMISE: "Return-Path: <ceo@company-desk.info>; no DKIM signature"  '
    'CLAIM: "The email lacks a DKIM signature."  -> {"verdict":"SUPPORTED","score":0.95}.'
)


def _parse(raw: str) -> Tuple[str, float]:
    m = re.search(r"\{.*\}", raw, re.DOTALL)
    if m:
        try:
            obj = json.loads(m.group(0))
            v = str(obj.get("verdict", "UNSUPPORTED")).upper()
            if v not in ("SUPPORTED", "UNSUPPORTED", "CONTRADICTED"):
                v = "UNSUPPORTED"
            s = float(obj.get("score", 0.0))
            return v, max(0.0, min(1.0, s))
        except Exception:  # noqa: BLE001
            pass
    up = raw.upper()
    if "SUPPORTED" in up and "UNSUPPORTED" not in up:
        return "SUPPORTED", 0.8
    if "CONTRADICTED" in up:
        return "CONTRADICTED", 0.0
    return "UNSUPPORTED", 0.2


def llm_judge(model_name: str = "qwen2.5") -> Judge:
    """Return an entailment judge backed by the local Ollama model."""
    from langchain_core.messages import HumanMessage, SystemMessage

    from llm.ollama_client import get_llm

    llm = get_llm(streaming=False, model_name=model_name,
                  extra_options={"temperature": 0.0, "num_predict": 80, "num_ctx": 4096})

    def judge(premise: str, hypothesis: str) -> Tuple[str, float]:
        msgs = [
            SystemMessage(content=_SYSTEM + "\n" + _EXAMPLES),
            HumanMessage(content=f"PREMISE:\n{premise[:2000]}\n\nCLAIM:\n{hypothesis}\n\nJSON verdict:"),
        ]
        resp = llm.invoke(msgs)
        return _parse(str(resp.content))

    return judge


def default_judge() -> Judge | None:
    """The judge to use if the local model is available, else None (Rubric 3 degrades)."""
    try:
        from llm.ollama_client import is_ollama_alive
        if not is_ollama_alive():
            return None
        return llm_judge()
    except Exception:  # noqa: BLE001
        return None
