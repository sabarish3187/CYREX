from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
import re
import traceback
import uuid
from typing import Any, AsyncGenerator, Dict, Generator, List, Optional, cast

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage  # type: ignore

from agent.fast_pipeline import (
    build_final_prompt,
    draft_final_response,
    extract_requested_sections,
    run_fast_pipeline,
    run_fast_pipeline_async,
    stream_final_response,
)
from agent.prompts import CYBERWING_PERSONA, QUICK_AGENT_SYSTEM_PROMPT
from llm.ollama_client import (
    achat,
    amicro_chat,
    chat,
    get_llm,
    is_ollama_alive,
    micro_chat,
    stream_chat,
)
from tools.report_generator import generate_report

# Tool labels for the Live Dashboard live in agent/graph_runner.py (TOOL_LABELS)

# System prompt fragment that tells the LLM exactly when and how to use tools
_TOOL_GUIDANCE = """
AVAILABLE TOOLS — use these actively to show your work and produce richer results:
- parse_logs      → re-parse a specific log file for deeper event extraction
- extract_iocs    → extract fresh IOCs from a text block or new evidence
- analyze_pcap    → analyze network capture file for conversations and anomalies
- read_pdf        → extract and analyze content from an uploaded PDF
- read_csv        → read and analyze data from an uploaded CSV file
- build_timeline  → build a detailed chronological attack timeline from events
- score_risk      → recalculate risk score with updated or refined findings
- match_laws      → match findings to applicable cyber laws and compliance standards
- geo_ip <ip>     → ALWAYS call this for every external IP found — do not skip
- search_evidence → search indexed evidence for specific queries or follow-up details
- generate_report → call when user explicitly asks for a PDF/DOCX report

TOOL USAGE RULES:
1. Always call geo_ip for each external IP in the findings — attribution is critical.
2. Always call build_timeline when asked about attack sequence or chronology.
3. Always call search_evidence for follow-up questions about specific evidence details.
4. Even if the pipeline brief has partial data, use tools to enrich and verify.
5. Show your reasoning — call tools, then synthesize the results in your answer.
"""


def _normalize_analysis_style(value: str) -> str:
    style = str(value or "quick").strip().lower()
    if style in {"deep", "deep-analysis", "deep_analysis"}:
        return "deep-analysis"
    return "quick"


def _chunk_text(text: str, size: int = 260) -> Generator[str, None, None]:
    full_text = cast(str, text)
    for i in range(0, len(full_text), size):
        yield cast(Any, full_text)[i : i + size]


def _require_evidence_citations(answer: str, retrieved_context: str) -> str:
    """Reject uncited document-chat prose rather than presenting a guess as fact."""
    text = str(answer or "").strip()
    citations = sorted(set(re.findall(r"\[S\d+\]", text)))
    if citations:
        return text
    available = ", ".join(sorted(set(re.findall(r"\[S\d+\]", retrieved_context))))
    return (
        "I could not produce a citation-grounded answer from the retrieved document evidence. "
        "Please ask a more specific question about a project, skill, employer, or date."
        + (f" Available local sources: {available}." if available else "")
    )


def _enforce_list_output_format(text: str) -> str:
    """
    Normalize model output for structured REPORT SECTIONS only.
    Removes markdown table markers but preserves prose, bold, and headings.
    Only call this for sectionwise report builder — NOT for conversational chat.
    """
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    if not raw.strip():
        return raw

    normalized_lines: list[str] = []
    for line in raw.split("\n"):
        ln = line.strip()
        if not ln:
            normalized_lines.append("")
            continue

        # Drop markdown table separators.
        if re.fullmatch(r"[\|\-\:\s]+", ln):
            continue

        # Avoid table pipes.
        ln = re.sub(r"\s*\|\s*", " - ", ln)

        normalized_lines.append(ln)

    return "\n".join(normalized_lines).strip()


def _apply_pipeline_to_session(session_context: dict, pipeline_result: dict):
    session_context["all_iocs"] = pipeline_result.get("iocs", {}).get("iocs", [])
    session_context["risk_score"] = pipeline_result.get("risk", {})
    session_context["timeline"] = pipeline_result.get("timeline", {})
    session_context["legal_refs"] = pipeline_result.get("laws", {})


def _build_report_payload(case_prefix: str, uploaded_files: list[dict], final_text: str, pipeline_result: dict, session_context: dict):
    case_id = f"{case_prefix}-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}"
    return {
        "case_id": case_id,
        "summary": final_text,
        "files_analyzed": [f.get("name") for f in uploaded_files],
        "iocs": pipeline_result.get("iocs", {}).get("iocs", []),
        "risk_score": pipeline_result.get("risk", {}),
        "timeline": pipeline_result.get("timeline", {}),
        "legal_refs": pipeline_result.get("laws", {}),
        "parsed_files": pipeline_result.get("parsed_files", []),
        "session_context": session_context,
    }


def _recent_chat_context(session_context: dict, max_items: int = 10) -> str:
    history = cast(List[Dict[str, Any]], session_context.get("chat_history", []))
    if not history:
        return ""

    lines = []
    hist_list = cast(List[Dict[str, Any]], history)
    for item in cast(Any, hist_list)[-max_items:]:
        role = str(item.get("role", "user")).lower()
        role_label = "User" if role == "user" else "Assistant"
        content_val = item.get("content", "")
        content = str(content_val)
        clean_content = " ".join(content.split())
        if clean_content:
            clean_str = cast(str, clean_content)
            lines.append(f"{role_label}: {cast(Any, clean_str)[:2000]}")
    return "\n".join(cast(List[str], lines))


def _build_pentest_sections(user_message: str) -> list[dict]:
    requested = extract_requested_sections(user_message)
    if requested:
        return requested
    return [
        {"title": "Executive Summary", "words": 300},
        {"title": "Findings", "words": 500},
        {"title": "Impact", "words": 300},
        {"title": "Remediation", "words": 400},
    ]


def _section_state(session_context: dict) -> dict:
    state = session_context.setdefault("sectionwise", {})
    if not isinstance(state, dict):
        state = {}
        session_context["sectionwise"] = state
    state.setdefault("sections", [])
    state.setdefault("default_words", 120)
    return state


def _should_generate_report(user_message: str) -> bool:
    """Returns True if the user explicitly requested a report/document generation."""
    msg = (user_message or "").lower()
    report_keywords = ["report", "doc", "pdf", "docx", "document", "generate", "create"]
    return any(k in msg for k in report_keywords)


def _smart_context_scope(user_message: str, session_context: dict) -> str:
    """
    Decides whether to use all history or just recent context
    based on the user's phrasing.
    """
    msg = (user_message or "").lower()
    history = session_context.get("history", [])

    # If asking for "all previous", "whole context", build a full summary
    if any(k in msg for k in ["all previous", "whole", "entire", "everything", "all response"]):
        full_text = []
        for h in history:
            if h.get("role") in ["assistant", "agent"] and h.get("content"):
                full_text.append(h["content"])
        return "\n\n".join(full_text)

    # Otherwise, default to just the last response (to save tokens)
    return session_context.get("previous_findings", "")


def _extract_section_requests(user_message: str, default_words: int = 120):
    requested = extract_requested_sections(user_message)
    if requested:
        return requested

    lines = [ln.strip() for ln in str(user_message or "").splitlines() if ln.strip()]
    if not lines:
        return []
    first_line = cast(str, lines[0])
    return [{"title": cast(Any, first_line)[:80], "words": int(default_words)}]


def _compiled_sections_text(section_entries: list[dict]) -> str:
    blocks = []
    for entry in section_entries:
        title_raw = entry.get("title", "Section")
        title = str(title_raw).strip() or "Section"
        body_raw = entry.get("content", "")
        body = str(body_raw).strip()
        blocks.append(f"§{title}§\n{body}".strip())
    return "\n\n".join(cast(List[str], [b for b in blocks if b])).strip()


def _normalize_micro_line(text: str, fallback: str) -> str:
    clean = " ".join(str(text or "").replace("\n", " ").split()).strip()
    if not clean:
        clean = fallback

    # Keep a single sentence-like line.
    clean_str = cast(str, clean)
    clean = re.split(r"(?<=[.!?])\s+", clean_str)[0].strip() if clean_str else fallback
    words = clean.split()
    words_list = cast(List[str], words)

    if len(words_list) < 10:
        return fallback
    if len(words_list) > 20:
        return " ".join(cast(Any, words_list)[:20]).rstrip(",;:-") + "."
    return clean


async def _micro_step_line(task: str, fallback: str, mode: str, user_message: str) -> str:
    try:
        from llm.ollama_client import amicro_chat  # type: ignore
        user_prompt = cast(str, user_message)
        text = await amicro_chat(
            user_message=(
                f"Mode: {mode}. Task: {task}. "
                f"User prompt: {cast(Any, user_prompt)[:220]}"
            )
        )
        return _normalize_micro_line(text, fallback)
    except Exception:
        return fallback


async def _step_line(task: str, fallback: str, mode: str, user_message: str, analysis_style: str) -> str:
    if _normalize_analysis_style(analysis_style) == "quick":
        return fallback
    return await _micro_step_line(task=task, fallback=fallback, mode=mode, user_message=user_message)


async def _run_mode(
    mode: str,
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    with_report: bool,
    case_prefix: str,
    live_stream: bool = False,
    analysis_style: str = "quick",
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    analysis_style = _normalize_analysis_style(analysis_style)
    step: int = 1
    content_think = await _step_line(
        task="Announce investigation start and readiness to process uploaded evidence.",
        fallback=(
            f"Mode {mode.upper()} active with {analysis_style} analysis; "
            "starting deterministic evidence parsing workflow."
        ),
        mode=mode,
        user_message=user_message,
        analysis_style=analysis_style,
    )
    yield {
        "type": "think",
        "content": cast(str, content_think),
        "step": step,
    }
    step += 1

    # 1) Parallel parse + deterministic correlation
    content_act = await _step_line(
        task="State that files are being parsed, normalized, and correlated.",
        fallback="Parsing and normalizing uploaded evidence now, then correlating indicators, events, and risk context.",
        mode=mode,
        user_message=user_message,
        analysis_style=analysis_style,
    )
    yield {
        "type": "act",
        "content": content_act,
        "step": int(step),
    }
    step += 1

    print("[DEBUG] Starting run_fast_pipeline_async...")
    pipeline_result = await run_fast_pipeline_async(uploaded_files, session_context)
    print(f"[DEBUG] run_fast_pipeline_async finished. Metrics: {pipeline_result.get('metrics')}")

    _apply_pipeline_to_session(session_context, pipeline_result)

    metrics = pipeline_result.get("metrics", {})
    tl = pipeline_result.get("timeline", {})
    timeline_events = tl.get("events", []) or []

    # Emit timeline SSE event so Live Dashboard shows storytelling visualization
    if timeline_events:
        yield {
            "type": "timeline",
            "content": json.dumps({
                "events": cast(Any, timeline_events)[:100],
                "key_events": cast(Any, tl.get("key_events", []))[:20],
                "attack_phases_detected": tl.get("attack_phases_detected", []),
                "kill_chain_summary": tl.get("kill_chain_summary", ""),
                "phase_distribution": tl.get("phase_distribution", {}),
                "time_range": tl.get("time_range", {}),
            }, default=str),
            "step": int(step),
        }
        step += 1

    # Build per-file summary for Live Dashboard file switcher
    per_file_summary = []
    for idx, pf in enumerate(pipeline_result.get("parsed_files", [])):
        pf_parsed = pf.get("parsed") or {}
        pf_phases: list = []
        if isinstance(pf_parsed, dict):
            pf_phases = pf_parsed.get("attack_phases_detected") or []
        per_file_summary.append({
            "file_index": idx,
            "file_name": pf.get("name", f"file_{idx}"),
            "file_type": pf.get("type", "unknown"),
            "event_count": len(pf.get("events", [])),
            "attack_phases": pf_phases[:6],
        })

    # Emit a single structured observe for LiveDashboard metrics (kept for sidebar parsing)
    yield {
        "type": "observe",
        "content": json.dumps(
            {
                "files": metrics.get("files", 0),
                "total_events": metrics.get("events", 0),
                "total": metrics.get("iocs", 0),
                "score": metrics.get("risk_score", 0),
                "severity": metrics.get("risk_severity", "LOW"),
                "attack_phases_detected": tl.get("attack_phases_detected", []),
                "applicable_laws": pipeline_result.get("laws", {}).get("applicable_laws", []),
                "key_events": cast(Any, tl.get("key_events", []))[0:25],
                "kill_chain_summary": tl.get("kill_chain_summary", ""),
                "phase_distribution": tl.get("phase_distribution", {}),
                "time_range": tl.get("time_range", {}),
                "per_file_summary": per_file_summary,
                "confirmed_iocs": len([i for i in pipeline_result.get("iocs", {}).get("iocs", []) if i.get("confidence") == "CONFIRMED"]),
            },
            default=str,
        ),
        "step": int(step),
    }
    step += 1

    # ── Per-tool human-readable act/observe steps for the thoughts panel ──────
    import asyncio as _aio_tools

    from tools.geo_ip import get_geo_info as _geo

    # 1) Log Parser — one entry per parsed file
    for pf in pipeline_result.get("parsed_files", []):
        fname = pf.get("name", "file")
        nevents = len(pf.get("events", []))
        ftype = pf.get("type", "log")
        yield {"type": "act",     "content": f"Log Parser → {fname}", "step": int(step)}; step += 1
        yield {"type": "observe", "content": f"Extracted {nevents} security events  [{ftype.upper()}]", "step": int(step)}; step += 1

    # 2) IOC Extractor
    ioc_data  = pipeline_result.get("iocs", {})
    ioc_list  = ioc_data.get("iocs", []) if isinstance(ioc_data, dict) else []
    if ioc_list:
        ips     = [i["value"] for i in ioc_list if i.get("type") in ("ip", "ip_address")]
        hashes  = [i["value"] for i in ioc_list if i.get("type") in ("md5", "sha256", "sha1")]
        urls    = [i["value"] for i in ioc_list if i.get("type") == "url"]
        domains = [i["value"] for i in ioc_list if i.get("type") == "domain"]
        parts   = []
        if ips:     parts.append(f"{len(ips)} IPs")
        if hashes:  parts.append(f"{len(hashes)} hashes")
        if urls:    parts.append(f"{len(urls)} URLs")
        if domains: parts.append(f"{len(domains)} domains")
        yield {"type": "act",     "content": "IOC Extractor → scanning all evidence", "step": int(step)}; step += 1
        yield {"type": "observe", "content": f"Found {len(ioc_list)} IOCs — {', '.join(parts)}", "step": int(step)}; step += 1

        # 3) GeoIP — top 5 external IPs
        for ip in ips[:5]:
            try:
                geo = await _aio_tools.to_thread(_geo, ip)
                country = geo.get("country", "Unknown")
                isp     = geo.get("isp_info", "Unknown Provider")
                risk    = geo.get("risk", "")
                threat  = geo.get("threat_intel", "")
                obs = f"{ip} → {country} | {isp}"
                if threat:
                    obs += f"  ⚠ {threat[:80]}"
                elif risk:
                    obs += f"  [{risk}]"
                yield {"type": "act",     "content": f"GeoIP → {ip}", "step": int(step)}; step += 1
                yield {"type": "observe", "content": obs, "step": int(step)}; step += 1
            except Exception:
                pass

    # 4) Timeline Builder
    phases = tl.get("attack_phases_detected", [])
    if phases:
        kill_chain = tl.get("kill_chain_summary", "")
        yield {"type": "act",     "content": "Timeline Builder → reconstructing attack chain", "step": int(step)}; step += 1
        phase_str = " → ".join(phases[:7]) + ("..." if len(phases) > 7 else "")
        obs = f"{len(phases)} phases detected: {phase_str}"
        if kill_chain:
            obs += f"  |  {kill_chain[:100]}"
        yield {"type": "observe", "content": obs, "step": int(step)}; step += 1

    # 5) Risk Scorer
    risk_data = pipeline_result.get("risk", {})
    if risk_data:
        score = risk_data.get("score", 0)
        sev   = risk_data.get("severity", "UNKNOWN")
        breakdown = risk_data.get("breakdown", [])
        yield {"type": "act",     "content": "Risk Scorer → evaluating threat severity", "step": int(step)}; step += 1
        bd_str = "  |  " + breakdown[0] if breakdown else ""
        yield {"type": "observe", "content": f"Risk Score: {score}/100 — {sev}{bd_str}", "step": int(step)}; step += 1

    # 6) Law Matcher
    laws_data  = pipeline_result.get("laws", {})
    applicable = laws_data.get("applicable_laws", []) if isinstance(laws_data, dict) else []
    if applicable:
        law_titles = [l.get("title", "") for l in applicable[:3] if l.get("title")]
        yield {"type": "act",     "content": "Law Matcher → checking legal exposure", "step": int(step)}; step += 1
        yield {"type": "observe", "content": f"{len(applicable)} applicable laws — {', '.join(law_titles)}", "step": int(step)}; step += 1

    # 2) Single local LLM drafting pass
    content_draft = await _step_line(
        task="State that qwen2.5 is drafting response tailored to user format and findings.",
        fallback="Using local qwen2.5 to draft a prompt-aligned answer from validated investigation findings.",
        mode=mode,
        user_message=user_message,
        analysis_style=analysis_style,
    )
    yield {
        "type": "act",
        "content": content_draft,
        "step": int(step),
    }
    step += 1

    print(f"[DEBUG] _run_mode entered for {mode}")
    conversation_context = _recent_chat_context(session_context)

    # Smart context window — use all history, last N messages, or current session
    # based on what the user is asking for
    prior_findings = _smart_context_scope(user_message, session_context)

    # Build evidence-rich prompt using build_final_prompt so the LLM sees all pipeline data
    built_sys, built_prompt, _ = build_final_prompt(
        user_message=user_message,
        mode=mode,
        pipeline_result=pipeline_result,
        previous_findings=prior_findings,
        conversation_context=conversation_context,
    )

    # System Instruction — augment with mode-specific guidance
    sys_msg = built_sys + " "
    if mode == "pentest":
        sections = _build_pentest_sections(user_message)
        section_titles = [s.get("title") for s in sections]
        sys_msg += f"Write a pentest report covering: {', '.join([str(t) for t in section_titles if t is not None])}. "
    elif mode == "sectionwise":
        sys_msg += "Output the response in the sections requested by the user. "
    sys_msg += _TOOL_GUIDANCE + (
        "\nCRITICAL: Answer the user's explicit question FIRST. "
        "Do NOT output internal context markers like [DETERMINISTIC FINDINGS]."
    )

    messages = []
    messages.append(SystemMessage(content=sys_msg))
    messages.append(HumanMessage(content=built_prompt))

    final_text = ""
    print(f"[DEBUG] Initializing LLM for {mode}...")

    if not is_ollama_alive():
        # Ollama offline — use deterministic fallback from pipeline
        from agent.fast_pipeline import _build_fallback_chat_response  # type: ignore
        final_text = _build_fallback_chat_response(user_message, mode, pipeline_result)
        yield {"type": "stream_chunk", "content": final_text, "step": int(step)}
        step += 1
    else:
        # Run the shared investigation graph (plan → tools → verify) and
        # forward its UI events. Streaming tokens, tool steps, plan lines and
        # the grounding verdict all come through stream_graph.
        try:
            from agent.graph_runner import stream_graph
            evidence_corpus = "\n".join(
                str(pf.get("text_blob", "") or "")[:60000]
                for pf in pipeline_result.get("parsed_files", []) or []
            )
            async for ev in stream_graph(
                messages,
                session_context=session_context,
                uploaded_files=uploaded_files,
                mode=mode,
                model_name=model_name,
                pipeline_result=pipeline_result,   # pre-injected → pipeline node skipped
                evidence_corpus=evidence_corpus,
                start_step=int(step),
            ):
                if ev.get("type") == "graph_final":
                    final_text = str(ev.get("content", ""))
                    step = int(ev.get("step", step))
                else:
                    yield ev
                    step = int(ev.get("step", step)) + 1
        except Exception as graph_err:
            print(f"[GRAPH_ERROR] LangGraph failed: {graph_err}")
            import traceback; traceback.print_exc()

        # ── Fallback: only runs if graph produced truly no text ─────────
        # (e.g. first turn with only tool calls and no final answer yet)
        if not final_text:
            try:
                from agent.fast_pipeline import astream_final_response  # type: ignore
                conv_ctx = _recent_chat_context(session_context)
                async for token in astream_final_response(
                    user_message=user_message,
                    mode=mode,
                    pipeline_result=pipeline_result,
                    previous_findings=session_context.get("previous_findings", ""),
                    conversation_context=conv_ctx,
                    model_name=model_name,
                ):
                    if token:
                        final_text = cast(str, final_text) + cast(str, token)
                        yield {"type": "stream_chunk", "content": token, "step": int(step)}
                        step += 1
            except Exception as _llm_err:
                print(f"[LLM_ERROR] Streaming fallback failed: {_llm_err}")
                if not final_text:
                    yield {"type": "error", "content": "The AI model failed to respond. Check Ollama is running.", "step": int(step)}
                    step += 1

    final_text = _enforce_list_output_format(final_text)

    # --- Clean up any potential JSON tool call leakage ---
    if isinstance(final_text, str) and final_text.strip().startswith("{"):
        # Remove common JSON tool call patterns that models sometimes output as text if they fail to call tools natively
        final_text = re.sub(r'\{[ \n]*"name":[ \n]*"[^"]*",?[ \n]*"parameters":[ \n]*\{.*?\}[ \n]*\}', '', final_text, flags=re.DOTALL).strip()

    # --- Extract styling config if agent added it ---
    style_match = re.search(r"\[STYLE_CONFIG\](.*?)\[/STYLE_CONFIG\]", final_text, re.DOTALL)
    if style_match:
        try:
            # Try finding a raw JSON block if embedded
            inner = style_match.group(1).strip()
            json_block = re.search(r'```json\s*(.*?)\s*```', inner, re.DOTALL)
            if json_block:
                inner = json_block.group(1).strip()
                
            parsed_style = json.loads(inner)
            session_context["styling"] = parsed_style
            print(f"[DEBUG] Intercepted styling config: {parsed_style}")
        except Exception as err:
            print(f"[WARNING] Failed to parse styling config: {err}")
        # Strip it from the final user response
        final_text = re.sub(r"\[STYLE_CONFIG\].*?\[/STYLE_CONFIG\]", "", final_text, flags=re.DOTALL).strip()

    # 3) Report generation (if enabled and files exist)
    if with_report and uploaded_files:
        content_report = await _step_line(
            task="State report generation for PDF and DOCX outputs.",
            fallback="Generating aligned PDF and DOCX reports from finalized evidence-backed analysis output.",
            mode=mode,
            user_message=user_message,
            analysis_style=analysis_style,
        )
        yield {
            "type": "act",
            "content": content_report,
            "step": int(step),
        }
        step += 1
        try:
            import asyncio as _aio
            processed_files = [{"name": f.get("name")} for f in uploaded_files]
            processed_list = cast(List[Dict[str, Any]], processed_files)
            report_payload = _build_report_payload(case_prefix, processed_list, final_text, pipeline_result, session_context)
            report = await _aio.to_thread(generate_report, report_payload)
            session_context["report_paths"] = report
            yield {"type": "report", "content": json.dumps(report), "step": int(step)}
            step += 1
        except Exception as err:
            yield {"type": "error", "content": f"Report error: {err}", "step": int(step)}
            step += 1

    session_context["previous_findings"] = final_text
    yield {"type": "final", "content": final_text, "step": step}
    step += 1
    content_done = await _step_line(
        task="Confirm analysis completion and readiness for follow-up questions.",
        fallback="Analysis complete; results are ready and I can answer precise follow-up questions next.",
        mode=mode,
        user_message=user_message,
        analysis_style=analysis_style,
    )
    yield {
        "type": "observe",
        "content": content_done,
        "step": step,
    }


async def run_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    live_stream: bool = False,
    analysis_style: str = "quick",
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    """
    Fast investigate mode — completely rewritten.
    Architecture:
      1. Parallel deterministic pipeline (parse + IOC + timeline + risk + laws) — no LLM
      2. Stream live act/observe events as results arrive
      3. RAG search using attack context — no LLM
      4. Single direct llm.astream() call with compact prompt
    Target: < 10 seconds.
    """
    from agent.fast_pipeline import _build_fallback_chat_response, _knowledge_search  # type: ignore
    from tools.geo_ip import get_geo_info as _geo

    step = 1

    # ── 1. Announce ──────────────────────────────────────────────
    yield {"type": "think", "content": "Scanning evidence files...", "step": step}
    step += 1
    yield {"type": "act", "content": "Running parallel evidence pipeline...", "step": step}
    step += 1

    # ── 2. Run deterministic pipeline (parallel, cached) ─────────
    pipeline_result = await run_fast_pipeline_async(uploaded_files, session_context, user_message)
    _apply_pipeline_to_session(session_context, pipeline_result)

    metrics      = pipeline_result.get("metrics", {})
    tl           = pipeline_result.get("timeline", {})
    risk_data    = pipeline_result.get("risk", {})
    ioc_data     = pipeline_result.get("iocs", {})
    laws_data    = pipeline_result.get("laws", {})
    parsed_files = pipeline_result.get("parsed_files", [])
    web_analyses = pipeline_result.get("web_analyses", [])
    ioc_list     = ioc_data.get("iocs", []) if isinstance(ioc_data, dict) else []
    phases       = tl.get("attack_phases_detected", [])
    applicable   = laws_data.get("applicable_laws", []) if isinstance(laws_data, dict) else []
    timeline_events = tl.get("events", [])

    # ── 3. Stream tool act/observe events for the UI ─────────────
    # File parsing results
    for pf in parsed_files:
        fname   = pf.get("name", "file")
        nevents = len(pf.get("events", []))
        ftype   = pf.get("type", "log")
        yield {"type": "act",     "content": f"Log Parser → {fname}", "step": step};           step += 1
        yield {"type": "observe", "content": f"Extracted {nevents} events [{ftype.upper()}]", "step": step}; step += 1

    # IOC extraction
    if ioc_list:
        ips     = [i["value"] for i in ioc_list if i.get("type") in ("ip", "ip_address", "ipv4")]
        hashes  = [i["value"] for i in ioc_list if i.get("type") in ("md5", "sha256", "sha1")]
        domains = [i["value"] for i in ioc_list if i.get("type") == "domain"]
        parts   = []
        if ips:     parts.append(f"{len(ips)} IPs")
        if hashes:  parts.append(f"{len(hashes)} hashes")
        if domains: parts.append(f"{len(domains)} domains")
        yield {"type": "act",     "content": "IOC Extractor → scanning all evidence", "step": step}; step += 1
        yield {"type": "observe", "content": f"Found {len(ioc_list)} IOCs — {', '.join(parts)}", "step": step}; step += 1

        # GeoIP — top 3 IPs, all concurrent (not sequential)
        if ips:
            geo_results = await asyncio.gather(
                *[asyncio.to_thread(_geo, ip) for ip in ips[:3]],
                return_exceptions=True,
            )
            for ip, geo in zip(ips[:3], geo_results):
                if isinstance(geo, Exception):
                    continue
                country = geo.get("country", "Unknown")
                isp     = geo.get("isp_info", "Unknown")
                threat  = geo.get("threat_intel", "")
                obs = f"{ip} → {country} | {isp}"
                if threat:
                    obs += f"  ⚠ {threat[:60]}"
                yield {"type": "act",     "content": f"GeoIP → {ip}", "step": step};  step += 1
                yield {"type": "observe", "content": obs, "step": step};               step += 1

    # Timeline / attack phases
    if phases:
        yield {"type": "act",     "content": "Timeline Builder → reconstructing attack chain", "step": step}; step += 1
        yield {"type": "observe", "content": f"{len(phases)} phases: {' → '.join(phases[:6])}", "step": step}; step += 1

    # Risk score
    if risk_data:
        score = risk_data.get("score", 0)
        sev   = risk_data.get("severity", "UNKNOWN")
        yield {"type": "act",     "content": "Risk Scorer → evaluating threat severity", "step": step}; step += 1
        yield {"type": "observe", "content": f"Risk Score: {score}/100 — {sev}", "step": step};          step += 1

    # Laws
    if applicable:
        titles = [l.get("title", "") for l in applicable[:3] if l.get("title")]
        yield {"type": "act",     "content": "Law Matcher → checking legal exposure", "step": step}; step += 1
        yield {"type": "observe", "content": f"{len(applicable)} laws — {', '.join(t[:35] for t in titles)}", "step": step}; step += 1

    # ── 4. Emit dashboard events ──────────────────────────────────
    if timeline_events:
        yield {
            "type": "timeline",
            "content": json.dumps({
                "events": timeline_events[:100],
                "key_events": tl.get("key_events", [])[:20],
                "attack_phases_detected": phases,
                "kill_chain_summary": tl.get("kill_chain_summary", ""),
                "phase_distribution": tl.get("phase_distribution", {}),
                "time_range": tl.get("time_range", {}),
            }, default=str),
            "step": step,
        }
        step += 1

    yield {
        "type": "observe",
        "content": json.dumps({
            "files": metrics.get("files", 0),
            "total_events": metrics.get("events", 0),
            "total": metrics.get("iocs", 0),
            "score": metrics.get("risk_score", 0),
            "severity": metrics.get("risk_severity", "LOW"),
            "attack_phases_detected": phases,
            "applicable_laws": applicable,
            "key_events": tl.get("key_events", [])[:25],
            "kill_chain_summary": tl.get("kill_chain_summary", ""),
            "phase_distribution": tl.get("phase_distribution", {}),
            "time_range": tl.get("time_range", {}),
        }, default=str),
        "step": step,
    }
    step += 1

    # ── 5. Build evidence brief — aggregate + real per-file content ──
    brief_lines: list[str] = []

    # Global summary
    brief_lines.append("=== CASE OVERVIEW ===")
    brief_lines.append(f"Risk: {risk_data.get('severity', 'UNKNOWN')} ({risk_data.get('score', 0)}/100)")
    brief_lines.append(f"Files: {len(parsed_files)} | Events: {metrics.get('events', 0)} | IOCs: {len(ioc_list)}")
    if phases:
        brief_lines.append(f"Attack chain: {' → '.join(phases[:8])}")
    tr = tl.get("time_range", {})
    if tr.get("start"):
        brief_lines.append(f"Timeline: {tr['start']} → {tr.get('end', 'ongoing')}")
    ext_ips     = [i["value"] for i in ioc_list if i.get("type") in ("ip", "ip_address", "ipv4")][:6]
    top_hashes  = [i["value"] for i in ioc_list if i.get("type") in ("md5", "sha256", "sha1")][:4]
    top_domains = [i["value"] for i in ioc_list if i.get("type") == "domain"][:4]
    if ext_ips:     brief_lines.append(f"IPs: {', '.join(ext_ips)}")
    if top_hashes:  brief_lines.append(f"Hashes: {', '.join(top_hashes)}")
    if top_domains: brief_lines.append(f"Domains: {', '.join(top_domains)}")
    if applicable:
        brief_lines.append(f"Laws: {', '.join(l.get('section', '') for l in applicable[:5] if l.get('section'))}")
    breakdown = risk_data.get("breakdown", [])
    if breakdown:
        brief_lines.append(f"Risk factors: {'; '.join(str(b) for b in breakdown[:4])}")

    # Per-file real content — this is what prevents hallucination
    # Budget: ~800 chars per file so 7 files = ~5600 chars (manageable)
    per_file_budget = max(400, 5000 // max(len(parsed_files), 1))
    brief_lines.append(f"\n=== PER-FILE CONTENT ({len(parsed_files)} files) ===")
    for idx, pf in enumerate(parsed_files, 1):
        fname   = pf.get("name", f"file_{idx}")
        ftype   = pf.get("type", "unknown").upper()
        events  = pf.get("events", [])
        blob    = str(pf.get("text_blob", "") or "").strip()
        parsed  = pf.get("parsed", {})

        brief_lines.append(f"\n--- File {idx}: {fname} [{ftype}] ---")
        brief_lines.append(f"Events extracted: {len(events)}")

        # Top 5 key events from this file
        key_events_this_file = []
        for ev in events[:5]:
            if isinstance(ev, dict):
                ts  = ev.get("timestamp", "")
                msg = str(ev.get("message", ev.get("raw", ev.get("description", "")))).strip()[:120]
                if msg:
                    key_events_this_file.append(f"  [{ts}] {msg}" if ts else f"  {msg}")
        if key_events_this_file:
            brief_lines.append("Key events:")
            brief_lines.extend(key_events_this_file)

        # IOCs found in this specific file
        file_iocs: list[str] = []
        blob_lower = blob.lower()
        for ioc in ioc_list:
            val = str(ioc.get("value", ""))
            if val and val.lower() in blob_lower:
                file_iocs.append(f"{ioc.get('type','?')}:{val}")
        if file_iocs:
            brief_lines.append(f"IOCs in this file: {', '.join(file_iocs[:8])}")

        # Web analysis for this file if present
        if isinstance(parsed, dict):
            wa = parsed.get("web_analysis")
            if wa and isinstance(wa, dict):
                atypes = wa.get("attack_types", [])
                if atypes:
                    brief_lines.append(f"Web attacks: {', '.join(atypes[:4])}")
                if wa.get("conclusion"):
                    brief_lines.append(f"Conclusion: {wa['conclusion'][:150]}")

        # Actual file content preview — the critical anti-hallucination piece
        if blob:
            preview = blob[:per_file_budget].replace("\r", "").strip()
            brief_lines.append(f"Content:\n{preview}")

    compact_brief = "\n".join(brief_lines)

    # ── 6. RAG search with attack context — no LLM ───────────────
    rag_context = ""
    try:
        wa_types = " ".join(web_analyses[0].get("attack_types", [])[:4]) if web_analyses else ""
        rag_query = f"{user_message} {' '.join(phases[:5])} {wa_types}"
        rag_hits = await asyncio.to_thread(_knowledge_search, rag_query, 4)
        if rag_hits:
            rag_context = "\n".join(f"- {r['text'][:300]}" for r in rag_hits)
    except Exception:
        pass

    # ── 7. Smart LangGraph agent loop (plan → tools → verify) ────
    if not is_ollama_alive():
        final_text = _build_fallback_chat_response(user_message, "investigate", pipeline_result)
        for chunk in _chunk_text(final_text):
            yield {"type": "stream_chunk", "content": chunk, "step": step}
            step += 1
        yield {"type": "final", "content": final_text, "step": step}
        return

    system_prompt = (
        CYBERWING_PERSONA
        + "\nYou are Cyrex in INVESTIGATE mode — an autonomous forensic agent for "
        "Tamil Nadu Cyber Wing. Work like a senior investigator:\n"
        "1. GROUND EVERYTHING — only reference files, IPs, hashes, and content that appear "
        "in the evidence brief or in tool results. Never invent data. If a detail is not in "
        "the evidence, say so explicitly.\n"
        "2. USE TOOLS when the brief is insufficient: read_evidence_file to check raw lines, "
        "search_evidence for semantic lookup, geo_ip for every notable external IP, "
        "threat_intel_lookup for suspicious phone numbers / UPI IDs / IPs (repeat offenders!), "
        "search_knowledge for MITRE / Indian law / fraud-pattern background, "
        "analyze_email for .eml files, scan_malware for suspicious binaries, "
        "generate_report only when the user asks for a report.\n"
        "3. VERIFY BEFORE CLAIMING — if you cite a specific value (amount, timestamp, account), "
        "prefer confirming it via read_evidence_file first.\n"
        "4. ANSWER THE QUESTION FIRST, directly, then supporting detail. Cite filenames when "
        "referring to evidence. Be precise and concise — no filler, no invented narrative.\n"
        "5. When done with tools, write the final answer as clean markdown."
    )
    prior = str(session_context.get("previous_findings", "") or "").strip()
    prior_block = f"Prior session findings:\n{prior[:2000]}\n\n" if prior else ""
    user_prompt = (
        f"Evidence brief:\n{compact_brief}\n\n"
        + (f"Relevant cybersecurity knowledge:\n{rag_context}\n\n" if rag_context else "")
        + prior_block
        + f"Investigator question: {user_message}"
    )

    # Make session evidence index the active one for the search_evidence tool
    try:
        from agent.vector_store import EnterpriseRAG as _RAG
        _RAG(str(session_context.get("id") or session_context.get("session_id") or "local"))
    except Exception:
        pass

    final_text = ""
    try:
        from agent.graph_runner import stream_graph
        graph_messages = [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)]
        evidence_corpus = compact_brief + "\n" + "\n".join(
            str(pf.get("text_blob", "") or "")[:60000] for pf in parsed_files
        )
        async for ev in stream_graph(
            graph_messages,
            session_context=session_context,
            uploaded_files=uploaded_files,
            mode="investigate",
            model_name=model_name,
            pipeline_result=pipeline_result,   # pre-injected → pipeline node skipped
            evidence_corpus=evidence_corpus,
            start_step=step,
        ):
            if ev.get("type") == "graph_final":
                final_text = str(ev.get("content", ""))
                step = int(ev.get("step", step))
            else:
                yield ev
                step = int(ev.get("step", step)) + 1
    except Exception as e:
        print(f"[INVESTIGATE] Graph agent failed: {e}")

    # Fallback: direct single-pass streaming if the graph produced nothing
    if not final_text.strip():
        try:
            llm = get_llm(streaming=True, model_name=model_name)
            messages = [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)]
            async for chunk in llm.astream(messages):
                if chunk.content:
                    token = str(chunk.content)
                    final_text += token
                    yield {"type": "stream_chunk", "content": token, "step": step}
                    step += 1
        except Exception as e:
            print(f"[INVESTIGATE] LLM streaming failed: {e}")
            if not final_text:
                final_text = _build_fallback_chat_response(user_message, "investigate", pipeline_result)

    final_text = final_text.strip()

    # Strip any [STYLE_CONFIG] tags the model may have leaked
    final_text = re.sub(r"\[STYLE_CONFIG\].*?\[/STYLE_CONFIG\]", "", final_text, flags=re.DOTALL).strip()

    session_context["previous_findings"] = final_text

    # Optional report generation
    if _should_generate_report(user_message) and uploaded_files:
        try:
            report_payload = _build_report_payload(
                "CW",
                [{"name": f.get("name")} for f in uploaded_files],
                final_text,
                pipeline_result,
                session_context,
            )
            report = await asyncio.to_thread(generate_report, report_payload)
            session_context["report_paths"] = report
            yield {"type": "report", "content": json.dumps(report), "step": step}
            step += 1
        except Exception as e:
            print(f"[INVESTIGATE] Report generation failed: {e}")

    yield {"type": "final", "content": final_text, "step": step}


async def run_pentest_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    live_stream: bool = False,
    analysis_style: str = "quick",
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    async for ev in _run_mode(
        "pentest",
        user_message,
        session_context,
        uploaded_files,
        with_report=True,
        case_prefix="PT",
        live_stream=live_stream,
        analysis_style=analysis_style,
        model_name=model_name,
    ):
        yield ev


async def run_ask_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    live_stream: bool = False,
    analysis_style: str = "quick",
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    # Ask mode with no files: direct lightweight LLM chat, no investigation pipeline.
    if not uploaded_files:
        step = 1
        yield {"type": "think", "content": "Answering directly in ask mode.", "step": step}
        step += 1

        if not is_ollama_alive():
            from agent.offline_responder import build_offline_answer
            final_text = build_offline_answer(
                user_message,
                str(session_context.get("previous_findings", "") or ""),
            )
            for partial in _chunk_text(final_text):
                yield {"type": "stream_chunk", "content": partial, "step": step}
                step += 1
            session_context["previous_findings"] = final_text
            yield {"type": "final", "content": final_text, "step": step}
            return

        system_prompt = CYBERWING_PERSONA + (
            "\nYou are in a live chat session with a cybersecurity investigator. "
            "You have full context of the investigation: uploaded evidence files, prior findings, and conversation history. "
            "Answer their question directly, naturally, and intelligently. "
            "No preamble. No filler. If asked a general question, answer from knowledge. "
            "If asked about the investigation, use the findings provided. "
            "Never invent IPs, hashes, domains, or evidence that is not in the data."
        )
        recent_context = _recent_chat_context(session_context)
        prior_findings = str(session_context.get("previous_findings", "") or "").strip()
        prior_block = (
            f"Investigation findings from this session:\n{cast(Any, prior_findings)[:8000]}\n\n"
            if prior_findings else ""
        )

        # RAG retrieval — pull relevant knowledge base context for the query
        rag_block = ""
        try:
            from agent.knowledge_seeder import search_knowledge
            rag_hits = await asyncio.to_thread(search_knowledge, user_message, 5)
            if rag_hits:
                rag_snippets = "\n".join(f"- {r['content'][:400]}" for r in rag_hits)
                rag_block = f"Relevant knowledge base context:\n{rag_snippets}\n\n"
        except Exception:
            pass

        ask_prompt = (
            f"{prior_block}"
            f"{rag_block}"
            f"Recent conversation:\n{cast(Any, recent_context)[:3000]}\n\n"
            f"User: {user_message}"
        )

        # Smart ask mode: graph agent with a light toolset (knowledge base,
        # threat intel, GeoIP, evidence search) so it can look things up
        # instead of guessing. Falls back to a direct LLM call, then offline.
        agent_system = system_prompt + (
            "\nTOOLS: you may call search_knowledge (MITRE / Indian cyber law / fraud patterns), "
            "threat_intel_lookup (check an IOC against the watchlist and past cases), "
            "geo_ip (attribute an IP), search_evidence (indexed session evidence), or "
            "extract_iocs. Use a tool ONLY when it clearly improves the answer — for "
            "casual conversation just answer directly. At most 2 tool calls, then answer."
        )
        final_text = ""
        try:
            from agent.graph_runner import stream_graph
            async for ev in stream_graph(
                [SystemMessage(content=agent_system), HumanMessage(content=ask_prompt)],
                session_context=session_context,
                uploaded_files=[],
                mode="ask",
                model_name=model_name,
                pipeline_result={},   # nothing to pre-parse
                start_step=step,
            ):
                if ev.get("type") == "graph_final":
                    final_text = str(ev.get("content", ""))
                    step = int(ev.get("step", step))
                else:
                    yield ev
                    step = int(ev.get("step", step)) + 1
        except Exception as graph_err:
            print(f"[ASK] Graph agent failed: {graph_err}")

        if not str(final_text).strip():
            try:
                llm = get_llm(streaming=True, model_name=model_name)
                messages = [SystemMessage(content=system_prompt), HumanMessage(content=ask_prompt)]
                async for chunk in llm.astream(messages):
                    if chunk.content:
                        final_text = str(final_text) + str(chunk.content)
                        yield {"type": "stream_chunk", "content": chunk.content, "step": step}
                        step = int(cast(int, step)) + 1
            except Exception:
                pass
        if not str(final_text).strip():
            from agent.offline_responder import build_offline_answer
            final_text = build_offline_answer(user_message, str(session_context.get("previous_findings", "") or ""))
            for partial in _chunk_text(str(final_text)):
                yield {"type": "stream_chunk", "content": partial, "step": step}
                step += 1

        # Preserve natural LLM output for conversational ask mode — do not force list format.
        final_text = final_text.strip()
        session_context["previous_findings"] = final_text
        yield {"type": "final", "content": final_text, "step": step}
        return

    # Ask mode with files: read raw file content directly → answer from it.
    # No pipeline, no RAG keyword matching — just pass file text straight to the LLM.
    import asyncio as _aio_ask
    from pathlib import Path as _Path

    from agent.file_paths import resolve_evidence_path as _resolve

    step = 1
    yield {"type": "think", "content": "Reading file content...", "step": step}
    step += 1

    # Extract the complete document, index chunks per session, then retrieve
    # the relevant chunks. This avoids the old first-12k-character truncation.
    from agent.document_ingestion import retrieve_evidence_context
    sid = str(session_context.get("id") or session_context.get("session_id") or "local")
    file_context, file_names, total_chars = await _aio_ask.to_thread(
        retrieve_evidence_context, sid, uploaded_files, user_message, 12
    )
    if not file_context:
        yield {"type": "final", "content": "Could not read the uploaded file(s). Please re-upload and try again.", "step": step}
        return

    yield {"type": "act", "content": f"Extracted {total_chars:,} characters and retrieved relevant chunks from {', '.join(file_names)}...", "step": step}
    step += 1

    if not is_ollama_alive():
        from agent.offline_responder import summarize_text_evidence
        final_text = summarize_text_evidence(user_message, file_context, file_names)
        for partial in _chunk_text(final_text):
            yield {"type": "stream_chunk", "content": partial, "step": step}
            step += 1
        session_context["previous_findings"] = final_text
        yield {"type": "final", "content": final_text, "step": step}
        return

    system_prompt = (
        CYBERWING_PERSONA +
        "\nYou are in evidence-grounded document chat mode. "
        "Answer ONLY from the retrieved source chunks provided below; do not use outside knowledge, "
        "memory, or assumptions. Every factual claim must end with its source marker, for example [S1]. "
        "If the requested name, project, or fact does not appear in the retrieved sources, say exactly that "
        "you could not verify it from this document. Do not guess that it is a typo or substitute a similar item. "
        "Keep the answer concise: a direct answer followed by at most three short bullets. "
        "Never claim you read the entire document unless the sources explicitly support that conclusion."
    )
    prior_findings = str(session_context.get("previous_findings", "") or "").strip()
    recent_context = _recent_chat_context(session_context)
    ask_prompt = (
        f"Retrieved evidence:\n{file_context}\n\n"
        + (f"Prior answer (context only, do not treat as evidence):\n{cast(Any, prior_findings)[:900]}\n\n" if prior_findings else "")
        + f"User question: {user_message}\n\n"
        + "Return only claims supported by the retrieved evidence and include [S#] after each claim."
    )

    final_text = ""
    try:
        llm = get_llm(streaming=True, model_name=model_name)
        messages_list = [SystemMessage(content=system_prompt), HumanMessage(content=ask_prompt)]
        async for chunk in llm.astream(messages_list):
            if chunk.content:
                final_text += str(chunk.content)
                yield {"type": "stream_chunk", "content": chunk.content, "step": step}
                step += 1
    except Exception as llm_error:
        print(f"[ASK_RAG] Local model failed; using deterministic retrieval: {llm_error}")

    if not final_text.strip():
        from agent.offline_responder import summarize_text_evidence
        final_text = summarize_text_evidence(user_message, file_context, file_names)
        for partial in _chunk_text(final_text):
            yield {"type": "stream_chunk", "content": partial, "step": step}
            step += 1

    final_text = _require_evidence_citations(final_text, file_context)
    session_context["previous_findings"] = final_text
    yield {"type": "final", "content": final_text, "step": step}


async def run_sectionwise_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    live_stream: bool = False,
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    _ = live_stream  # Section-wise mode emits section chunks, not token stream.
    step: int = 1
    state = _section_state(session_context)
    text = str(user_message or "").strip()
    lower = text.lower()

    if lower in {"section reset", "/section reset", "reset sections", "clear sections"}:
        state["sections"] = []
        session_context["previous_findings"] = ""
        yield {"type": "final", "content": "Section-wise workspace reset.", "step": step}
        return

    yield {"type": "think", "content": "Section-wise mode active; preparing evidence context.", "step": step}
    step += 1

    yield {"type": "act", "content": "Parsing evidence and generating requested section(s).", "step": step}
    step += 1

    pipeline_result = await run_fast_pipeline_async(uploaded_files, session_context)
    _apply_pipeline_to_session(session_context, pipeline_result)

    metrics = pipeline_result.get("metrics", {})
    tl_sw = pipeline_result.get("timeline", {})
    yield {
        "type": "observe",
        "content": json.dumps(
            {
                "files": metrics.get("files", 0),
                "total_events": metrics.get("events", 0),
                "total": metrics.get("iocs", 0),
                "score": metrics.get("risk_score", 0),
                "severity": metrics.get("risk_severity", "LOW"),
                "attack_phases_detected": tl_sw.get("attack_phases_detected", []),
                "applicable_laws": pipeline_result.get("laws", {}).get("applicable_laws", []),
                "key_events": tl_sw.get("key_events", [])[:25],
                "kill_chain_summary": tl_sw.get("kill_chain_summary", ""),
                "phase_distribution": tl_sw.get("phase_distribution", {}),
                "time_range": tl_sw.get("time_range", {}),
            },
            default=str,
        ),
        "step": step,
    }
    step += 1

    if lower in {"section finalize", "/section finalize", "finalize sections", "done"}:
        compiled = _compiled_sections_text(state.get("sections", []))
        if not compiled:
            yield {"type": "final", "content": "No saved section outputs yet. Add at least one section title first.", "step": step}
            return
    else:
        req_sections = _extract_section_requests(text, default_words=int(state.get("default_words", 120)))
        if not req_sections:
            yield {
                "type": "final",
                "content": "No section title found. Send a title like: Executive Summary (120 words).",
                "step": step,
            }
            return

        clean_msg = "\n".join([
            line for line in str(text or "").splitlines()
            if not extract_requested_sections(line.strip())
        ]).strip()

        for section in req_sections:
            title = str(section.get("title", "Section")).strip() or "Section"
            words = int(section.get("words", state.get("default_words", 120)) or 120)

            # Signal frontend to clear streaming buffer and show section header
            yield {"type": "section_start", "content": title, "step": step}
            step += 1

            section_prompt = (
                (f"User context: {clean_msg}\n\n" if clean_msg else "") +
                f"Task: Write ONLY the section titled '{title}' for the report.\n"
                f"Target length: {words} words.\n"
                "Use bullet points (•) for each key point. "
                "Do not include any other sections or the section title itself.\n"
                "CRITICAL: Do NOT output any [STYLE_CONFIG] tags or formatting metadata in this section. Raw content only."
            )
            system_prompt, prompt, _ = build_final_prompt(
                user_message=section_prompt,
                mode="investigate",
                pipeline_result=pipeline_result,
                previous_findings=session_context.get("previous_findings", ""),
                conversation_context=_recent_chat_context(session_context),
            )
            section_body = ""
            if not is_ollama_alive():
                from agent.fast_pipeline import _build_fallback_chat_response  # type: ignore
                section_body = _build_fallback_chat_response(section_prompt, "investigate", pipeline_result)
                yield {"type": "stream_chunk", "content": section_body, "step": step}
                step += 1
            else:
                try:
                    from llm.ollama_client import astream_chat
                    async for chunk in astream_chat(system_prompt=system_prompt, user_message=prompt, model_name=model_name):
                        if chunk:
                            section_body = str(section_body) + str(chunk)
                            yield {"type": "stream_chunk", "content": chunk, "step": step}
                            step += 1
                except Exception as llm_err:
                    print(f"[SECTIONWISE_LLM_ERROR] {llm_err}")
                    if not section_body:
                        from agent.fast_pipeline import _build_fallback_chat_response  # type: ignore
                        section_body = _build_fallback_chat_response(section_prompt, "investigate", pipeline_result)
                        yield {"type": "stream_chunk", "content": section_body, "step": step}
                        step += 1

            section_body = section_body.strip()
            # Failsafe styling strip
            section_body = re.sub(r"\[STYLE_CONFIG\].*?\[/STYLE_CONFIG\]", "", section_body, flags=re.DOTALL).strip()
            
            section_body = _enforce_list_output_format(section_body)
            state["sections"].append({"title": title, "words": words, "content": section_body})
            
            # Feed current progress back into the session context so the NEXT section knows what we already wrote
            compiled_progress = _compiled_sections_text(state.get("sections", []))
            session_context["previous_findings"] = compiled_progress
            
            # Use === separator so frontend can clearly split title from body
            yield {"type": "section_done", "content": f"§{title}§\n{section_body}", "step": step}
            step += 1

        compiled = _compiled_sections_text(state.get("sections", []))

    # Always keep one combined report artifact for current section set.
    try:
        report_payload = _build_report_payload("SW", uploaded_files, compiled, pipeline_result, session_context)
        report = generate_report(report_payload)
        session_context["report_paths"] = report
        yield {"type": "report", "content": json.dumps(report), "step": step}
        step += 1
    except Exception as err:
        yield {"type": "error", "content": f"Report error: {err}", "step": step}
        step += 1

    session_context["previous_findings"] = compiled
    count = len(state.get("sections", []))
    # Emit the compiled sections as the final content so session history captures the actual report
    final_content = compiled if compiled else (
        f"Section-wise document updated: {count} section(s) compiled. "
        "Continue by sending the next section title, or send 'finalize sections'."
    )
    yield {
        "type": "final",
        "content": final_content,
        "step": step,
    }


async def run_quick_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    live_stream: bool = False,
    analysis_style: str = "quick",
    model_name: str = "qwen2.5",
) -> AsyncGenerator[dict[str, Any], None]:
    """Lightweight FAST agent: run pipeline once + single prompt answer with full evidence context."""
    step: int = 1

    # No files — redirect to ask mode for direct chat
    if not uploaded_files:
        async for ev in run_ask_agent(
            user_message, session_context, uploaded_files,
            live_stream=live_stream, analysis_style=analysis_style,
            model_name=model_name
        ):
            yield ev
        return

    yield {"type": "think", "content": "Quick analysis active; parsing evidence...", "step": step}
    step += 1

    pipeline_result = await run_fast_pipeline_async(uploaded_files, session_context)
    _apply_pipeline_to_session(session_context, pipeline_result)

    metrics = pipeline_result.get("metrics", {})
    tl_qk = pipeline_result.get("timeline", {})
    yield {
        "type": "observe",
        "content": json.dumps(
            {
                "files": metrics.get("files", 0),
                "total_events": metrics.get("events", 0),
                "total": metrics.get("iocs", 0),
                "score": metrics.get("risk_score", 0),
                "severity": metrics.get("risk_severity", "LOW"),
                "attack_phases_detected": tl_qk.get("attack_phases_detected", []),
                "applicable_laws": pipeline_result.get("laws", {}).get("applicable_laws", []),
                "key_events": tl_qk.get("key_events", [])[:25],
                "kill_chain_summary": tl_qk.get("kill_chain_summary", ""),
                "phase_distribution": tl_qk.get("phase_distribution", {}),
                "time_range": tl_qk.get("time_range", {}),
                "file_summaries": [
                    {
                        "name": f.get("name", "unknown"),
                        "type": f.get("type", "unknown"),
                        "size": len(f.get("text_blob", ""))
                    }
                    for f in pipeline_result.get("parsed_files", [])
                ],
            },
            default=str,
        ),
        "step": step,
    }
    step += 1

    yield {"type": "think", "content": "Generating evidence-backed summary...", "step": step}
    step += 1

    # Use build_final_prompt so the LLM gets full deterministic context, not just metrics
    conversation_context = _recent_chat_context(session_context)
    system_prompt, prompt, _ = build_final_prompt(
        user_message=user_message,
        mode="quick",
        pipeline_result=pipeline_result,
        previous_findings=session_context.get("previous_findings", ""),
        conversation_context=conversation_context,
    )

    final_text = ""
    if not is_ollama_alive():
        from agent.fast_pipeline import _build_fallback_chat_response  # type: ignore
        final_text = _build_fallback_chat_response(user_message, "quick", pipeline_result)
        yield {"type": "stream_chunk", "content": final_text, "step": step}
        step += 1
    else:
        try:
            from ..llm.ollama_client import astream_chat  # type: ignore
            async for chunk in astream_chat(system_prompt=system_prompt, user_message=prompt, model_name=model_name):
                if chunk:
                    final_text = str(final_text) + str(chunk)
                    yield {"type": "stream_chunk", "content": chunk, "step": step}
                    step = int(cast(int, step)) + 1
        except Exception as llm_err:
            print(f"[QUICK_LLM_ERROR] {llm_err}")
            if not final_text:
                from agent.fast_pipeline import _build_fallback_chat_response  # type: ignore
                final_text = _build_fallback_chat_response(user_message, "quick", pipeline_result)
                yield {"type": "stream_chunk", "content": final_text, "step": step}
                step += 1

    # Preserve natural output for quick mode conversational responses.
    final_text = final_text.strip()

    # Generate report for quick mode too
    if uploaded_files:
        try:
            report_payload = _build_report_payload("QK", uploaded_files, final_text, pipeline_result, session_context)
            report = generate_report(report_payload)
            session_context["report_paths"] = report
            yield {"type": "report", "content": json.dumps(report), "step": step}
            step = int(cast(int, step)) + 1
        except Exception as err:
            yield {"type": "error", "content": f"Report error: {err}", "step": step}
            step = int(cast(int, step)) + 1

    session_context["previous_findings"] = final_text
    yield {"type": "final", "content": final_text, "step": step}
    return
