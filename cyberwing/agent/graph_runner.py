"""
Graph runner — streams the Cyrex Investigation Graph as UI step events.

Translates LangGraph `astream_events` (v2) into the SSE event dicts the
frontend already understands (think / act / observe / stream_chunk), so every
mode can share one smart agent loop.

The terminal event is {"type": "graph_final", "content": <full answer>,
"grounding": {...}} — callers post-process (reports, session persistence) and
emit their own "final".
"""
from __future__ import annotations

import json
import uuid
from typing import Any, AsyncGenerator, Dict, List, Optional

from langchain_core.messages import BaseMessage

# Human-readable tool labels for the Live Dashboard UI
TOOL_LABELS: dict[str, str] = {
    "parse_logs":          "Log Parser",
    "extract_iocs":        "IOC Extractor",
    "analyze_pcap":        "PCAP Analyzer",
    "read_pdf":            "PDF Reader",
    "read_csv":            "CSV Analyzer",
    # v2 core tools (WP5)
    "read_evidence_span":  "Evidence Reader",
    "read_evidence_file":  "Evidence Reader",
    "list_evidence_files": "Evidence Manifest",
    "lookup_knowledge":    "Knowledge Base",
    "dispatch_specialist": "Specialist",
    "build_timeline":      "Timeline Builder",
    "score_risk":          "Risk Scorer",
    "match_laws":          "Law Matcher",
    "geo_ip":              "GeoIP Lookup",
    "search_evidence":     "Evidence Search",
    "search_knowledge":    "Knowledge Base",
    "threat_intel_lookup": "Threat Intel",
    "analyze_email":       "Email Forensics",
    "scan_malware":        "Malware Scanner",
    "generate_report":     "Report Generator",
}


async def stream_graph(
    messages: List[BaseMessage],
    *,
    session_context: dict,
    uploaded_files: list[dict],
    mode: str,
    model_name: str = "qwen2.5",
    pipeline_result: Optional[dict] = None,
    evidence_corpus: str = "",
    start_step: int = 1,
) -> AsyncGenerator[Dict[str, Any], None]:
    """Run the investigation graph and yield UI step events.

    Ends with a single {"type": "graph_final"} event carrying the full answer
    text and the grounding verdict. Raises nothing — internal errors surface
    as a graph_final with empty content so callers can fall back.
    """
    from agent.graph import cyberwing_graph

    sid = str(session_context.get("id") or session_context.get("session_id") or "local")
    step = start_step
    final_text = ""
    turn_buffer = ""
    grounding: Dict[str, Any] = {}

    inputs: Dict[str, Any] = {
        "messages": messages,
        "session_context": session_context,
        "uploaded_files": uploaded_files,
        "model_name": model_name,
        "tool_call_count": 0,
        "agent_turns": 0,
        "mode": mode,
        "plan": [],
        "evidence_corpus": evidence_corpus,
    }
    if pipeline_result is not None:
        inputs["pipeline_result"] = pipeline_result  # pre-injected → pipeline node skipped

    # Fresh thread per run — conversation continuity is handled by the session
    # manager; per-run threads keep checkpoints small and predictable.
    config = {
        "configurable": {
            "thread_id": f"{sid}_run_{uuid.uuid4().hex[:8]}",
            "session_id": sid,
            "session_files": uploaded_files,
        }
    }

    try:
        async for event in cyberwing_graph.astream_events(inputs, config=config, version="v2"):
            kind = event["event"]
            node = (event.get("metadata") or {}).get("langgraph_node", "")

            # ── Investigation plan → think steps ──────────────────────
            if kind == "on_custom_event" and event.get("name") == "cyrex_plan":
                steps = (event.get("data") or {}).get("steps", [])
                if steps:
                    plan_text = "  →  ".join(steps[:6])
                    yield {"type": "think", "content": f"📋 Plan: {plan_text}", "step": step}
                    step += 1

            # ── Grounding verdict ─────────────────────────────────────
            elif kind == "on_custom_event" and event.get("name") == "cyrex_verify":
                grounding = (event.get("data") or {}) or {}
                if grounding.get("checked"):
                    bad = grounding.get("ungrounded") or []
                    total = grounding.get("total_indicators", 0)
                    fcs = grounding.get("factual_consistency_score")
                    if bad:
                        yield {
                            "type": "observe",
                            "content": f"⚠ Verification: {len(bad)} claim(s) not grounded in evidence — flagged"
                                       + (f" (FCS {fcs})" if fcs is not None else ""),
                            "step": step,
                        }
                    else:
                        yield {
                            "type": "observe",
                            "content": "✅ Verification passed — all claims grounded in evidence"
                                       + (f" (FCS {fcs})" if fcs is not None else f" ({total} indicators)"),
                            "step": step,
                        }
                    step += 1

            # ── Human-review gate (D14, Codex-modeled) ────────────────
            elif kind == "on_custom_event" and event.get("name") == "cyrex_review":
                review = (event.get("data") or {}) or {}
                yield {
                    "type": "review_required",
                    "content": json.dumps(review, default=str),
                    "step": step,
                }
                step += 1

            # ── Streaming tokens (final-answer node only) ─────────────
            elif kind == "on_chat_model_start" and node == "agent":
                turn_buffer = ""

            elif kind == "on_chat_model_stream" and node == "agent":
                chunk = event["data"]["chunk"]
                token = getattr(chunk, "content", None)
                if token:
                    turn_buffer += str(token)
                    yield {"type": "stream_chunk", "content": str(token), "step": step}
                    step += 1

            elif kind == "on_chat_model_end" and node == "agent":
                output = (event.get("data") or {}).get("output")
                content = getattr(output, "content", "") if output is not None else ""
                is_tool_turn = bool(getattr(output, "tool_calls", None))
                if not is_tool_turn and isinstance(content, str) and content.strip():
                    final_text = content
                elif not is_tool_turn and turn_buffer.strip():
                    final_text = turn_buffer

            # ── Tool activity → act / observe steps ───────────────────
            elif kind == "on_tool_start":
                tool_name = event.get("name", "tool")
                tool_input = (event.get("data") or {}).get("input") or {}
                label = TOOL_LABELS.get(tool_name, tool_name)
                detail = ""
                if isinstance(tool_input, dict) and tool_input:
                    first = next(iter(tool_input.values()), "")
                    detail = str(first)[:60]
                yield {"type": "act", "content": f"🔧 {label}{': ' + detail if detail else ''}", "step": step}
                step += 1

            elif kind == "on_tool_end":
                tool_name = event.get("name", "tool")
                label = TOOL_LABELS.get(tool_name, tool_name)
                raw_out = (event.get("data") or {}).get("output", "")
                content = getattr(raw_out, "content", raw_out)
                preview = str(content).replace("\n", " ").strip()[:200]
                yield {
                    "type": "observe",
                    "content": f"✓ {label}: {preview}" if preview else f"✓ {label} complete",
                    "step": step,
                }
                step += 1

    except Exception as exc:
        import traceback
        print(f"[GRAPH_RUNNER] Graph failed: {exc}")
        traceback.print_exc()

    # Append a caution note when verification flagged ungrounded indicators
    if final_text and grounding.get("ungrounded"):
        flagged = ", ".join(str(x) for x in grounding["ungrounded"][:8])
        final_text += (
            "\n\n> ⚠ **Verification note:** the following indicators in this answer "
            f"could not be located in the uploaded evidence and should be treated as "
            f"unverified: {flagged}"
        )

    yield {
        "type": "graph_final",
        "content": final_text.strip(),
        "grounding": grounding,
        "step": step,
    }
