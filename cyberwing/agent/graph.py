"""
Cyrex Investigation Graph — v3.

A multi-node LangGraph agent modeled on how a senior investigator works:

    START ─▶ (pipeline?) ─▶ plan ─▶ agent ⇄ tools ─▶ verify ─▶ END

- pipeline : deterministic evidence pre-analysis (parse, IOC, risk, laws) + RAG hydration
- plan     : one fast LLM call that drafts a short investigation plan (streamed to the
             UI as a custom event so the dashboard can show the agent "thinking")
- agent    : tool-calling LLM loop (qwen2.5 native tool support via Ollama)
- tools    : ToolNode over the full forensic toolkit (session-aware via config)
- verify   : deterministic grounding pass — flags indicators in the answer that do
             not appear anywhere in the evidence or tool results (anti-hallucination)

Event contract for the API layer (astream_events v2):
- on_chat_model_stream + metadata.langgraph_node == "agent"  → user-visible tokens
- on_custom_event name == "cyrex_plan"                        → plan lines for UI
- on_custom_event name == "cyrex_verify"                      → grounding result
- on_tool_start / on_tool_end                                 → act/observe steps
"""
import asyncio
import re
from types import SimpleNamespace
from typing import Annotated, Any, Dict, List, Optional, Sequence, TypedDict

from langchain_core.callbacks import adispatch_custom_event
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode

from agent.tool_registry import ASK_TOOLS, CORE_TOOLS, MAIN_TOOLS
from llm.ollama_client import get_llm

# ── Safety caps ──────────────────────────────────────────────
MAX_TOOL_ITERATIONS = 8      # hard cap on total tool calls per run
MAX_AGENT_TURNS = 12         # hard cap on LLM turns per run
LLM_INPUT_TAIL = 30          # max non-system messages sent to the model


class AgentState(TypedDict):
    messages: Annotated[Sequence[BaseMessage], add_messages]
    session_context: Dict[str, Any]
    uploaded_files: List[Dict[str, Any]]
    pipeline_result: Optional[Dict[str, Any]]
    mode: str                      # "ask", "investigate", "pentest", "sectionwise"
    plan: List[str]
    tool_call_count: int
    agent_turns: int
    model_name: str
    evidence_corpus: str           # raw evidence text used for grounding checks
    grounding: Optional[Dict[str, Any]]
    review: Optional[Dict[str, Any]]   # human-review request (D14), if escalation required
    adversarial_found: bool            # set by the quarantine node (WP4) when present


# ── IOC patterns for the grounding verifier ──────────────────
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_HASH = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
_RE_UPI = re.compile(r"\b[\w.\-]{2,}@(?:paytm|okaxis|oksbi|okhdfcbank|okicici|ybl|apl|axl|ibl|upi)\b", re.I)
_RE_PHONE_IN = re.compile(r"\b(?:\+91[\-\s]?)?[6-9]\d{9}\b")


def _extract_check_iocs(text: str) -> set[str]:
    found: set[str] = set()
    for rx in (_RE_IPV4, _RE_HASH, _RE_UPI, _RE_PHONE_IN):
        for m in rx.findall(text or ""):
            found.add(str(m).strip().lower())
    return found


def _trim_for_llm(messages: Sequence[BaseMessage]) -> list[BaseMessage]:
    """System messages + the last LLM_INPUT_TAIL of everything else.
    Never split an AIMessage(tool_calls) from its ToolMessages."""
    sys_msgs = [m for m in messages if isinstance(m, SystemMessage)]
    rest = [m for m in messages if not isinstance(m, SystemMessage)]
    tail = rest[-LLM_INPUT_TAIL:]
    # Don't start the window on an orphaned tool result
    while tail and tail[0].__class__.__name__ == "ToolMessage":
        tail = tail[1:]
    return [*sys_msgs, *tail]


# ── Nodes ────────────────────────────────────────────────────

async def pipeline_node(state: AgentState):
    """Run deterministic analysis and hydrate the graph with retrieved chunks."""
    from agent.fast_pipeline import run_fast_pipeline_async

    uploaded_files = state.get("uploaded_files", [])
    session_context = state.get("session_context", {})

    if not uploaded_files:
        return {"pipeline_result": {}}

    retrieved_context = ""
    try:
        from agent.document_ingestion import retrieve_evidence_context
        user_question = ""
        for message in reversed(state.get("messages", [])):
            if isinstance(message, HumanMessage):
                user_question = str(message.content)
                break
        retrieved_context, _, _ = await asyncio.to_thread(
            retrieve_evidence_context,
            str(session_context.get("id", "local")),
            uploaded_files,
            user_question or "summarize this evidence",
            10,
        )
    except Exception as exc:
        print(f"[LANGGRAPH_RAG] Retrieval skipped: {exc}")

    result = await run_fast_pipeline_async(uploaded_files, session_context)

    brief = result.get("brief", "")
    messages: list[SystemMessage] = []
    corpus_parts: list[str] = [state.get("evidence_corpus", "") or ""]
    if retrieved_context:
        messages.append(SystemMessage(content=f"[RETRIEVED EVIDENCE CHUNKS]\n{retrieved_context}"))
        corpus_parts.append(retrieved_context)
    if brief:
        messages.append(SystemMessage(content=f"[PIPELINE RESULTS]\n{brief}"))
        corpus_parts.append(str(brief))
    for pf in result.get("parsed_files", []) or []:
        corpus_parts.append(str(pf.get("text_blob", "") or "")[:60000])

    update: Dict[str, Any] = {
        "pipeline_result": result,
        "evidence_corpus": "\n".join(p for p in corpus_parts if p),
    }
    if messages:
        update["messages"] = messages
    return update


_PLAN_SYSTEM = (
    "You are the planning module of Cyrex, a cybersecurity forensic agent. "
    "Given the investigator's request and evidence summary, output a numbered plan "
    "of 2-5 short, concrete investigation steps (verbs first, max 12 words each). "
    "Only steps achievable with these tools: parse logs, read raw evidence lines, extract IOCs, "
    "GeoIP lookup, timeline, risk scoring, law matching, knowledge-base search, threat-intel/watchlist "
    "lookup, email analysis, malware scan, report generation. "
    "Output ONLY the numbered list, nothing else."
)


def _wants_plan(state: AgentState) -> bool:
    """Plan only when there is real investigative work to organize."""
    if state.get("mode") not in ("investigate", "pentest", "sectionwise"):
        return False
    return bool(state.get("uploaded_files"))


async def plan_node(state: AgentState):
    """Draft a short investigation plan and surface it to the UI."""
    if not _wants_plan(state):
        return {"plan": []}

    user_question = ""
    for message in reversed(state.get("messages", [])):
        if isinstance(message, HumanMessage):
            user_question = str(message.content)[:1500]
            break

    pipeline_result = state.get("pipeline_result") or {}
    metrics = pipeline_result.get("metrics", {}) if isinstance(pipeline_result, dict) else {}
    evidence_summary = (
        f"{metrics.get('files', len(state.get('uploaded_files', [])))} file(s), "
        f"{metrics.get('events', '?')} events, {metrics.get('iocs', '?')} IOCs, "
        f"risk {metrics.get('risk_score', '?')}/100"
    )

    plan_steps: List[str] = []
    try:
        llm = get_llm(streaming=False, model_name=state.get("model_name", "qwen2.5"),
                      extra_options={"num_predict": 220, "temperature": 0.1, "num_ctx": 8192})
        response = await llm.ainvoke([
            SystemMessage(content=_PLAN_SYSTEM),
            HumanMessage(content=f"Evidence: {evidence_summary}\nRequest: {user_question}"),
        ])
        for line in str(response.content).splitlines():
            line = line.strip()
            m = re.match(r"^\d+[\.\)]\s*(.+)$", line)
            if m:
                plan_steps.append(m.group(1).strip())
        plan_steps = plan_steps[:6]
    except Exception as exc:
        print(f"[PLAN] Planner skipped: {exc}")

    if plan_steps:
        try:
            await adispatch_custom_event("cyrex_plan", {"steps": plan_steps})
        except Exception:
            pass
        plan_text = "\n".join(f"{i}. {s}" for i, s in enumerate(plan_steps, 1))
        return {
            "plan": plan_steps,
            "messages": [SystemMessage(content=f"[INVESTIGATION PLAN — follow, adapt as evidence demands]\n{plan_text}")],
        }
    return {"plan": []}


async def agent_node(state: AgentState):
    """LLM reasoning node — binds the mode's tool tier (never more than 6, D1 fix).

    investigate/pentest/sectionwise → the 5 CORE tools (deep capability reached via
    dispatch_specialist). ask → the 3-tool conversational subset.
    """
    m_name = state.get("model_name", "qwen2.5")
    llm = get_llm(streaming=True, model_name=m_name)
    toolset = ASK_TOOLS if state.get("mode") == "ask" else CORE_TOOLS
    llm_with_tools = llm.bind_tools(toolset)

    trimmed = _trim_for_llm(state["messages"])
    response = await llm_with_tools.ainvoke(trimmed)

    new_count = state.get("tool_call_count", 0)
    if getattr(response, "tool_calls", None):
        new_count += len(response.tool_calls)

    return {
        "messages": [response],
        "tool_call_count": new_count,
        "agent_turns": state.get("agent_turns", 0) + 1,
    }


# ToolNode must be able to execute whichever tier the agent bound (core ∪ ask).
tool_node = ToolNode(MAIN_TOOLS, handle_tool_errors=True)


_CITE_TOKEN = re.compile(r"E\d+:\d+")


async def verify_node(state: AgentState):
    """Grounding + human-review gate over the final answer (WP8 / D14).

    - If the answer carries `E<idx>:<line>` citations, run the full 3-rubric grounding
      (structural → resolvable → entailed) from `trust.grounding`.
    - Otherwise fall back to v1's indicator-existence sweep (non-breaking for answers
      that don't yet emit citations).
    - Then apply the human-review gate (`trust.review.assess`): grounding failure or
      adversarial content escalates to a human, Codex-style, instead of auto-shipping.
    """
    messages = state.get("messages", [])
    final_answer = ""
    for m in reversed(messages):
        if isinstance(m, AIMessage) and not getattr(m, "tool_calls", None) and isinstance(m.content, str):
            final_answer = m.content
            break

    corpus_parts = [state.get("evidence_corpus", "") or ""]
    for m in messages:
        if m.__class__.__name__ == "ToolMessage":
            corpus_parts.append(str(getattr(m, "content", ""))[:20000])
        elif isinstance(m, (SystemMessage, HumanMessage)):
            corpus_parts.append(str(m.content)[:20000])
    corpus = "\n".join(corpus_parts).lower()

    grounding: Dict[str, Any] = {"checked": False, "ungrounded": []}
    grounding_obj = None
    uploaded = state.get("uploaded_files") or []

    if final_answer and _CITE_TOKEN.search(final_answer) and uploaded:
        # Rich 3-rubric grounding (answer cites its sources).
        try:
            from retrieval.evidence_ref import register_file
            from trust.grounding import RefIndex, grade_answer
            from trust.nli import default_judge

            index = RefIndex()
            for i, f in enumerate(uploaded, 1):
                path = f.get("path") or ""
                if path:
                    index.add(i, str(path))
                    register_file(str(f.get("id") or f.get("name") or i), str(path))
            grounding_obj = await asyncio.to_thread(grade_answer, final_answer, index, default_judge())
            grounding = {
                "checked": True,
                "ungrounded": grounding_obj.ungrounded[:12],
                "factual_consistency_score": grounding_obj.factual_consistency_score,
                "rubric": "3-rubric",
            }
            if grounding_obj.ungrounded:
                print(f"[VERIFY] {len(grounding_obj.ungrounded)} ungrounded claim(s); FCS={grounding_obj.factual_consistency_score}")
        except Exception as exc:
            print(f"[VERIFY] 3-rubric grounding skipped: {exc}")

    if not grounding.get("checked") and final_answer and len(corpus.strip()) > 200 and uploaded:
        # v1 indicator-existence sweep (answers without citations).
        answer_iocs = _extract_check_iocs(final_answer)
        ungrounded = sorted(i for i in answer_iocs if i not in corpus)
        grounding = {"checked": True, "ungrounded": ungrounded[:12], "total_indicators": len(answer_iocs), "rubric": "indicator-sweep"}
        if ungrounded:
            print(f"[VERIFY] Ungrounded indicators in answer: {ungrounded[:12]}")

    # ── Human-review gate (D14, Codex-modeled) ───────────────
    # The FULL request (incl. original/safe answer text) is stored on the shared
    # session so POST /api/session/{sid}/review can resolve it. Only a LIGHT,
    # single-line payload goes over SSE (nested multi-line JSON would be mangled
    # by the TOON newline-unescape on decode).
    review_light: Optional[Dict[str, Any]] = None
    try:
        from trust.review import assess

        # Use the 3-rubric result when available; otherwise adapt the v1 indicator
        # sweep so the gate is active today (escalates on any ungrounded indicator).
        grounding_for_gate = grounding_obj
        if grounding_for_gate is None and grounding.get("checked") and grounding.get("ungrounded"):
            grounding_for_gate = SimpleNamespace(
                checked=True, ungrounded=list(grounding.get("ungrounded", [])),
            )

        req = assess(
            final_answer,
            grounding=grounding_for_gate,
            is_legal_artifact=False,
            adversarial_found=bool(state.get("adversarial_found")),
        )
        if req is not None:
            sc = state.get("session_context")
            if isinstance(sc, dict):
                sc["_pending_review"] = req.model_dump(mode="json")
            review_light = {
                "reason": req.reason,
                "severity": req.severity,
                "is_legal_artifact": req.is_legal_artifact,
                "flagged_claims": [c.replace("\n", " ")[:200] for c in req.flagged_claims[:8]],
                "options": [o.value for o in req.options],
                "scope_note": req.scope_note,
            }
            print(f"[REVIEW] Human review required: {req.reason}")
    except Exception as exc:
        print(f"[REVIEW] gate skipped: {exc}")

    try:
        await adispatch_custom_event("cyrex_verify", grounding)
        if review_light:
            await adispatch_custom_event("cyrex_review", review_light)
    except Exception:
        pass
    return {"grounding": grounding, "review": review_light}


# ── Routers ──────────────────────────────────────────────────

def should_continue(state: AgentState) -> str:
    """Route: tools if the LLM asked for them (within caps), else verify."""
    messages = state["messages"]
    last_message = messages[-1]

    if state.get("tool_call_count", 0) >= MAX_TOOL_ITERATIONS:
        return "verify"
    if state.get("agent_turns", 0) >= MAX_AGENT_TURNS:
        return "verify"
    if hasattr(last_message, "tool_calls") and last_message.tool_calls:
        return "tools"
    return "verify"


def entry_router(state: AgentState) -> str:
    """Run pipeline only if files uploaded AND no pre-computed result."""
    if state.get("uploaded_files") and not state.get("pipeline_result"):
        return "pipeline"
    if _wants_plan(state) and not state.get("plan"):
        return "plan"
    return "agent"


# ── Build the graph ──────────────────────────────────────────
builder = StateGraph(AgentState)

builder.add_node("pipeline", pipeline_node)
builder.add_node("plan", plan_node)
builder.add_node("agent", agent_node)
builder.add_node("tools", tool_node)
builder.add_node("verify", verify_node)

builder.add_conditional_edges(START, entry_router, ["pipeline", "plan", "agent"])
builder.add_edge("pipeline", "plan")
builder.add_edge("plan", "agent")
builder.add_conditional_edges("agent", should_continue, ["tools", "verify"])
builder.add_edge("tools", "agent")
builder.add_edge("verify", END)

memory = MemorySaver()
cyberwing_graph = builder.compile(checkpointer=memory)
