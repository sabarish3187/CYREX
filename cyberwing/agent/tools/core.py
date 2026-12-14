"""The 5 CORE tools — the only toolset ever bound to the investigate agent (WP5).

Descriptions are deliberately **discriminative, not descriptive**: a local model
selects tools by surface similarity between the description and its intent, so each
one states what it is *for* and what it is *not* for, and no two share a leading
noun phrase. Anything deeper than these five is reached via `dispatch_specialist`.
"""
import json

from langchain_core.runnables.config import RunnableConfig
from langchain_core.tools import tool
from pydantic import BaseModel, Field

from agent.tools._shared import (
    available_files_hint,
    resolve_manifest_file,
    session_files,
)


# ── Schemas ──────────────────────────────────────────────────
class SearchArg(BaseModel):
    query: str = Field(description="A natural-language question to find relevant passages in the uploaded evidence.")
    k: int = Field(default=6, description="How many passages to return.")

class SpanArg(BaseModel):
    file_name: str = Field(description="Exact evidence file name from list_evidence_files.")
    start_line: int = Field(default=1, description="1-based first line to read.")
    max_lines: int = Field(default=80, description="How many lines to return (max 300).")
    search: str = Field(default="", description="Optional: only return lines containing this exact substring.")

class KnowledgeArg(BaseModel):
    query: str = Field(description="A cybersecurity/legal concept to look up (attack technique, Indian law section, fraud pattern).")
    k: int = Field(default=5, description="How many knowledge entries to return.")

class DispatchArg(BaseModel):
    task: str = Field(description="One concrete deep-analysis request, e.g. 'analyze the phishing headers' or 'score the risk and match laws'.")
    file_id: str = Field(default="", description="Optional exact evidence file name the task concerns.")


# ── 1. Retrieval over THIS session's evidence ────────────────
@tool("search_evidence", args_schema=SearchArg)
def search_evidence(query: str, k: int = 6) -> str:
    """Find WHERE in the uploaded evidence something is discussed, by meaning. Use for open questions
    ('any mention of a bank transfer?'). NOT for reading exact lines (use read_evidence_span) and
    NOT for general cybersecurity knowledge (use lookup_knowledge)."""
    try:
        from agent.vector_store import EnterpriseRAG
        rag = EnterpriseRAG._active_instance
        if rag is None:
            return "No evidence indexed yet in this session."
        results = rag.search(query, k=max(1, min(int(k), 12)))
        if not results:
            return "No matching evidence passages found."
        return "\n---\n".join(f"[{d.metadata.get('file','?')}] {d.page_content}" for d in results)
    except Exception as e:
        return f"Error searching evidence: {e}"


# ── 2. Read exact bytes back off disk ────────────────────────
@tool("read_evidence_span", args_schema=SpanArg)
def read_evidence_span(file_name: str, config: RunnableConfig,
                       start_line: int = 1, max_lines: int = 80, search: str = "") -> str:
    """Read EXACT verbatim lines from one evidence file — the primary source, for confirming a precise
    value/timestamp/row before you assert it. Use when you already know which file. NOT for discovery
    across files (use search_evidence)."""
    try:
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Call list_evidence_files. Available: {available_files_hint(config)}"
        max_lines = max(1, min(int(max_lines), 300))
        start_line = max(1, int(start_line))
        needle = str(search or "").lower()
        out: list[str] = []
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i < start_line:
                    continue
                if needle and needle not in line.lower():
                    continue
                out.append(f"{i}: {line.rstrip()}"[:500])
                if len(out) >= max_lines:
                    out.append(f"... (truncated; call again with start_line={i + 1})")
                    break
        return "\n".join(out) if out else f"No matching lines in {p.name}" + (f" for '{search}'" if search else "")
    except Exception as e:
        return f"Error reading evidence span: {e}"


# ── 3. Manifest ──────────────────────────────────────────────
@tool("list_evidence_files")
def list_evidence_files(config: RunnableConfig) -> str:
    """List the evidence files uploaded in THIS session (name, type, size, sha256). Call this first when
    you need a file name for another tool. NOT for file contents."""
    files = session_files(config)
    if not files:
        return "No evidence files uploaded in this session."
    return "\n".join(
        f"- {f.get('name','?')} [{f.get('type','unknown')}] {int(f.get('size',0)):,}B sha256={str(f.get('sha256',''))[:16]}…"
        for f in files
    )


# ── 4. Static offline knowledge base ─────────────────────────
@tool("lookup_knowledge", args_schema=KnowledgeArg)
def lookup_knowledge(query: str, k: int = 5) -> str:
    """Look up GENERAL, case-independent reference material: MITRE ATT&CK techniques, Indian cyber-law
    sections, incident-response playbooks, fraud typologies. NOT for anything in the uploaded evidence
    (use search_evidence)."""
    try:
        from agent.knowledge_seeder import search_knowledge
        results = search_knowledge(query, k=max(1, min(int(k), 10)))
        if not results:
            return "No knowledge base entries matched."
        return "\n---\n".join(str(r.get("content", ""))[:600] for r in results)
    except Exception as e:
        return f"Error searching knowledge base: {e}"


# ── 5. Gateway to every deep specialist ──────────────────────
@tool("dispatch_specialist", args_schema=DispatchArg)
def dispatch_specialist(task: str, config: RunnableConfig, file_id: str = "") -> str:
    """Run ANY deep forensic operation on the case. This is the ONLY way to reach capabilities beyond
    the four tools above. Route here for: email-header/spoofing forensics · PCAP/network analysis ·
    malware/entropy scanning · GeoIP attribution of an IP · checking an IP/phone/UPI/hash against the
    WATCHLIST or PAST CASES (repeat-offender lookup) · transaction/money-trail analysis · attack
    timelines · risk scoring · matching Indian cyber-law sections · generating the PDF/DOCX report.
    If the task is about the case's own evidence and isn't plain retrieval/reading, it belongs here."""
    try:
        from agent.tools.dispatch import run_dispatch
        return run_dispatch(task, file_id or None, config)
    except Exception as e:
        return f"Error dispatching specialist: {e}"


CORE_TOOLS = [
    search_evidence,
    read_evidence_span,
    list_evidence_files,
    lookup_knowledge,
    dispatch_specialist,
]
