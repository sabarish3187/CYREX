"""
FastAPI backend — all routes for CyberWing (M5 Pro Edition).
Handles uploads, chat, SSE streaming, and report downloads.
Uses lifespan context manager for startup/shutdown.
"""
import asyncio
import hashlib
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

import aiofiles
from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent.file_paths import resolve_evidence_path
from agent.professional_agent import run_agent, run_ask_agent, run_pentest_agent, run_quick_agent, run_sectionwise_agent
from agent.session_manager import add_file_to_session, add_message, delete_session, get_or_create, list_sessions
from api.rate_limit import AGENT_SEMAPHORE, RateLimitMiddleware
from api.toon import toon_encode
from llm.ollama_client import is_ollama_alive
from tools.doc_editor import apply_doc_edits, is_doc_edit_intent

UPLOAD_DIR = Path("./uploads")
REPORTS_DIR = Path("./reports")
UPLOAD_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

# Max upload size (bytes). Configurable via .env MAX_FILE_SIZE_MB.
try:
    MAX_FILE_SIZE_MB = int(os.environ.get("MAX_FILE_SIZE_MB", "50"))
except (TypeError, ValueError):
    MAX_FILE_SIZE_MB = 50
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    try:
        from agent.knowledge_seeder import seed_knowledge
        stats = await asyncio.to_thread(seed_knowledge)
        print(f"[KNOWLEDGE] Seeded: {stats}")
    except Exception as e:
        print(f"[KNOWLEDGE] Seeding skipped: {e}")
    print("[STARTUP] Cyrex ready")
    yield
    # Shutdown — flush all pending session writes
    try:
        from agent.session_manager import flush_all
        await flush_all()
        print("[SHUTDOWN] Sessions flushed successfully")
    except Exception as e:
        print(f"[SHUTDOWN] Session flush error: {e}")


app = FastAPI(title="Cyrex API", version="3.0.0", lifespan=lifespan)

# Order matters: Starlette runs the LAST-added middleware OUTERMOST. Adding the
# rate limiter first then CORS makes CORS the outer layer, so even a short-circuit
# 429 from the limiter still gets Access-Control-Allow-Origin headers (otherwise
# the browser blocks the response and the UI can't read the 429).
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory SSE event queues per session
sse_queues: dict[str, asyncio.Queue] = {}


class ChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = None
    privacy_shield: bool = False   # Privacy Shield addon
    mode: str = "agent"    # Chat mode: agent, ask, sectionwise
    analysis_style: str = "quick"  # quick | deep-analysis
    source: str = "ui"  # ui | whatsapp
    live_stream: bool = False
    model_name: str = "qwen2.5"


@app.get("/api/status")
async def status():
    from agent.tool_registry import ALL_SPECIALISTS, CORE_TOOLS
    ollama_live = is_ollama_alive()

    return {
        "status": "online",
        "ollama": "connected" if ollama_live else "disconnected",
        "answer_mode": "local_llm" if ollama_live else "deterministic_retrieval",
        "model": "qwen2.5",
        "offline_mode": True,
        "privacy_shield_available": True,
        # Bound to the model: 5 core tools (D1 fix). Total capability incl. specialists:
        "bound_tool_count": len(CORE_TOOLS),
        "tool_count": len(CORE_TOOLS) + len(ALL_SPECIALISTS),
        "sessions": len(await asyncio.to_thread(list_sessions))
    }


@app.post("/api/upload")
async def upload_file(file: UploadFile = File(...), session_id: Optional[str] = Form(None)):
    sid, session = get_or_create(session_id)
    
    if len(session.get("uploaded_files", [])) >= 50:
        raise HTTPException(status_code=400, detail="Maximum of 50 files per session reached. Please create a new session.")

    # Save file
    uid = str(uuid.uuid4())
    file_id = uid[:8]
    safe_name = f"{file_id}_{file.filename}"
    file_path = UPLOAD_DIR / safe_name
    
    size = 0
    sha256_hash = hashlib.sha256()
    oversize = False
    async with aiofiles.open(file_path, "wb") as f:
        while chunk := await file.read(1024 * 1024):  # 1MB chunks
            size += len(chunk)
            if size > MAX_FILE_SIZE_BYTES:
                oversize = True
                break
            await f.write(chunk)
            sha256_hash.update(chunk)
    if oversize:
        try:
            file_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {MAX_FILE_SIZE_MB} MB limit. Split the evidence or raise MAX_FILE_SIZE_MB.",
        )
    file_sha256 = sha256_hash.hexdigest()

    # Chain of custody: append immutable log entry
    custody_path = Path("./sessions_data") / f"{sid}_custody.jsonl"
    custody_entry = {
        "action": "upload",
        "file_id": file_id,
        "filename": file.filename,
        "sha256": file_sha256,
        "size_bytes": size,
        "session_id": sid,
        "timestamp": datetime.now().isoformat(),
    }
    try:
        async with aiofiles.open(custody_path, "a") as cf:
            await cf.write(json.dumps(custody_entry) + "\n")
    except Exception:
        pass  # custody log failure is non-fatal

    # Detect type
    suffix = Path(file.filename).suffix.lower()
    type_map = {
        ".log": "log", ".txt": "log", ".auth": "log",
        ".evtx": "log", ".xml": "log",
        ".json": "log", ".doc": "document", ".docx": "document",
        ".xls": "document", ".xlsx": "document", ".eml": "document",
        ".pdf": "pdf",
        ".pcap": "pcap", ".pcapng": "pcap",
        ".csv": "csv",
        ".jpg": "image", ".jpeg": "image", ".png": "image",
        ".webp": "image", ".bmp": "image", ".tiff": "image",
    }
    file_type = type_map.get(suffix, "unknown")
    
    file_info = {
        "id": file_id,
        "name": file.filename,
        "path": str(file_path),
        "type": file_type,
        "size": size,
        "sha256": file_sha256,
        "uploaded_at": datetime.now().isoformat()
    }
    
    add_file_to_session(sid, file_info)
    
    return {"session_id": sid, "file": file_info, "message": f"File uploaded: {file.filename}"}


@app.get("/api/custody/{session_id}")
async def get_custody_log(session_id: str):
    """Return chain of custody log for a session."""
    custody_path = Path("./sessions_data") / f"{session_id}_custody.jsonl"
    if not custody_path.exists():
        return {"entries": []}
    entries = []
    try:
        async with aiofiles.open(custody_path, "r") as f:
            async for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
    except Exception:
        pass
    return {"entries": entries}


@app.post("/api/chat")
async def chat(request: ChatRequest, background_tasks: BackgroundTasks):
    """
    Main chat endpoint. 
    If session has files and message looks investigative â†’ runs full agent.
    Otherwise â†’ answers query using session context.
    """
    sid, session = get_or_create(request.session_id)
    normalized_mode = (request.mode or "agent").lower().strip()
    if normalized_mode == "agent":
        normalized_mode = "investigate"
    if normalized_mode not in {"investigate", "ask", "sectionwise", "quick"}:
        normalized_mode = "investigate"
    analysis_style = (request.analysis_style or "quick").lower().strip()
    if analysis_style in {"deep", "deep_analysis"}:
        analysis_style = "deep-analysis"
    if analysis_style not in {"quick", "deep-analysis"}:
        analysis_style = "quick"
    
    source = (request.source or "ui").strip().lower()
    if source not in {"ui", "whatsapp"}:
        source = "ui"

    # WhatsApp always uses RAG-based ask mode — no file investigation pipeline
    if source == "whatsapp":
        normalized_mode = "ask"

    add_message(sid, "user", request.message, {"source": source})
    
    # Create SSE queue for this session
    sse_queues[sid] = asyncio.Queue()
    
    uploaded_files = session.get("uploaded_files", [])
    has_files = len(uploaded_files) > 0
    
    # Aggressive log for debugging session issues
    print(f"[CHAT_DEBUG] incoming_sid={request.session_id} | adopted_sid={sid}")
    print(f"[CHAT_DEBUG] has_files={has_files} | count={len(uploaded_files)}")
    if has_files:
        print(f"[CHAT_DEBUG] files={[f['name'] for f in uploaded_files]}")
    else:
        # Check if any OTHER sessions have files (to see if user is in wrong session)
        from agent.session_manager import sessions
        others = [s_id for s_id, s_data in sessions.items() if len(s_data.get("uploaded_files", [])) > 0]
        print(f"[CHAT_DEBUG] NO FILES in current sid. Total sessions cached: {len(sessions)}. Sessions with files: {others}")

    # Check for doc-edit intent FIRST, regardless of files (report could already be generated)
    if is_doc_edit_intent(request.message, session):
        background_tasks.add_task(
            _run_doc_edit_background,
            sid,
            request.message,
            session,
            request.model_name,
        )
        return {
            "session_id": sid,
            "mode": "agent",
            "stream_url": f"/api/stream/{sid}",
            "message": "Document edit started."
        }

    if (has_files and normalized_mode != "ask") or normalized_mode == "sectionwise":
        use_privacy_shield = getattr(request, 'privacy_shield', False)
        background_tasks.add_task(
            _run_agent_background,
            sid,
            request.message,
            session,
            use_privacy_shield,
            False,
            normalized_mode,
            bool(request.live_stream),
            analysis_style,
            source,
            request.model_name,
        )
        return {
            "session_id": sid,
            "mode": "agent",
            "stream_url": f"/api/stream/{sid}",
            "message": "Agent investigation started."
        }

    if normalized_mode == "ask":
        # Ask mode (with or without files): RAG-based chat, no investigation pipeline
        background_tasks.add_task(
            _run_agent_background,
            sid,
            request.message,
            session,
            getattr(request, 'privacy_shield', False),
            not has_files,   # is_generic_query = True only if no files
            "ask",
            bool(request.live_stream),
            analysis_style,
            source,
            request.model_name,
        )
        return {
            "session_id": sid,
            "mode": "agent",
            "stream_url": f"/api/stream/{sid}",
            "message": "Ask mode started."
        }
    else:
        # No files in session — the smart agent still answers using its tools
        # (GeoIP, threat intel, knowledge base). Never block on keywords.
        try:
            background_tasks.add_task(
                _run_agent_background,
                sid,
                request.message,
                session,
                getattr(request, 'privacy_shield', False),
                True,
                normalized_mode,
                bool(request.live_stream),
                analysis_style,
                source,
                request.model_name,
            )
            return {
                "session_id": sid,
                "mode": "agent",  # Frontend handles 'agent' mode by connecting to SSE stream
                "stream_url": f"/api/stream/{sid}",
                "message": "Query started."
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))


async def _run_doc_edit_background(
    sid: str,
    message: str,
    session: dict,
    model_name: str = "qwen2.5",
):
    """Run AI document editing and push a doc_edit SSE event."""
    queue = sse_queues.get(sid)
    if not queue:
        return
    try:
        await queue.put(json.dumps({"type": "think", "content": "Parsing your edit request...", "step": 1}))
        result = await apply_doc_edits(message, session, model_name)
        if result.get("success"):
            ops = result.get("ops", [])
            op_summary = ", ".join(
                f"{o.get('op','?')} → {o.get('section', o.get('value', ''))[:40]}"
                for o in ops
            )
            reply = f"✅ Document updated ({result.get('ops_applied', 0)} changes applied: {op_summary})."
            await queue.put(json.dumps({
                "type": "doc_edit",
                "content": reply,
                "docx_filename": result.get("docx_filename"),
                "pdf_filename": result.get("pdf_filename"),
                "step": 2,
            }))
            await queue.put(json.dumps({
                "type": "final",
                "content": reply,
                "docx_filename": result.get("docx_filename"),
                "pdf_filename": result.get("pdf_filename"),
                "step": 3,
            }))
            add_message(sid, "assistant", reply, {"mode": "doc_edit"})
        else:
            err = result.get("error", "Unknown error.")
            await queue.put(json.dumps({"type": "error", "content": err}))
    except Exception as e:
        import traceback as tb
        tb.print_exc()
        if queue:
            await queue.put(json.dumps({"type": "error", "content": str(e)}))
    finally:
        await queue.put(json.dumps({"type": "done"}))


async def _run_agent_background(
    sid: str,
    message: str,
    session: dict,
    privacy_shield: bool = False,
    is_generic_query: bool = False,
    mode: str = "investigate",
    live_stream: bool = False,
    analysis_style: str = "quick",
    source: str = "ui",
    model_name: str = "qwen2.5",
):
    """Run agent and push steps to SSE queue."""
    queue = sse_queues.get(sid)
    if not queue:
        return

    # Concurrency guard: bound simultaneous heavy runs. If saturated, tell the
    # user we're queued rather than silently stalling every session.
    if AGENT_SEMAPHORE.locked():
        await queue.put(toon_encode({
            "type": "think",
            "content": "⏳ Analysis queue is busy — your investigation will start as a slot frees up...",
            "step": 0,
        }))
    async with AGENT_SEMAPHORE:
        await _run_agent_guarded(sid, message, session, privacy_shield,
                                 is_generic_query, mode, live_stream,
                                 analysis_style, source, model_name)


async def _run_agent_guarded(
    sid: str,
    message: str,
    session: dict,
    privacy_shield: bool,
    is_generic_query: bool,
    mode: str,
    live_stream: bool,
    analysis_style: str,
    source: str,
    model_name: str,
):
    queue = sse_queues.get(sid)
    if not queue:
        return

    # FIX 4 â€" Verify file paths are real before agent starts, BUT ONLY if we are doing file analysis
    if not is_generic_query:
        for f in session.get("uploaded_files", []):
            path = f.get("path", "")
            resolved = resolve_evidence_path(path)
            print(
                f"[DEBUG] File: {f.get('name')} | Path: {path} | "
                f"Resolved: {str(resolved) if resolved else 'None'}"
            )
            if not resolved:
                await queue.put(json.dumps({
                    "type": "error",
                    "content": f"File not found on disk: {f.get('name')} at {path}. Re-upload the file.",
                    "step": 0
                }))
                return
            # Normalize for downstream parser logic.
            f["path"] = str(resolved)

    try:
        if mode == "ask" or is_generic_query:
            generator = run_ask_agent(
                message,
                session,
                session.get("uploaded_files", []),
                live_stream=live_stream,
                analysis_style=analysis_style,
                model_name=model_name,
            )
        elif mode == "sectionwise":
            generator = run_sectionwise_agent(
                 message, 
                 session, 
                 session.get("uploaded_files", []), 
                 live_stream=live_stream,
                 model_name=model_name,
            )
        elif mode == "quick":
            generator = run_quick_agent(
                 message, 
                 session, 
                 session.get("uploaded_files", []), 
                 live_stream=live_stream,
                 analysis_style=analysis_style,
                 model_name=model_name,
            )
        else:
            generator = run_agent(
                message,
                session,
                session.get("uploaded_files", []),
                live_stream=live_stream,
                analysis_style=analysis_style,
                model_name=model_name,
            )
        
        final_content = ""
        all_steps = []
        fallback_lines = []
        
        async for step in generator:
            all_steps.append(step)
            await queue.put(toon_encode(step))
            if step.get("type") == "final":
                final_content = step.get("content", "")
            elif step.get("type") == "section_done":
                section_text = step.get("content", "")
                if section_text:
                    fallback_lines.append(section_text)
            # NOTE: the full review request is stored on the session by verify_node
            # itself; the SSE `review_required` payload is a light view for the UI
            # only, so we deliberately do NOT overwrite _pending_review here.

        if not final_content and fallback_lines:
            final_content = "\n\n".join(fallback_lines).strip()
            await queue.put(toon_encode({
                "type": "final",
                "content": final_content,
                "step": len(all_steps) + 1
            }))

        if final_content:
            add_message(
                sid,
                "assistant",
                final_content,
                {"steps": all_steps, "mode": "agent", "source": source},
            )
        
        await queue.put(toon_encode({"type": "done"}))

    except Exception as e:
        import traceback
        print(f"\n[CRITICAL AGENT ERROR]: {str(e)}")
        traceback.print_exc()
        if queue:
            try:
                await queue.put(toon_encode({"type": "error", "content": str(e)}))
            except Exception:
                pass


@app.get("/api/stream/{session_id}")
async def stream_events(session_id: str):
    """SSE endpoint â€" streams agent steps to frontend."""
    
    async def event_generator():
        queue = sse_queues.get(session_id)
        if not queue:
            yield f"data: {toon_encode({'type': 'error', 'content': 'No active agent session'})}\n\n"
            return
        
        elapsed = 0
        
        while True:
            try:
                # Still wait with a small timeout so we can periodically yield ping
                data = await asyncio.wait_for(queue.get(), timeout=1.0)
                yield f"data: {data}\n\n"
                
                # Try JSON parse first (fallback), then TOON substring check
                is_done = False
                if data.startswith("T:done|") or data.startswith("T:error|"):
                    is_done = True
                else:
                    try:
                        parsed = json.loads(data)
                        if parsed.get("type") in ["done", "error"]:
                            is_done = True
                    except Exception:
                        pass
                        
                if is_done:
                    break
                    
            except asyncio.TimeoutError:
                elapsed += 1
                yield f"data: {toon_encode({'type': 'ping'})}\n\n"
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


@app.get("/api/sessions")
async def get_sessions():
    sessions = await asyncio.to_thread(list_sessions)
    return {"sessions": sessions}

@app.get("/api/session/{sid}")
def get_session_details(sid: str):
    from agent.session_manager import get_session
    s = get_session(sid)
    if not s:
        raise HTTPException(status_code=404, detail="Session not found")
    return {
        "id": sid,
        "title": s.get("title", "New Investigation"),
        "created_at": s.get("created_at"),
        "updated_at": s.get("updated_at", s.get("created_at")),
        "history": s.get("chat_history", []),
        "uploaded_files": s.get("uploaded_files", []),
        "previous_findings": s.get("previous_findings", ""),
        "report_paths": s.get("report_paths", {})
    }


@app.delete("/api/session/{sid}")
async def delete_session_endpoint(sid: str):
    """Delete a session and its data."""
    success = delete_session(sid)
    if not success:
        raise HTTPException(status_code=404, detail="Session not found")
    # Clean up SSE queue if exists
    sse_queues.pop(sid, None)
    return {"status": "deleted", "session_id": sid}


_REPORT_MEDIA_TYPES = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".png": "image/png",
}


@app.get("/api/report/{filename}")
async def download_report(filename: str, inline: bool = False):
    """Serve a generated report.

    `?inline=1` returns it with `Content-Disposition: inline` so the frontend
    can render it in an <iframe> preview (Claude-style) instead of forcing a
    download. Filenames are restricted to a safe basename to block traversal.
    """
    # Path-traversal guard: only allow a bare filename inside REPORTS_DIR.
    safe_name = Path(filename).name
    if safe_name != filename or safe_name in ("", ".", ".."):
        raise HTTPException(status_code=400, detail="Invalid report filename")

    path = (REPORTS_DIR / safe_name).resolve()
    reports_root = REPORTS_DIR.resolve()
    if reports_root not in path.parents or not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found")

    media_type = _REPORT_MEDIA_TYPES.get(path.suffix.lower(), "application/octet-stream")
    disposition = "inline" if inline else "attachment"
    return FileResponse(
        path=str(path),
        media_type=media_type,
        headers={"Content-Disposition": f'{disposition}; filename="{safe_name}"'},
    )


class WhatsAppChatRequest(BaseModel):
    message: str
    contact_id: Optional[str] = None   # e.g. phone number, used to keep per-contact session
    session_id: Optional[str] = None   # if bridge wants to reuse a session


@app.post("/api/whatsapp/chat")
async def whatsapp_chat(request: WhatsAppChatRequest):
    """
    Synchronous WhatsApp chat endpoint.
    Runs RAG ask mode and returns the final answer as plain text.
    Reuses session_id if provided (for conversation continuity), creates fresh otherwise.
    """
    sid, session = get_or_create(request.session_id or None)

    add_message(sid, "user", request.message, {"source": "whatsapp"})

    try:
        from agent.professional_agent import run_ask_agent
        final_text = ""
        async for step in run_ask_agent(
            request.message,
            session,
            [],           # no uploaded files — pure RAG chat
            live_stream=False,
            analysis_style="quick",
            model_name="qwen2.5",
        ):
            if step.get("type") == "final":
                final_text = step.get("content", "")

        final_text = final_text.strip() or "I could not find a relevant answer. Please rephrase your question."
        add_message(sid, "assistant", final_text, {"mode": "ask", "source": "whatsapp"})
        return {"session_id": sid, "response": final_text}

    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"[WHATSAPP] Ask mode failed; using local fallback: {e}")
        from agent.offline_responder import build_offline_answer
        final_text = build_offline_answer(request.message, str(session.get("previous_findings", "") or ""))
        add_message(sid, "assistant", final_text, {"mode": "ask", "source": "whatsapp", "fallback": True})
        return {"session_id": sid, "response": final_text, "mode": "deterministic_retrieval"}


@app.get("/api/health")
async def health():
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


# ── Threat Intel / Watchlist API ──────────────────────────────────────────────

class WatchlistEntry(BaseModel):
    ioc_value: str
    ioc_type: str
    label: str
    severity: str = "HIGH"
    case_id: str = ""
    notes: str = ""


@app.get("/api/threat-intel/stats")
async def threat_intel_stats():
    try:
        from tools.threat_intel import get_ioc_stats
        return await asyncio.to_thread(get_ioc_stats)
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/threat-intel/watchlist")
async def get_watchlist():
    try:
        from tools.threat_intel import get_watchlist
        entries = await asyncio.to_thread(get_watchlist)
        return {"entries": entries}
    except Exception as e:
        return {"entries": [], "error": str(e)}


@app.post("/api/threat-intel/watchlist")
async def add_watchlist_entry(entry: WatchlistEntry):
    try:
        from tools.threat_intel import add_to_watchlist
        ok = await asyncio.to_thread(
            add_to_watchlist,
            entry.ioc_value, entry.ioc_type, entry.label,
            entry.severity, entry.case_id, entry.notes
        )
        return {"success": ok}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.delete("/api/threat-intel/watchlist")
async def remove_watchlist_entry(ioc_value: str, ioc_type: str):
    try:
        from tools.threat_intel import remove_from_watchlist
        ok = await asyncio.to_thread(remove_from_watchlist, ioc_value, ioc_type)
        return {"success": ok}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/session/{sid}/ioc-graph")
async def get_ioc_graph(sid: str):
    """Extract and return IOC graph data (nodes + edges) for visualisation."""
    from agent.session_manager import get_session
    from tools.ioc_extractor import extract_iocs

    session = get_session(sid)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    files = session.get("uploaded_files", [])
    if not files:
        return {"nodes": [], "edges": []}

    all_iocs: dict = {}
    file_ioc_map: dict = {}

    for f in files:
        fname = f.get("name", "unknown")
        fpath = f.get("path", "")
        try:
            text = Path(fpath).read_text(errors="ignore")[:40000]
        except Exception:
            continue

        result = await asyncio.to_thread(extract_iocs, text)
        file_ioc_map[fname] = []

        for ioc in result.get("iocs", []):
            val = str(ioc.get("value", "")).strip()
            ioc_type = ioc.get("type", "unknown")
            if not val:
                continue
            node_id = f"{ioc_type}::{val}"
            if node_id not in all_iocs:
                all_iocs[node_id] = {
                    "id": node_id,
                    "type": ioc_type,
                    "value": val,
                    "severity": ioc.get("severity", "LOW"),
                    "confidence": ioc.get("confidence", "LOW"),
                    "files": [],
                }
            if fname not in all_iocs[node_id]["files"]:
                all_iocs[node_id]["files"].append(fname)
            if node_id not in file_ioc_map[fname]:
                file_ioc_map[fname].append(node_id)

    nodes = list(all_iocs.values())[:200]

    edges = []
    seen_edges: set = set()
    for fname, ioc_ids in file_ioc_map.items():
        for i in range(len(ioc_ids)):
            for j in range(i + 1, min(len(ioc_ids), i + 6)):
                a, b = ioc_ids[i], ioc_ids[j]
                ek = f"{min(a,b)}|||{max(a,b)}"
                if ek not in seen_edges:
                    seen_edges.add(ek)
                    edges.append({"source": a, "target": b, "file": fname})

    return {"nodes": nodes, "edges": edges[:300]}


class FIRRequest(BaseModel):
    case_number: Optional[str] = ""
    complainant_name: Optional[str] = ""
    station_name: Optional[str] = ""
    officer_name: Optional[str] = ""


@app.post("/api/session/{sid}/fir-draft")
async def generate_fir_draft(sid: str, req: FIRRequest):
    """Generate a court-ready FIR draft using the investigation findings via LLM."""
    from agent.session_manager import get_session
    from llm.ollama_client import achat

    session = get_session(sid)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    history = session.get("chat_history", [])
    files = session.get("uploaded_files", [])
    file_names = [f.get("name", "") for f in files]

    last_response = ""
    for msg in reversed(history):
        if msg.get("role") == "assistant":
            last_response = str(msg.get("content", ""))[:4000]
            break

    if not last_response:
        raise HTTPException(
            status_code=400,
            detail="No investigation findings found. Run an investigation first, then generate the FIR."
        )

    system_prompt = (
        "You are Cyrex, an AI forensic assistant for Tamil Nadu Cyber Wing. "
        "Generate complete, formal FIR (First Information Report) documents in proper Indian legal format. "
        "Be specific, use formal legal language, and reference actual digital evidence found."
    )

    user_message = f"""Generate a complete FIR (First Information Report) draft based on this cybercrime investigation.

CASE DETAILS:
- Case Number: {req.case_number or "CR No. ___/2026"}
- Police Station: {req.station_name or "Tamil Nadu Cyber Crime Cell, Chennai"}
- Date: {datetime.now().strftime("%d/%m/%Y")}
- Investigating Officer: {req.officer_name or "To be assigned"}
- Complainant: {req.complainant_name or "To be filled by officer"}
- Evidence Files: {", ".join(file_names) if file_names else "Digital evidence submitted"}

INVESTIGATION FINDINGS (from Cyrex forensic analysis):
{last_response}

Generate the FIR with these exact sections:

1. FIR HEADER
   (Case No., Date, Time, Police Station, District)

2. COMPLAINANT DETAILS
   (Name, address, contact — use placeholder if not in findings)

3. DESCRIPTION OF OFFENCE
   (Detailed narrative based on digital evidence — be specific about methods: UPI fraud, SIM swap, phishing, etc.)

4. ACCUSED DETAILS
   (List all identified IOCs: IP addresses, phone numbers, UPI IDs, email IDs as suspect identifiers)

5. DIGITAL EVIDENCE
   (List analyzed files with forensic significance and SHA-256 if available)

6. APPLICABLE SECTIONS OF LAW
   (All relevant IT Act 2000 / BNS 2023 / IPC sections with penalties)

7. RELIEF SOUGHT
   (Arrest of accused, freeze of accounts, seizure of devices)

8. DECLARATION
   (Standard legal declaration)

Use formal legal language appropriate for Indian courts. Document will be filed by Tamil Nadu Cyber Wing."""

    try:
        fir_text = await achat(
            system_prompt=system_prompt,
            user_message=user_message,
            options_override={"num_predict": 3000, "temperature": 0.1},
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"LLM generation failed: {str(e)}")

    return {
        "fir_text": fir_text.strip(),
        "case_number": req.case_number or "CR No. ___/2026",
        "generated_at": datetime.now().isoformat(),
        "session_id": sid,
    }


@app.get("/api/session/{session_id}/related-cases")
async def get_related_cases(session_id: str):
    """Get cross-session IOC correlations for this session."""
    try:
        sid, session = get_or_create(session_id)
        related = session.get("_related_cases", [])
        watchlist = session.get("_watchlist_hits", {})
        return {"related_cases": related, "watchlist_hits": watchlist}
    except Exception as e:
        return {"related_cases": [], "watchlist_hits": {}, "error": str(e)}


class ReviewSubmission(BaseModel):
    choice: str                    # approve | revise | reject
    reviewer: str = "officer"
    note: str = ""


@app.post("/api/session/{sid}/review")
async def submit_review(sid: str, submission: ReviewSubmission):
    """Human-in-the-loop review decision (D14, Codex-modeled).

    When the agent escalates (grounding failure / adversarial content / legal
    artifact under strict policy), it emits a `review_required` event and holds the
    unverified narrative. The officer resolves it here: approve (accept as-is, with
    accountability), revise (finalize the safe/stripped version), or reject (withhold
    the narrative; deterministic findings only). The decision is recorded on the
    session so it can be sealed into the custody chain (WP9).
    """
    from agent.session_manager import get_session
    from trust.review import ReviewDecision, ReviewOption, ReviewRequest, apply_decision

    session = get_session(sid)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    pending = session.get("_pending_review")
    if not pending:
        raise HTTPException(status_code=400, detail="No pending review for this session.")

    try:
        choice = ReviewOption(submission.choice.strip().lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="choice must be approve|revise|reject")

    request = ReviewRequest(**pending)
    decision = ReviewDecision(choice=choice, reviewer=submission.reviewer, note=submission.note)
    final_text = apply_decision(request, decision)

    session["previous_findings"] = final_text
    session["_pending_review"] = None
    session["_review_log"] = (session.get("_review_log") or []) + [{
        "choice": choice.value,
        "reviewer": submission.reviewer,
        "note": submission.note,
        "reason": request.reason,
        "timestamp": datetime.now().isoformat(),
    }]
    add_message(sid, "assistant", final_text, {"mode": "review", "review_choice": choice.value})
    return {"session_id": sid, "choice": choice.value, "final": final_text}
