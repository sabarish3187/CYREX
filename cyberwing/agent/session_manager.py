"""
Persistent session management — M5 Pro Edition.

Changes from original:
- Lazy loading: no _load_all_sessions() at module level
- Debounced async writes: add_message → schedule_save() (2s coalesce)
- flush_all() for graceful shutdown
- Non-blocking IO throughout
"""
import asyncio
import uuid
import json
import os
from pathlib import Path
from datetime import datetime
from typing import Optional
from agent.redis_memory import RedisSessionStore, is_redis_available

SESSIONS_DIR = Path("./sessions_data")
SESSIONS_DIR.mkdir(exist_ok=True)

# In-memory cache
sessions: dict[str, dict] = {}

# Debounce tracking: session_id → asyncio.Task
_pending_saves: dict[str, asyncio.Task] = {}
_SAVE_DELAY = 2.0  # seconds — coalesce rapid writes


def _derive_title_from_text(text: str) -> str:
    t = " ".join((text or "").strip().split())
    if not t:
        return "New Investigation"
    return t[:60] + ("..." if len(t) > 60 else "")


def _normalize_session(sid: str, s: dict) -> dict:
    now_iso = datetime.now().isoformat()
    s.setdefault("id", sid)
    s.setdefault("created_at", now_iso)
    s.setdefault("updated_at", s.get("created_at", now_iso))
    s.setdefault("chat_history", s.get("history", []))
    s.setdefault("uploaded_files", [])
    s.setdefault("all_iocs", [])
    s.setdefault("timeline", None)
    s.setdefault("risk_score", None)
    s.setdefault("legal_refs", None)
    s.setdefault("report_paths", None)
    s.setdefault("previous_findings", "")
    s.setdefault("title", "New Investigation")

    if not s.get("title") or s.get("title") == "New Investigation":
        for msg in s.get("chat_history", []):
            if msg.get("role") == "user" and msg.get("content"):
                s["title"] = _derive_title_from_text(msg["content"])
                break
    return s


def _save_session_sync(sid: str):
    """Blocking write — used by sync callers and flush."""
    if sid in sessions:
        try:
            with open(SESSIONS_DIR / f"{sid}.json", "w") as f:
                json.dump(sessions[sid], f, indent=2)
        except Exception as e:
            print(f"[SESSION_SAVE_ERR] {sid}: {e}")


def _schedule_save(sid: str):
    """
    Debounced save: coalesces rapid writes into a single disk write after SAVE_DELAY.
    Falls back to sync write if no event loop is running.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # No event loop — sync fallback
        _save_session_sync(sid)
        return

    # Cancel any pending save for this session
    existing = _pending_saves.get(sid)
    if existing and not existing.done():
        existing.cancel()

    async def _delayed_save():
        await asyncio.sleep(_SAVE_DELAY)
        await asyncio.to_thread(_save_session_sync, sid)
        _pending_saves.pop(sid, None)

    _pending_saves[sid] = loop.create_task(_delayed_save())


def _load_session_from_disk(sid: str) -> Optional[dict]:
    path = SESSIONS_DIR / f"{sid}.json"
    if path.exists():
        try:
            with open(path, "r") as f:
                s = _normalize_session(sid, json.load(f))
                sessions[sid] = s
                return s
        except Exception:
            pass
    return None


def _load_all_sessions():
    """Lazy load — only called when listing sessions."""
    for p in SESSIONS_DIR.glob("*.json"):
        sid = p.stem
        if sid not in sessions:
            _load_session_from_disk(sid)


async def flush_all():
    """Flush all pending saves to disk. Call on graceful shutdown."""
    # Cancel debounced tasks and write immediately
    for sid, task in list(_pending_saves.items()):
        if not task.done():
            task.cancel()
    _pending_saves.clear()

    # Write all dirty sessions
    tasks = []
    for sid in list(sessions.keys()):
        tasks.append(asyncio.to_thread(_save_session_sync, sid))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    print(f"[SESSION] Flushed {len(tasks)} sessions to disk")


def create_session() -> str:
    sid = str(uuid.uuid4())
    sessions[sid] = _normalize_session(sid, {
        "id": sid,
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
        "title": "New Investigation",
        "chat_history": [],
        "uploaded_files": [],
        "all_iocs": [],
        "timeline": None,
        "risk_score": None,
        "legal_refs": None,
        "report_paths": None,
        "previous_findings": ""
    })
    _save_session_sync(sid)  # Immediate write for new sessions
    return sid


def get_session(sid: str) -> Optional[dict]:
    if is_redis_available():
        store = RedisSessionStore(sid)
        ext_session = store.get_session()
        if ext_session:
            sessions[sid] = ext_session
            return ext_session

    if sid in sessions:
        return sessions[sid]
    return _load_session_from_disk(sid)


def get_or_create(sid: Optional[str]) -> tuple[str, dict]:
    if sid:
        session = get_session(sid)
        if session:
            return sid, session
    new_sid = create_session()
    return new_sid, sessions[new_sid]


def add_file_to_session(sid: str, file_info: dict):
    session = get_session(sid)
    if session:
        session["uploaded_files"].append(file_info)
        session["updated_at"] = datetime.now().isoformat()

        filename = file_info.get("name", "Unknown File")
        fsize = file_info.get("size", 0)
        ftype = file_info.get("type", "unknown")
        msg = f"**{filename}** uploaded ({round(fsize / 1024, 1) if isinstance(fsize, (int, float)) else fsize} KB - type: {ftype})\nReady. Ask me to analyze it."
        add_message(sid, "assistant", msg, {"source": "system", "type": "upload_notice"})

        _schedule_save(sid)

        if is_redis_available():
            RedisSessionStore(sid).save_session(session)


def add_message(sid: str, role: str, content: str, metadata: dict = None):
    session = get_session(sid)
    if session:
        session["chat_history"].append({
            "role": role,
            "content": content,
            "timestamp": datetime.now().isoformat(),
            "metadata": metadata or {}
        })
        session["updated_at"] = datetime.now().isoformat()
        if role == "user" and content and (not session.get("title") or session.get("title") == "New Investigation"):
            session["title"] = _derive_title_from_text(content)

        _schedule_save(sid)

        if is_redis_available():
            store = RedisSessionStore(sid)
            store.add_message(role, content, metadata)
            store.save_session(session)


def delete_session(sid: str) -> bool:
    # Cancel any pending save
    existing = _pending_saves.pop(sid, None)
    if existing and not existing.done():
        existing.cancel()

    session = sessions.get(sid) or _load_session_from_disk(sid)
    if session:
        for f in session.get("uploaded_files", []):
            try:
                Path(f.get("path")).unlink(missing_ok=True)
            except Exception as e:
                print(f"[CLEANUP_ERR] Failed to delete file {f.get('path')}: {e}")

    if sid in sessions:
        del sessions[sid]
    path = SESSIONS_DIR / f"{sid}.json"
    if path.exists():
        path.unlink()
        return True
    return sid not in sessions


def list_sessions() -> list[dict]:
    _load_all_sessions()

    valid_sessions = [s for s in sessions.values() if isinstance(s, dict) and "id" in s]

    def get_sort_key(s):
        return s.get("updated_at") or s.get("created_at") or ""

    sorted_sessions = sorted(valid_sessions, key=get_sort_key, reverse=True)
    return [
        {
            "id": s["id"],
            "title": s.get("title", "New Investigation"),
            "created_at": s.get("created_at", ""),
            "updated_at": s.get("updated_at", s.get("created_at", "")),
            "file_count": len(s.get("uploaded_files", [])),
            "message_count": len(s.get("chat_history", [])),
            "has_report": s.get("report_paths") is not None,
            "last_message_source": (
                (s.get("chat_history")[-1].get("metadata", {}) if s.get("chat_history") else {}).get("source", "ui")
            )
        }
        for s in sorted_sessions if "id" in s
    ]
