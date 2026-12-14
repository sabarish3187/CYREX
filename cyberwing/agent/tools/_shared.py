"""Shared helpers for the tiered tool layer — session-scoped file resolution.

Capability policy (WP4/WP5): a tool only ever resolves a file that is present in
*this session's* manifest. A model-composed path or a value derived from evidence
content can never reach the filesystem — resolution is keyed on the injected
`session_files` manifest, never on a free-form path the model invented.
"""
from pathlib import Path
from typing import Optional

from langchain_core.runnables.config import RunnableConfig

from agent.file_paths import resolve_evidence_path


def session_files(config: RunnableConfig) -> list[dict]:
    """Uploaded evidence files for the active run, injected via config."""
    try:
        return list((config or {}).get("configurable", {}).get("session_files", []) or [])
    except Exception:
        return []


def session_id(config: RunnableConfig) -> str:
    try:
        conf = (config or {}).get("configurable", {})
        sid = conf.get("session_id") or conf.get("thread_id") or "local"
        return str(sid).split("_run_")[0]
    except Exception:
        return "local"


def resolve_manifest_file(name_or_id: str, config: RunnableConfig) -> Optional[Path]:
    """Resolve a reference ONLY against this session's manifest, then disk.

    Matches by exact name/path/id first, then loose basename. Returns None if the
    reference isn't in the manifest and isn't a resolvable known upload — the tool
    then tells the model to call `list_evidence_files`.
    """
    wanted = str(name_or_id or "").strip()
    files = session_files(config)
    for f in files:
        if wanted in (f.get("name"), f.get("path"), f.get("id")):
            resolved = resolve_evidence_path(str(f.get("path", "")))
            if resolved:
                return resolved
    for f in files:
        if wanted and wanted.lower() in str(f.get("name", "")).lower():
            resolved = resolve_evidence_path(str(f.get("path", "")))
            if resolved:
                return resolved
    return resolve_evidence_path(wanted)


def available_files_hint(config: RunnableConfig) -> str:
    files = session_files(config)
    if not files:
        return "no files uploaded in this session"
    return ", ".join(str(f.get("name", "?")) for f in files)
