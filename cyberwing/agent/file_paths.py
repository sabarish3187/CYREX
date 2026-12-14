from __future__ import annotations

from pathlib import Path


def resolve_evidence_path(raw_path: str) -> Path | None:
    """
    Resolve uploaded evidence path across common runtime working directories.
    Handles paths like:
    - uploads\\<id>_file.log
    - cyberwing\\uploads\\<id>_file.log
    - absolute paths
    """
    if not raw_path:
        return None

    incoming = Path(raw_path)
    app_root = Path(__file__).resolve().parents[1]  # .../cyberwing
    cwd = Path.cwd()

    candidates: list[Path] = []

    if incoming.is_absolute():
        candidates.append(incoming)
    else:
        candidates.append(incoming)
        candidates.append(cwd / incoming)
        candidates.append(app_root / incoming)

    # Fallbacks for "uploads/<name>" paths when process CWD differs.
    name_only = incoming.name
    if name_only:
        candidates.append(app_root / "uploads" / name_only)
        candidates.append(cwd / "uploads" / name_only)
        candidates.append(cwd / "cyberwing" / "uploads" / name_only)

    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        if candidate.exists() and candidate.is_file():
            return candidate.resolve()

    return None
