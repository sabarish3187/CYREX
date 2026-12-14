"""EvidenceRef — the provenance primitive everything else depends on (WP2).

Invariant 2 says the LLM may never *originate* a fact. Invariant 3 says nothing
reaches the user unverified. Both require one thing the v1 codebase lacked: a
**typed, resolvable pointer from every fact back to the exact bytes it came from.**

`EvidenceRef` is that pointer. `Fact` is a value + its ref. `resolve(ref)` reads
the exact span back off disk, and `contains(ref, needle)` checks the span really
holds a token. The property the whole trust layer stands on:

    for every Fact f:  f.value in resolve(f.ref)

If an extractor cannot produce a resolvable ref for a value, it does not get to
emit a fact (per WP2). That is why `extract_facts` drops any IOC it cannot locate
verbatim in the source — a fact you cannot point at is not a fact you can defend.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

RefKind = Literal["line", "page", "cell", "packet", "header", "chunk"]


class EvidenceRef(BaseModel):
    """A resolvable pointer into one evidence file.

    For text/log/csv evidence, `start`/`end` are 1-based inclusive LINE numbers
    (kind="line"). Other kinds carry the analogous unit (page, cell, packet…).
    """
    file_id: str                       # stable per-session file id
    sha256: str                        # of the file at intake (tamper anchor)
    start: int                         # unit offset (line/page/cell…), 1-based
    end: int                           # inclusive
    kind: RefKind = "line"
    file_index: Optional[int] = None   # 1-based display index for the citation token

    def token(self) -> str:
        """Render as a citation token, e.g. `E3:118-121` (or `E3:118` for one line)."""
        loc = f"{self.start}-{self.end}" if self.end != self.start else str(self.start)
        label = f"E{self.file_index}" if self.file_index is not None else f"E:{self.file_id}"
        return f"{label}:{loc}"


class Fact(BaseModel):
    """A value-bearing finding with a resolvable provenance ref."""
    value: str
    type: str
    confidence: str
    ref: EvidenceRef


# ── File registry: file_id → path on disk ────────────────────
# resolve(ref) is single-arg by design (matches the WP2 spec), so it needs a way
# to find the file. The pipeline registers each evidence file at intake.
_REGISTRY: dict[str, str] = {}


def register_file(file_id: str, path: str) -> None:
    _REGISTRY[str(file_id)] = str(path)


def registered_path(file_id: str) -> Optional[str]:
    return _REGISTRY.get(str(file_id))


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ── Resolution ───────────────────────────────────────────────
def _read_lines(path: str, start: int, end: int) -> str:
    out: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            if i < start:
                continue
            if i > end:
                break
            out.append(line.rstrip("\n"))
    return "\n".join(out)


def resolve(ref: EvidenceRef, path: Optional[str] = None) -> str:
    """Read the exact span this ref points at, back off disk.

    Uses the registered path for `ref.file_id` unless an explicit `path` is given.
    Raises FileNotFoundError if the file isn't registered/known.
    """
    resolved_path = path or registered_path(ref.file_id)
    if not resolved_path or not Path(resolved_path).is_file():
        raise FileNotFoundError(f"EvidenceRef file not resolvable: file_id={ref.file_id!r}")
    if ref.kind == "line":
        return _read_lines(resolved_path, ref.start, ref.end)
    # Non-line kinds fall back to a byte read (page/cell/packet resolvers land with
    # their extractors in later WPs; line covers all current text evidence).
    data = Path(resolved_path).read_text(encoding="utf-8", errors="replace")
    return data


def contains(ref: EvidenceRef, needle: str, path: Optional[str] = None) -> bool:
    """True if the resolved span literally contains `needle` (case-insensitive)."""
    try:
        span = resolve(ref, path)
    except FileNotFoundError:
        return False
    return str(needle).lower() in span.lower()


def verify_integrity(ref: EvidenceRef, path: Optional[str] = None) -> bool:
    """True if the file the ref points at still hashes to `ref.sha256`."""
    resolved_path = path or registered_path(ref.file_id)
    if not resolved_path or not Path(resolved_path).is_file():
        return False
    return sha256_of(resolved_path) == ref.sha256


# ── Fact extraction with provenance (the IOC extractor, ref-attributed) ──
def _line_of(lines: list[str], value: str) -> Optional[int]:
    """1-based line number of the first line containing `value` (exact, then ci)."""
    for i, line in enumerate(lines, 1):
        if value in line:
            return i
    v = value.lower()
    for i, line in enumerate(lines, 1):
        if v in line.lower():
            return i
    return None


def extract_facts(text: str, file_id: str, sha256: str, file_index: Optional[int] = None) -> list[Fact]:
    """IOC extraction, but every IOC carries a resolvable line-level EvidenceRef.

    Built on top of `tools.ioc_extractor.extract_iocs` so IOC detection has a single
    source of truth; this only *attributes* each value to the line it came from.
    Values that cannot be located verbatim are dropped (WP2: no un-resolvable facts).
    """
    from tools.ioc_extractor import extract_iocs

    result = extract_iocs(text)
    lines = text.splitlines()
    facts: list[Fact] = []
    for ioc in result.get("iocs", []):
        value = str(ioc.get("value", ""))
        if not value:
            continue
        line_no = _line_of(lines, value)
        if line_no is None:
            continue  # cannot produce a resolvable ref → not a fact we can defend
        facts.append(Fact(
            value=value,
            type=str(ioc.get("type", "unknown")),
            confidence=str(ioc.get("confidence", "LOW")),
            ref=EvidenceRef(
                file_id=str(file_id), sha256=str(sha256),
                start=line_no, end=line_no, kind="line", file_index=file_index,
            ),
        ))
    return facts


def extract_facts_from_file(path: str, file_id: Optional[str] = None,
                            file_index: Optional[int] = None) -> list[Fact]:
    """Read a file, register it, and extract ref-attributed IOC facts from it."""
    p = Path(path)
    fid = file_id or p.stem
    sha = sha256_of(str(p))
    register_file(fid, str(p))
    text = p.read_text(encoding="utf-8", errors="replace")
    return extract_facts(text, fid, sha, file_index=file_index)
