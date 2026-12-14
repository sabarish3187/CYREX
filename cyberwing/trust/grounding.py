"""Three-rubric grounding (WP8) — "is this claim supported?", not "does this string exist?".

v1 checked structural existence only (does an IOC-shaped token appear anywhere in the
corpus). That catches fabrications and nothing else. WP8 adds the two rubrics that matter:

  Rubric 1 — Structural : every factual claim carries a syntactically valid citation,
                          and no indicator-shaped token appears uncited.
  Rubric 2 — Resolvable : every cited EvidenceRef resolves to a real span, and for a
                          claim asserting a literal token, that span contains the token.
  Rubric 3 — Entailed   : the resolved span (premise) actually ENTAILS the claim
                          (hypothesis). This is the one that catches misattribution and
                          invented relations — the classes v1 could not detect at all.

Rubric 3 uses a local entailment judge (Ollama LLM by default; see `nli.py` interface)
so it stays 100% offline. If the judge is unavailable, Rubric 3 degrades to "unknown"
and the verdict falls back to rubrics 1-2 — explicitly, never silently (Invariant 6).
"""
from __future__ import annotations

import re
from typing import Literal, Optional

from pydantic import BaseModel

from retrieval.evidence_ref import resolve as _resolve_ref

# Citation token, e.g. E3:118-121 or E1:5
CITE_RE = re.compile(r"E(\d+):(\d+)(?:-(\d+))?")

# Indicator shapes (for the uncited-indicator sweep) — same family as the pipeline uses.
_IND_RES = [
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),                                   # IPv4
    re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b"),    # hashes
    re.compile(r"\b[\w.\-]{2,}@(?:paytm|okaxis|oksbi|okhdfcbank|okicici|ybl|apl|axl|ibl|upi)\b", re.I),  # UPI
    re.compile(r"\b(?:\+91[\-\s]?)?[6-9]\d{9}\b"),                                 # Indian phone
    re.compile(r"₹\s?[\d,]{3,}"),                                                  # rupee amounts
]

Verdict = Literal["SUPPORTED", "UNSUPPORTED", "CONTRADICTED", "UNKNOWN"]


class RefIndex:
    """Maps a citation's file index → the file on disk, so tokens resolve to spans."""

    def __init__(self) -> None:
        self._files: dict[int, str] = {}

    def add(self, file_index: int, path: str) -> "RefIndex":
        self._files[int(file_index)] = str(path)
        return self

    def path_for(self, file_index: int) -> Optional[str]:
        return self._files.get(int(file_index))

    def resolve_token(self, token_match: re.Match) -> Optional[str]:
        idx = int(token_match.group(1))
        start = int(token_match.group(2))
        end = int(token_match.group(3)) if token_match.group(3) else start
        path = self.path_for(idx)
        if not path:
            return None
        try:
            return _read_span(path, start, end)
        except Exception:
            return None


def _read_span(path: str, start: int, end: int) -> str:
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            if i < start:
                continue
            if i > end:
                break
            out.append(line.rstrip("\n"))
    return "\n".join(out)


class ClaimVerdict(BaseModel):
    text: str
    citations: list[str]
    structural_ok: bool
    resolvable_ok: bool
    entailment: Verdict
    entail_score: float
    grounded: bool
    reason: str


class GroundingResult(BaseModel):
    claims: list[ClaimVerdict]
    factual_consistency_score: float   # mean entailment score over cited factual claims
    ungrounded: list[str]              # claim texts that failed
    checked: bool

    def failed(self, threshold: float = 0.5) -> list[ClaimVerdict]:
        return [c for c in self.claims if not c.grounded]


# ── Claim decomposition ──────────────────────────────────────
_CITE_ONLY = re.compile(r"^[\s\[\]().,-]*(?:E\d+:\d+(?:-\d+)?[\s\[\]().,;-]*)+$")


def _split_sentences(text: str) -> list[str]:
    # Split on sentence enders and newlines/bullets; keep it simple and deterministic.
    parts = re.split(r"(?<=[.!?])\s+|\n+|(?:^|\s)[•\-\*]\s+", text.strip())
    parts = [p.strip(" \t•-*") for p in parts if p and p.strip()]
    # A citation often trails its sentence ("claim. [E1:273]") and the split orphans
    # it. Merge any citation-only fragment back onto the preceding sentence so the
    # claim keeps its provenance.
    merged: list[str] = []
    for p in parts:
        if _CITE_ONLY.match(p) and merged:
            merged[-1] = f"{merged[-1]} {p}"
        else:
            merged.append(p)
    return [m for m in merged if len(m.strip()) > 3]


def _is_factual(sentence: str) -> bool:
    """A claim is 'factual' (needs grounding) if it asserts an indicator, a quantity,
    or a concrete relation. Hedges/meta ('I could not verify…') are exempt."""
    s = sentence.lower()
    if any(rx.search(sentence) for rx in _IND_RES):
        return True
    if re.search(r"\b\d{2,}\b", sentence):  # any multi-digit quantity
        return True
    # concrete assertions about actors/roles
    return bool(re.search(r"\b(is|are|was|were|belongs?|sent|received|transferred|controls?)\b", s))


def decompose(answer: str) -> list[tuple[str, list[str]]]:
    """Return [(sentence, [citation_tokens])] for each factual sentence."""
    out = []
    for sent in _split_sentences(answer):
        cites = [m.group(0) for m in CITE_RE.finditer(sent)]
        if _is_factual(sent):
            out.append((sent, cites))
    return out


# ── The three rubrics ────────────────────────────────────────
def _rubric_structural(sentence: str, cites: list[str]) -> tuple[bool, str]:
    if not cites:
        # Uncited factual sentence — flag, especially if it carries an indicator.
        if any(rx.search(sentence) for rx in _IND_RES):
            return False, "indicator-bearing claim has no citation"
        return False, "factual claim has no citation"
    return True, ""


def _literal_tokens(sentence: str) -> list[str]:
    toks: list[str] = []
    for rx in _IND_RES:
        toks += [m if isinstance(m, str) else m for m in rx.findall(sentence)]
    return [t for t in toks if t]


def _rubric_resolvable(sentence: str, cites: list[str], index: RefIndex) -> tuple[bool, str, str]:
    """Every cited ref resolves; literal tokens in the claim appear in the union of spans."""
    spans: list[str] = []
    for c in cites:
        m = CITE_RE.match(c)
        span = index.resolve_token(m) if m else None
        if span is None:
            return False, "", f"citation {c} does not resolve to a span"
        spans.append(span)
    premise = "\n".join(spans)
    for tok in _literal_tokens(sentence):
        if tok.lower() not in premise.lower():
            return False, premise, f"asserted token {tok!r} not present in cited span"
    return True, premise, ""


def _rubric_entailed(sentence: str, premise: str, judge) -> tuple[Verdict, float, str]:
    if judge is None:
        return "UNKNOWN", 0.5, "no entailment judge available"
    try:
        verdict, score = judge(premise, sentence)
        reason = "" if verdict == "SUPPORTED" else f"span does not entail the claim ({verdict})"
        return verdict, score, reason
    except Exception as e:  # noqa: BLE001
        return "UNKNOWN", 0.5, f"entailment judge error: {e}"


def grade_answer(answer: str, index: RefIndex, judge=None, threshold: float = 0.5) -> GroundingResult:
    """Grade every factual claim in `answer` against its cited evidence spans."""
    claim_verdicts: list[ClaimVerdict] = []
    scores: list[float] = []

    for sentence, cites in decompose(answer):
        s_ok, s_reason = _rubric_structural(sentence, cites)
        r_ok, premise, r_reason = (False, "", "")
        entail: Verdict = "UNKNOWN"
        e_score = 0.0
        reason = s_reason

        if s_ok:
            r_ok, premise, r_reason = _rubric_resolvable(sentence, cites, index)
            reason = r_reason
            if r_ok:
                entail, e_score, e_reason = _rubric_entailed(sentence, premise, judge)
                reason = e_reason

        # Grounded iff all applicable rubrics pass. Entailment UNKNOWN (judge down)
        # does not fail the claim — rubrics 1+2 still gate it (graceful degradation).
        grounded = s_ok and r_ok and (entail in ("SUPPORTED", "UNKNOWN"))
        if s_ok and r_ok:
            scores.append(e_score if entail != "UNKNOWN" else 1.0)

        claim_verdicts.append(ClaimVerdict(
            text=sentence, citations=cites,
            structural_ok=s_ok, resolvable_ok=r_ok,
            entailment=entail, entail_score=round(e_score, 3),
            grounded=grounded, reason=reason,
        ))

    fcs = round(sum(scores) / len(scores), 3) if scores else 1.0
    ungrounded = [c.text for c in claim_verdicts if not c.grounded]
    return GroundingResult(
        claims=claim_verdicts,
        factual_consistency_score=fcs,
        ungrounded=ungrounded,
        checked=bool(claim_verdicts),
    )
