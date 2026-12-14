"""Human-in-the-loop review gate (D14) — modeled on OpenAI Codex's approval flow.

Codex never ships a consequential action on the model's say-so: it *proposes*, and
under its approval policy it *escalates to the human*, who can **approve / revise /
reject / give feedback**, and only then does it proceed. Cyrex applies the same
discipline to the two consequential things an LLM forensic tool does: **assert a fact
in a legal narrative**, and **generate a legal artifact** (FIR / court report).

Policy (env `CYREX_REVIEW_POLICY`, mirrors Codex's modes):

    strict      → a human must approve before ANY legal artifact, and whenever
                  grounding flags a claim.                (Codex: "untrusted")
    on-failure  → escalate to a human only when verification FAILS or adversarial
                  content is detected.  [default]         (Codex: "on-failure")
    on-request  → escalate only when the agent explicitly asks.
    never       → autonomous; auto-strip unverified claims, never ask.

"Refusing to narrate is a correct outcome" (WP3 routing note): when review is
required and no human is present, the SAFE answer (unverified claims removed) is
what renders, clearly marked pending review — never the unverified narrative.
"""
from __future__ import annotations

import os
from enum import Enum
from typing import Optional

from pydantic import BaseModel


class ReviewPolicy(str, Enum):
    STRICT = "strict"
    ON_FAILURE = "on-failure"
    ON_REQUEST = "on-request"
    NEVER = "never"


def current_policy() -> ReviewPolicy:
    raw = str(os.environ.get("CYREX_REVIEW_POLICY", "on-failure")).strip().lower()
    try:
        return ReviewPolicy(raw)
    except ValueError:
        return ReviewPolicy.ON_FAILURE


class ReviewOption(str, Enum):
    APPROVE = "approve"   # accept the answer/artifact as-is (human takes accountability)
    REVISE = "revise"     # accept the safe version (unverified claims stripped)
    REJECT = "reject"     # withhold the narrative; deterministic findings only


class ReviewRequest(BaseModel):
    """A Codex-style approval prompt surfaced to the officer before finalizing."""
    reason: str
    severity: str                       # LOW | MEDIUM | HIGH
    is_legal_artifact: bool = False
    flagged_claims: list[str] = []      # claim texts that failed grounding
    safe_answer: str = ""               # answer with unverified claims removed
    original_answer: str = ""
    options: list[ReviewOption] = [ReviewOption.APPROVE, ReviewOption.REVISE, ReviewOption.REJECT]
    scope_note: str = (
        "Verification confirms claims are SUPPORTED BY THE EVIDENCE, not that the "
        "investigative conclusion is correct — that remains the officer's judgment."
    )


class ReviewDecision(BaseModel):
    choice: ReviewOption
    reviewer: str = "officer"
    note: str = ""


def _strip_unverified(answer: str, flagged: list[str]) -> str:
    """Remove flagged claim sentences; append an explicit withholding notice."""
    safe = answer
    for claim in flagged:
        safe = safe.replace(claim, "")
    safe = " ".join(safe.split()).strip()
    if flagged:
        safe += (
            f"\n\n> ⚠ **{len(flagged)} claim(s) withheld pending human review** — they "
            "could not be verified against the uploaded evidence."
        )
    return safe


def assess(
    answer: str,
    *,
    grounding=None,                    # trust.grounding.GroundingResult | None
    is_legal_artifact: bool = False,
    adversarial_found: bool = False,
    policy: Optional[ReviewPolicy] = None,
) -> Optional[ReviewRequest]:
    """Decide whether a human must review before this output is finalized.

    Returns a ReviewRequest (escalate) or None (auto-proceed).
    """
    policy = policy or current_policy()
    if policy == ReviewPolicy.NEVER:
        return None

    flagged = list(getattr(grounding, "ungrounded", []) or [])
    grounding_failed = bool(getattr(grounding, "checked", False)) and bool(flagged)

    triggers: list[str] = []
    severity = "LOW"

    if grounding_failed:
        triggers.append(f"{len(flagged)} claim(s) failed grounding verification")
        severity = "HIGH"
    if adversarial_found:
        triggers.append("adversarial content detected in evidence")
        severity = "HIGH"
    if is_legal_artifact and policy == ReviewPolicy.STRICT:
        triggers.append("legal artifact (FIR/report) requires sign-off")
        severity = "HIGH" if severity == "LOW" else severity

    # on-request escalates only on explicit adversarial/failure signals (handled above);
    # a clean answer with no triggers proceeds automatically under every policy.
    if not triggers:
        return None
    if policy == ReviewPolicy.ON_REQUEST and not (grounding_failed or adversarial_found):
        return None

    return ReviewRequest(
        reason="; ".join(triggers),
        severity=severity,
        is_legal_artifact=is_legal_artifact,
        flagged_claims=flagged,
        safe_answer=_strip_unverified(answer, flagged),
        original_answer=answer,
    )


def apply_decision(request: ReviewRequest, decision: ReviewDecision) -> str:
    """Resolve the human's choice into the text that becomes authoritative."""
    if decision.choice == ReviewOption.APPROVE:
        note = f"\n\n> ✅ Reviewed and approved by {decision.reviewer}." + (
            f" Note: {decision.note}" if decision.note else "")
        return request.original_answer + note
    if decision.choice == ReviewOption.REJECT:
        return (
            "The narrative synthesis failed human review and was withheld. "
            "Only the deterministic findings (IOCs, risk score, matched laws) stand."
            + (f"\n\n> Reviewer note: {decision.note}" if decision.note else "")
        )
    # REVISE (default safe path)
    return request.safe_answer + (
        f"\n\n> ✏️ Revised per {decision.reviewer}." if decision.reviewer else "")
