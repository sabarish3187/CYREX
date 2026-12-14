"""WP8/D14 — human-review gate policy logic (offline, deterministic)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trust.review import (  # noqa: E402
    ReviewDecision,
    ReviewOption,
    ReviewPolicy,
    apply_decision,
    assess,
)


class _G:
    """Stand-in for a GroundingResult."""
    def __init__(self, checked, ungrounded):
        self.checked = checked
        self.ungrounded = ungrounded


def test_clean_answer_auto_proceeds():
    g = _G(True, [])
    assert assess("all good", grounding=g, policy=ReviewPolicy.ON_FAILURE) is None


def test_grounding_failure_escalates():
    g = _G(True, ["The IP 1.2.3.4 is the C2 server."])
    req = assess("The IP 1.2.3.4 is the C2 server.", grounding=g, policy=ReviewPolicy.ON_FAILURE)
    assert req is not None
    assert req.severity == "HIGH"
    assert ReviewOption.APPROVE in req.options
    assert "withheld pending human review" in req.safe_answer


def test_never_policy_never_asks():
    g = _G(True, ["bad claim"])
    assert assess("bad claim", grounding=g, policy=ReviewPolicy.NEVER) is None


def test_strict_reviews_legal_artifact_even_when_clean():
    g = _G(True, [])
    req = assess("FIR draft text", grounding=g, is_legal_artifact=True, policy=ReviewPolicy.STRICT)
    assert req is not None and req.is_legal_artifact


def test_on_failure_skips_clean_legal_artifact():
    g = _G(True, [])
    # on-failure only escalates on failure/adversarial, not merely because it's legal.
    assert assess("FIR draft", grounding=g, is_legal_artifact=True, policy=ReviewPolicy.ON_FAILURE) is None


def test_adversarial_content_escalates():
    g = _G(True, [])
    req = assess("answer", grounding=g, adversarial_found=True, policy=ReviewPolicy.ON_FAILURE)
    assert req is not None and "adversarial" in req.reason


def test_apply_decision_paths():
    g = _G(True, ["bad claim about X"])
    req = assess("Intro. bad claim about X. Outro.", grounding=g, policy=ReviewPolicy.ON_FAILURE)
    approved = apply_decision(req, ReviewDecision(choice=ReviewOption.APPROVE, reviewer="Insp. Rao"))
    assert "approved by Insp. Rao" in approved and "bad claim about X" in approved
    rejected = apply_decision(req, ReviewDecision(choice=ReviewOption.REJECT))
    assert "withheld" in rejected and "deterministic findings" in rejected
    revised = apply_decision(req, ReviewDecision(choice=ReviewOption.REVISE))
    assert "bad claim about X" not in revised
