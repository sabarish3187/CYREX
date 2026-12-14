"""WP8 — deterministic grounding rubrics (offline, no LLM).

Rubrics 1 (structural) and 2 (resolvable) are pure Python and must catch the
fabrication class with no model at all. Rubric 3 (entailment) is exercised by the
LLM-backed `evals/run.py --suite grounding`; here we prove the deterministic floor.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trust.grounding import RefIndex, grade_answer  # noqa: E402


def _index(tmp_path) -> tuple[RefIndex, str]:
    f = tmp_path / "evidence.log"
    f.write_text(
        "line one nothing here\n"
        "2026-03-04 attacker IP 45.12.34.56 connected to host\n"
        "line three unrelated\n"
    )
    return RefIndex().add(1, str(f)), str(f)


def test_fabricated_ioc_is_flagged_without_llm(tmp_path):
    index, _ = _index(tmp_path)
    # 203.0.113.99 does NOT appear in the cited span (line 2 has 45.12.34.56).
    answer = "The server 203.0.113.99 was the source of the attack. [E1:2]"
    res = grade_answer(answer, index, judge=None)   # no entailment model
    assert res.ungrounded, "fabricated IOC not caught by rubric 2"


def test_uncited_indicator_is_flagged(tmp_path):
    index, _ = _index(tmp_path)
    answer = "The attacker used 45.12.34.56 as a relay."   # no citation at all
    res = grade_answer(answer, index, judge=None)
    assert res.ungrounded, "uncited indicator claim not caught by rubric 1"


def test_grounded_literal_claim_passes_rubrics_1_2(tmp_path):
    index, _ = _index(tmp_path)
    # Token present in the cited span; with judge=None, entailment is UNKNOWN and
    # must NOT fail the claim (graceful degradation), so it stays grounded.
    answer = "The address 45.12.34.56 appears in the log. [E1:2]"
    res = grade_answer(answer, index, judge=None)
    assert not res.ungrounded, f"grounded claim wrongly flagged: {res.ungrounded}"


def test_citation_trailing_after_period_is_not_orphaned(tmp_path):
    index, _ = _index(tmp_path)
    answer = "The address 45.12.34.56 is present. [E1:2]"
    res = grade_answer(answer, index, judge=None)
    # One claim, keeps its citation, passes rubrics 1-2.
    assert len(res.claims) == 1 and res.claims[0].citations == ["E1:2"]
    assert not res.ungrounded
