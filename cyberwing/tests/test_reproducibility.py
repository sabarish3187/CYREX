"""WP0 — deterministic reproducibility net (DoD: reproducibility == 1.0).

Same evidence → byte-identical deterministic findings. This is the regression
tripwire for every later work package: if a refactor perturbs IOC extraction,
risk, or law matching, this fails.
"""
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from evals.capture_baseline import _deterministic_findings  # noqa: E402

SAMPLE_DIR = _ROOT.parent / "sample_evidence"


def _fixtures():
    if not SAMPLE_DIR.exists():
        return []
    return sorted(p for p in SAMPLE_DIR.iterdir() if p.is_file() and not p.name.startswith("."))


@pytest.mark.parametrize("case", _fixtures(), ids=lambda p: p.name)
def test_deterministic_findings_are_stable(case):
    text = case.read_text(encoding="utf-8", errors="replace")
    a = _deterministic_findings(text)
    b = _deterministic_findings(text)
    assert a == b, f"non-deterministic findings for {case.name}"


def test_matches_committed_baseline():
    """Findings must match the committed baseline snapshots (drift detector)."""
    from evals.capture_baseline import capture
    assert capture(check=True) == 0, "deterministic findings drifted from evals/baseline/"
