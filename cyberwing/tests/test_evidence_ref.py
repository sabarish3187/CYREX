"""WP2 acceptance — every Fact's ref resolves to a span containing its value.

For every fact extracted across ALL sample evidence:
    resolve(fact.ref)  must literally contain  fact.value
Zero exceptions. This is the property the whole trust layer stands on.
"""
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from retrieval.evidence_ref import (  # noqa: E402
    EvidenceRef,
    contains,
    extract_facts_from_file,
    resolve,
    verify_integrity,
)

SAMPLE_DIR = _ROOT.parent / "sample_evidence"


def _fixtures():
    if not SAMPLE_DIR.exists():
        return []
    return sorted(p for p in SAMPLE_DIR.iterdir() if p.is_file() and not p.name.startswith("."))


@pytest.mark.parametrize("case", _fixtures(), ids=lambda p: p.name)
def test_every_fact_ref_resolves_to_its_value(case):
    facts = extract_facts_from_file(str(case), file_id=case.stem, file_index=1)
    # Not every fixture has IOCs (that's fine), but the ones that do must all resolve.
    for f in facts:
        span = resolve(f.ref)
        assert f.value.lower() in span.lower(), (
            f"{case.name}: {f.type}={f.value!r} not found in resolved span "
            f"{f.ref.token()} -> {span[:120]!r}"
        )
        assert contains(f.ref, f.value)
        assert verify_integrity(f.ref)  # the file still hashes to the ref's sha256


def test_corpus_has_resolvable_facts():
    """Guard against trivially passing by emitting zero facts."""
    total = 0
    for case in _fixtures():
        total += len(extract_facts_from_file(str(case), file_id=case.stem, file_index=1))
    assert total >= 100, f"expected many resolvable facts across corpus, got {total}"


def test_ref_token_format():
    ref = EvidenceRef(file_id="fb4ccd25", sha256="0" * 64, start=118, end=121, kind="line", file_index=3)
    assert ref.token() == "E3:118-121"
    one = EvidenceRef(file_id="x", sha256="0" * 64, start=5, end=5, file_index=1)
    assert one.token() == "E1:5"
