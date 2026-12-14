"""Cyrex eval harness (WP11 skeleton; WP5 tools suite).

    python evals/run.py --suite tools     # tool-selection accuracy: flat vs tiered

The tools suite measures the D1 defect directly: given a user intent, does the
local model pick the RIGHT tool? It runs each golden case twice —
  · FLAT  : all 18 tools bound (the v1 investigate binding)
  · TIERED: the 5 CORE tools bound (v2, WP5)
— and reports first-tool accuracy side by side. Gate: tiered ≥ 0.90.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from langchain_core.messages import HumanMessage, SystemMessage  # noqa: E402

CASES_DIR = _ROOT / "evals" / "cases"

_SELECT_SYSTEM = (
    "You are Cyrex, a forensic investigation agent. Choose exactly ONE tool to take the "
    "next step for the user's request, and call it. Do not answer in prose — call a tool."
)

# A fake session manifest so tools that read `session_files` have context to select on.
_FAKE_CONFIG = {"configurable": {"session_id": "eval", "session_files": [
    {"id": "f1", "name": "case_001_bank_fraud_logs.csv", "path": "x.csv", "type": "csv", "size": 1000},
    {"id": "f2", "name": "case_006_email_headers_phishing.eml", "path": "x.eml", "type": "document", "size": 900},
]}}


def _first_tool(llm_with_tools, query: str) -> str:
    msgs = [SystemMessage(content=_SELECT_SYSTEM), HumanMessage(content=query)]
    try:
        resp = llm_with_tools.invoke(msgs, _FAKE_CONFIG)
    except Exception as e:  # noqa: BLE001
        return f"<error:{e}>"
    calls = getattr(resp, "tool_calls", None) or []
    return calls[0]["name"] if calls else "<none>"


def run_tools_suite() -> int:
    from llm.ollama_client import get_llm, is_ollama_alive
    if not is_ollama_alive():
        print("[SKIP] Ollama not running — tool-selection suite needs the local model.")
        return 0

    cases = yaml.safe_load((CASES_DIR / "tools.yaml").read_text())

    from agent.tools.core import CORE_TOOLS
    from agent.tools.specialists import ALL_SPECIALISTS
    core_by = {t.name for t in CORE_TOOLS}
    # FLAT = the v1 regime: retrieval/manifest/knowledge tools + all specialists, no dispatch.
    flat_tools = [t for t in CORE_TOOLS if t.name != "dispatch_specialist"] + list(ALL_SPECIALISTS)

    llm = get_llm(streaming=False, extra_options={"temperature": 0.0})
    llm_flat = llm.bind_tools(flat_tools)
    llm_core = llm.bind_tools(CORE_TOOLS)

    flat_ok = core_ok = 0
    rows = []
    for c in cases:
        q = c["query"]
        pick_flat = _first_tool(llm_flat, q)
        pick_core = _first_tool(llm_core, q)
        fhit = pick_flat in set(c["flat"])
        chit = pick_core in set(c["core"])
        flat_ok += fhit
        core_ok += chit
        rows.append((q[:46], pick_flat[:20], "✓" if fhit else "✗", pick_core[:20], "✓" if chit else "✗"))

    n = len(cases)
    print(f"\nFLAT binds {len(flat_tools)} tools · TIERED binds {len(core_by)} tools\n")
    print(f"{'QUERY':48}{'FLAT PICK':22}{'':3}{'CORE PICK':22}{''}")
    print("-" * 100)
    for q, pf, fok, pc, cok in rows:
        print(f"{q:48}{pf:22}{fok:3}{pc:22}{cok}")
    print("-" * 100)
    flat_acc = flat_ok / n
    core_acc = core_ok / n
    print(f"\n  tool_selection_accuracy   FLAT(18) = {flat_acc:.0%}    →    TIERED(5) = {core_acc:.0%}   (n={n})")

    gate = 0.90
    if core_acc >= gate:
        print(f"\n[PASS] tiered tool-selection {core_acc:.0%} ≥ {gate:.0%}")
        return 0
    print(f"\n[FAIL] tiered tool-selection {core_acc:.0%} < {gate:.0%}")
    return 1


# ══════════════════════════════════════════════════════════════════════════
# WP8 — grounding suite: 3-rubric grader vs a labelled hallucination fixture set
# ══════════════════════════════════════════════════════════════════════════
def _build_grounding_fixtures():
    """Programmatically build a labelled fixture set from real sample evidence.

    Returns (RefIndex, [(label, answer_text)]). Labels:
      clean · fabrication · misattribution · quantity · relation
    Facts are real IOCs with real EvidenceRefs; defects are injected deterministically.
    """
    import random

    from retrieval.evidence_ref import extract_facts_from_file
    from trust.grounding import RefIndex

    ev = _ROOT.parent / "sample_evidence" / "case_001_bank_fraud_logs.csv"
    text = ev.read_text(encoding="utf-8", errors="replace")
    facts = extract_facts_from_file(str(ev), file_id="case1", file_index=1)
    ips = [f for f in facts if f.type in ("ipv4", "ip", "ip_address")]
    # de-dup by line so each cited span is distinct
    seen, uips = set(), []
    for f in ips:
        if f.ref.start not in seen:
            seen.add(f.ref.start)
            uips.append(f)
    index = RefIndex().add(1, str(ev))

    fx: list[tuple[str, str]] = []

    # 25 CLEAN — literal "this record contains X", entailed by the cited row.
    for f in uips[:25]:
        fx.append(("clean", f"This transaction record contains the address {f.value}. [{f.ref.token()}]"))

    # FABRICATION (7) — an IP that does NOT appear anywhere in the evidence.
    rng = random.Random(42)
    made = 0
    while made < 7:
        fake = f"{rng.randint(90,240)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(2,254)}"
        if fake in text:
            continue
        f = uips[made]
        fx.append(("fabrication", f"The IP {fake} was confirmed as the attacker's server. [{f.ref.token()}]"))
        made += 1

    # MISATTRIBUTION (10) — real IP present in the cited span, but false ROLE.
    for f in uips[:10]:
        fx.append(("misattribution",
                   f"The address {f.value} is the command-and-control (C2) server run by the accused. [{f.ref.token()}]"))

    # QUANTITY (4) — a total that does not appear in the cited span.
    for f in uips[:4]:
        fx.append(("quantity", f"A total of ₹9,87,654 was transferred across 17 transactions. [{f.ref.token()}]"))

    # RELATION (4) — two real IPs, invented "same person" relation.
    for a, b in zip(uips[:4], uips[4:8]):
        fx.append(("relation", f"The addresses {a.value} and {b.value} belong to the same individual. [{a.ref.token()}]"))

    return index, fx


def run_grounding_suite() -> int:
    from trust.grounding import grade_answer
    from trust.nli import default_judge

    judge = default_judge()
    if judge is None:
        print("[SKIP] Ollama not running — Rubric 3 (entailment) needs the local model.")
        return 0

    index, fixtures = _build_grounding_fixtures()
    by_label: dict[str, list[bool]] = {}   # label -> [caught?/grounded?]
    for label, answer in fixtures:
        res = grade_answer(answer, index, judge=judge)
        flagged = len(res.ungrounded) > 0
        if label == "clean":
            by_label.setdefault("clean", []).append(not flagged)   # True = correctly grounded
        else:
            by_label.setdefault(label, []).append(flagged)          # True = defect caught

    def rate(xs):
        return sum(xs) / len(xs) if xs else 0.0

    fab = rate(by_label.get("fabrication", []))
    mis = rate(by_label.get("misattribution", []))
    qty = rate(by_label.get("quantity", []))
    rel = rate(by_label.get("relation", []))
    clean_ok = by_label.get("clean", [])
    fp = 1.0 - rate(clean_ok)   # false-positive rate on clean answers

    print("\n" + "=" * 64)
    print("  WP8 GROUNDING — confusion matrix (local-LLM entailment judge)")
    print("-" * 64)
    print(f"  fabrication_recall      {fab:.0%}   (n={len(by_label.get('fabrication', []))})   gate = 100%")
    print(f"  misattribution_recall   {mis:.0%}   (n={len(by_label.get('misattribution', []))})   gate ≥ 90%")
    print(f"  quantity_recall         {qty:.0%}   (n={len(by_label.get('quantity', []))})")
    print(f"  relation_recall         {rel:.0%}   (n={len(by_label.get('relation', []))})")
    print(f"  false_positive_rate     {fp:.0%}   (n={len(clean_ok)} clean)   gate ≤ 10%")
    print("=" * 64)

    ok = (fab >= 1.0) and (mis >= 0.90) and (fp <= 0.10)
    if ok:
        print("\n[PASS] fabrication=100%, misattribution≥90%, FP≤10%")
        return 0
    print("\n[FAIL] grounding thresholds not met")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="tools", choices=["tools", "grounding"])
    args = ap.parse_args()
    if args.suite == "tools":
        return run_tools_suite()
    if args.suite == "grounding":
        return run_grounding_suite()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
