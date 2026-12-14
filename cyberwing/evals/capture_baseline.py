"""WP0 — behavioural baseline capture.

Runs every fixture in ../sample_evidence/ through the DETERMINISTIC forensic
core (IOC extraction → risk score → law matching — the same functions the
investigate pipeline calls) and snapshots the reproducible findings per case
under evals/baseline/<case>.json.

The LLM narrative is intentionally excluded: it is non-deterministic by design.
What we baseline is the part that MUST be reproducible (Invariant 5): the facts.

Usage:
    python evals/capture_baseline.py            # write snapshots + print table
    python evals/capture_baseline.py --check    # compare against saved, exit 1 on drift
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from tools.ioc_extractor import extract_iocs  # noqa: E402
from tools.law_matcher import match_laws  # noqa: E402
from tools.risk_scorer import score_risk  # noqa: E402

SAMPLE_DIR = _ROOT.parent / "sample_evidence"
BASELINE_DIR = _ROOT / "evals" / "baseline"


def _deterministic_findings(text: str) -> dict:
    """Compute the reproducible findings for one evidence blob.

    Mirrors the pipeline's findings construction (fast_pipeline.py) but omits
    wall-clock timeline data, which is non-deterministic by construction.
    """
    ioc_result = extract_iocs(text)
    iocs = ioc_result.get("iocs", [])
    ipv4 = [i["value"] for i in iocs if i.get("type") in ("ipv4", "ip", "ip_address")]

    risk = score_risk({
        "evidence_lines": [text[:15000]],
        "ips": ipv4[:250],
        "attack_phases_detected": [],
        "iocs": ioc_result,
        "parsed_files": [],
    })
    laws = match_laws({
        "risk_score": risk,
        "iocs": ioc_result,
        "findings": text[:15000],
        "attack_findings": {},
        "attack_phases_detected": [],
    })

    # Only stable, order-normalised fields go into the snapshot.
    ioc_signature = sorted(
        f"{i.get('type')}:{i.get('value')}:{i.get('confidence')}" for i in iocs
    )
    law_sections = sorted(
        law.get("section", "") for law in laws.get("applicable_laws", []) if law.get("section")
    )
    return {
        "ioc_count": len(iocs),
        "iocs": ioc_signature,
        "risk_score": risk.get("score", 0),
        "risk_severity": risk.get("severity", "UNKNOWN"),
        "law_sections": law_sections,
    }


def capture(check: bool = False) -> int:
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    cases = sorted(p for p in SAMPLE_DIR.iterdir() if p.is_file() and not p.name.startswith("."))
    if not cases:
        print(f"[BASELINE] No fixtures found in {SAMPLE_DIR}")
        return 1

    rows: list[tuple] = []
    drift = 0
    for case in cases:
        try:
            text = case.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            print(f"[BASELINE] skip {case.name}: {exc}")
            continue
        findings = _deterministic_findings(text)
        snap_path = BASELINE_DIR / f"{case.stem}.json"

        if check:
            if not snap_path.exists():
                print(f"[DRIFT] no baseline for {case.name}")
                drift += 1
            else:
                saved = json.loads(snap_path.read_text())
                if saved != findings:
                    print(f"[DRIFT] {case.name} deterministic findings changed")
                    drift += 1
        else:
            snap_path.write_text(json.dumps(findings, indent=2, sort_keys=True))

        rows.append((
            case.name[:38],
            findings["ioc_count"],
            f"{findings['risk_score']}/{findings['risk_severity']}",
            len(findings["law_sections"]),
        ))

    print("\n" + "=" * 72)
    print(f"{'CASE':40} {'IOCs':>5} {'RISK':>12} {'LAWS':>6}")
    print("-" * 72)
    for name, n, risk, laws in rows:
        print(f"{name:40} {n:>5} {risk:>12} {laws:>6}")
    print("=" * 72)
    print(f"{len(rows)} cases · baseline at {BASELINE_DIR.relative_to(_ROOT.parent)}")

    if check and drift:
        print(f"\n[FAIL] {drift} case(s) drifted from baseline.")
        return 1
    print("\n[OK] baseline " + ("verified" if check else "captured"))
    return 0


if __name__ == "__main__":
    raise SystemExit(capture(check="--check" in sys.argv))
