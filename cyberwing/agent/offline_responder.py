"""Useful local answers when an optional Ollama model is unavailable.

This module never makes a network request.  It turns the bundled attack and
legal knowledge into concise answers and extracts verifiable indicators from
uploaded text, so the product stays useful on an air-gapped workstation.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tools.ioc_extractor import extract_iocs
from tools.log_parser import parse_log_text

_KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge"


def _load_json(name: str) -> dict[str, Any]:
    try:
        return json.loads((_KNOWLEDGE_DIR / name).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _tokens(text: str) -> set[str]:
    return {word for word in text.lower().replace("/", " ").split() if len(word) > 2}


def _best_attack(question: str) -> dict[str, Any] | None:
    query = question.lower()
    query_tokens = _tokens(question)
    best: tuple[int, dict[str, Any]] | None = None
    for attack in _load_json("attack_patterns.json").get("attacks", {}).values():
        haystack = " ".join(
            [
                str(attack.get("title", "")),
                str(attack.get("description", "")),
                " ".join(attack.get("indicators", [])),
            ]
        ).lower()
        score = sum(1 for token in query_tokens if token in haystack)
        score += sum(2 for indicator in attack.get("indicators", []) if indicator.lower() in query)
        if score and (best is None or score > best[0]):
            best = (score, attack)
    return best[1] if best else None


def _matching_laws(question: str) -> list[dict[str, Any]]:
    query = question.lower()
    matches = []
    for law in _load_json("cyber_laws_india.json").get("laws", []):
        if any(keyword.lower() in query for keyword in law.get("keywords", [])):
            matches.append(law)
    return matches[:3]


def build_offline_answer(question: str, previous_findings: str = "") -> str:
    """Answer common investigation questions from bundled local knowledge."""
    attack = _best_attack(question)
    laws = _matching_laws(question)
    lines = ["**Local analysis mode** — answering from Cyrex's bundled offline knowledge base."]

    if attack:
        lines.extend([
            f"\n**{attack.get('title', 'Relevant attack pattern')}**",
            str(attack.get("description", "")),
            f"\n**Impact:** {attack.get('impact', 'Assess affected systems and data exposure.')}",
            f"\n**Immediate action:** {attack.get('mitigation', 'Preserve evidence, contain the affected host, and rotate exposed credentials.')}",
        ])
        if attack.get("legal_ref"):
            lines.append(f"\n**Legal reference:** {attack['legal_ref']}")
    elif laws:
        lines.append("\n**Relevant local legal references:**")
        for law in laws:
            lines.append(f"- {law.get('title')}: {law.get('penalty')}")
    elif previous_findings:
        lines.extend([
            "\nI cannot use a generative model right now, but the latest local investigation result is available.",
            str(previous_findings)[:1800],
        ])
    else:
        lines.extend([
            "\nI can still inspect uploaded evidence, extract IOCs, identify common attack patterns, build timelines, score risk, and map Indian cyber-law references.",
            "\nFor the best local answer, ask about a specific attack, IOC, timestamp, file, or upload the evidence to investigate it.",
        ])
    return "\n".join(lines).strip()


def summarize_text_evidence(question: str, text: str, file_names: list[str]) -> str:
    """Produce a fast, deterministic evidence answer without exposing raw files."""
    sample = text[:120_000]
    lower_sample = sample.lower()
    if any(marker in lower_sample for marker in ("curriculum vitae", "work experience", "professional experience", "technical skills", "education")):
        relevant_lines = [
            line.strip() for line in sample.splitlines()
            if line.strip() and not line.lstrip().startswith("[Retrieved chunk")
        ]
        excerpt = "\n".join(relevant_lines[:40])
        return "\n".join([
            "**Local resume retrieval result** — the complete document was extracted and searched locally.",
            f"\n**Source:** {', '.join(file_names) or 'uploaded resume'}",
            "\n**Relevant retrieved sections:**",
            excerpt or "No readable text was found in the retrieved resume chunks.",
            "\nAsk about a project, employer, skill, date, or education item to retrieve the exact supporting section.",
        ])

    ioc_data = extract_iocs(sample)
    parsed = parse_log_text(sample)
    findings = parsed.get("attack_findings", {}) if isinstance(parsed, dict) else {}
    attack_types = findings.get("attack_types", []) if isinstance(findings, dict) else []
    phases = findings.get("attack_phases", []) if isinstance(findings, dict) else []
    top_iocs = ioc_data.get("iocs", [])[:8]

    lines = [
        "**Local evidence result** — deterministic analysis; no network or cloud service was used.",
        f"\n**Evidence:** {', '.join(file_names) or 'uploaded file'}",
        f"**Parsed:** {parsed.get('total_events', 0)} events from {parsed.get('total_lines_in_file', 0)} non-empty lines.",
        f"**Indicators:** {ioc_data.get('total', 0)} extracted ({ioc_data.get('high_severity_count', 0)} high/critical).",
    ]
    if attack_types:
        lines.append("\n**Detected patterns:** " + ", ".join(map(str, attack_types[:6])))
    if phases:
        lines.append("**ATT&CK phases:** " + ", ".join(map(str, phases[:6])))
    if top_iocs:
        lines.append("\n**Top IOCs:**")
        lines.extend(f"- `{ioc.get('value')}` ({ioc.get('type')}, {ioc.get('severity')})" for ioc in top_iocs)
    else:
        lines.append("\nNo high-confidence IOCs were found by the local extractor. That is not proof that the file is benign.")
    if parsed.get("failed_auth_events"):
        lines.append(f"\n**Authentication failures:** {parsed['failed_auth_events']}")
    lines.append("\n**Next action:** preserve the original file, corroborate the listed indicators in local logs, and use Investigate mode for a full timeline and report.")
    return "\n".join(lines)
