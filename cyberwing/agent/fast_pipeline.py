from __future__ import annotations

"""
Fast analysis pipeline for CyberWing — M5 Pro Edition.

Architecture:
1) Parallel evidence parsing via asyncio (no worker cap)
2) Parallel deterministic correlation (IOCs+timeline → risk+legal)
3) Optional single local LLM pass for narrative polishing
4) Fire-and-forget RAG indexing
"""

import asyncio
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List

from agent.file_paths import resolve_evidence_path
from agent.prompts import WEB_LOG_GUARDRAIL, CYBERWING_PERSONA, RESPONSE_FORMAT_GUARDRAIL
from llm.ollama_client import chat, is_ollama_alive, stream_chat, achat, astream_chat
from tools.csv_reader import read_csv
from tools.eml_reader import read_eml
from tools.ioc_extractor import extract_iocs
from tools.json_reader import read_json
from tools.law_matcher import match_laws
from tools.log_parser import parse_logs, parse_log_text
from tools.pcap_analyzer import analyze_pcap
from tools.pdf_reader import read_pdf
from tools.risk_scorer import score_risk
from tools.timeline_builder import build_timeline
from tools.web_log_analyzer import build_web_analysis_brief
from agent.vector_store import EnterpriseRAG


# ── M5 Pro: No aggressive truncation ────────────────────────
def _trim_text(s: str, limit: int = 15000) -> str:
    """15K limit — saves tokens while keeping full evidence fidelity."""
    if len(s) <= limit:
        return s
    return str(s)[:limit] + "\n...(truncated)"


def _json_dumps(data: Any) -> str:
    return json.dumps(data, default=str, ensure_ascii=False)


def _safe_load_json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


_FAST_LARGE_FILE_BYTES = 5 * 1024 * 1024
_FAST_TOTAL_UPLOAD_BYTES = 8 * 1024 * 1024
_FAST_LOG_LINE_CAP = 4000
_FAST_PREVIEW_CHAR_CAP = 180000
_FAST_TIMELINE_EVENT_CAP = 1200
_FAST_SIGNAL_RE = re.compile(
    r"(error|fail|invalid|denied|forbidden|unauthoriz|sudo|admin|login|auth|password|"
    r"select\b|union\b|drop\b|insert\b|update\b|delete\b|/admin|/wp-admin|/login|"
    r"\.\./|cmd=|curl\b|wget\b|powershell|403\b|401\b|429\b|500\b|sql|xss|exec|root\b)",
    re.IGNORECASE,
)
_FAST_QUESTION_HINTS = (
    "attack type",
    "what attack",
    "which attack",
    "just say",
    "just tell me",
    "only tell me",
    "only say",
    "quick",
    "brief",
    "summary only",
    "tldr",
)


def _uploaded_size_bytes(uploaded_files: List[Dict[str, Any]]) -> int:
    total = 0
    for file_info in uploaded_files:
        try:
            total += int(file_info.get("size") or 0)
        except Exception:
            continue
    return total


def _is_simple_big_log_request(user_message: str) -> bool:
    text = (user_message or "").strip().lower()
    if not text:
        return False
    if any(hint in text for hint in _FAST_QUESTION_HINTS):
        return True
    return any(
        token in text for token in ["attack used", "attack name", "attack kind", "type used"]
    )


def _should_use_fast_profile(uploaded_files: List[Dict[str, Any]], user_message: str) -> bool:
    total_size = _uploaded_size_bytes(uploaded_files)
    has_large_file = any(int(f.get("size") or 0) >= _FAST_LARGE_FILE_BYTES for f in uploaded_files)
    return (has_large_file or total_size >= _FAST_TOTAL_UPLOAD_BYTES) and _is_simple_big_log_request(user_message)


def _read_filtered_log_preview(
    path: Path,
    max_lines: int = _FAST_LOG_LINE_CAP,
    max_chars: int = _FAST_PREVIEW_CHAR_CAP,
) -> str:
    """
    Stream a large log and keep only high-signal lines plus periodic samples.
    This avoids paying full parse cost when the user asked for a narrow answer.
    """
    kept: List[str] = []
    char_count = 0

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, raw_line in enumerate(handle, 1):
                line = raw_line.rstrip("\n")
                if not line.strip():
                    continue

                is_signal = bool(_FAST_SIGNAL_RE.search(line))
                is_sample = line_number <= 250 or line_number % 200 == 0
                if not (is_signal or is_sample):
                    continue

                kept.append(line)
                char_count += len(line) + 1
                if len(kept) >= max_lines or char_count >= max_chars:
                    break
    except Exception:
        return ""

    return "\n".join(kept)


def _empty_timeline() -> Dict[str, Any]:
    return {
        "total_events": 0,
        "key_events_count": 0,
        "timeline": [],
        "events": [],
        "key_events": [],
        "attack_phases_detected": [],
        "phase_distribution": {},
        "kill_chain_summary": "",
        "time_range": {"start": None, "end": None},
    }


def extract_requested_sections(user_message: str) -> List[Dict[str, Any]]:
    sections: List[Dict[str, Any]] = []
    for raw_line in user_message.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9 _/\-?]{1,80}?)\s*\(\s*(\d+)\s*words?\s*\)\s*$", line, re.I)
        if m:
            title = " ".join(m.group(1).split())
            word_count = int(m.group(2))
            if 5 <= word_count <= 1000:
                sections.append({"title": title, "words": word_count})
            continue
        if len(line.split()) <= 5 and not line.startswith("-") and not line.startswith("(") and len(line) < 60:
            title = " ".join(line.split())
            sections.append({"title": title, "words": 300})
    return sections


def _build_contract_instruction(user_message: str, mode: str) -> str:
    requested_sections = extract_requested_sections(user_message)
    if requested_sections:
        lines = [
            "Follow this exact output contract from user prompt:",
            "1) Use the exact section titles and order below.",
            "2) For each section, keep the body close to the requested word count (target +/- 10 words).",
            "3) Do not add extra sections, preface, or postscript.",
            "4) Keep content evidence-grounded and concise.",
            "",
            "Sections:",
        ]
        for s in requested_sections:
            lines.append(f"- {s['title']}: {s['words']} words")
        return "\n".join(lines)

    mode_instruction = {
        "ask": "Answer directly and concisely. Use short paragraphs unless user asks for bullets.",
        "pentest": "Provide a detailed pentest-style response with comprehensive findings when user requests report structure.",
        "investigate": "Provide a thorough forensic response tailored to the exact user question.",
    }.get(mode, "Provide a professional security response tailored to the user question.")
    return (
        "Follow the user prompt's requested style, structure, and length first.\n"
        "If the user does not request a format, keep output concise and practical.\n"
        f"{mode_instruction}"
    )


def _build_agent_operational_context(user_message: str, pipeline_result: Dict[str, Any]) -> str:
    """Build concise investigator guidance so the model behaves like an active analyst, not a report formatter."""
    metrics = pipeline_result.get("metrics", {})
    risk = pipeline_result.get("risk", {})
    timeline = pipeline_result.get("timeline", {})
    iocs = pipeline_result.get("iocs", {})
    parsed_files = pipeline_result.get("parsed_files", [])
    laws = pipeline_result.get("laws", {})
    knowledge_hits = pipeline_result.get("knowledge_hits", [])

    lines: List[str] = []
    lines.append("[AGENT OPERATING DIRECTIVE]")
    lines.append(
        "Act like an investigator conducting a live case review. "
        "Do not just restate the pipeline summary."
    )
    lines.append(
        "Prioritize: 1) what is confirmed, 2) what it likely means, 3) what is still missing, 4) the next best forensic action."
    )

    if parsed_files:
        file_types = [str(f.get("type", "unknown")) for f in parsed_files]
        lines.append(f"- Evidence sources in scope: {', '.join(file_types[:8])}")

    lines.append(
        f"- Current risk posture: {risk.get('severity', 'UNKNOWN')} ({risk.get('score', 0)}/100) "
        f"across {metrics.get('files', 0)} file(s), {metrics.get('events', 0)} event(s), "
        f"and {iocs.get('total', 0)} IOC(s)."
    )

    attack_phases = timeline.get("attack_phases_detected", []) or []
    if attack_phases:
        lines.append(f"- Confirmed attack phases: {', '.join([str(p) for p in attack_phases[:8]])}")
    else:
        lines.append("- No strong multi-stage attack chain is confirmed yet.")

    key_events = timeline.get("key_events", []) or []
    if key_events:
        first_event = key_events[0]
        lines.append(
            "- Lead event to anchor on: "
            f"{first_event.get('timestamp', 'unknown time')} | "
            f"{first_event.get('message', 'no event summary')}"
        )

    gap_checks: List[str] = []
    if not parsed_files:
        gap_checks.append("No evidence files are loaded.")
    if parsed_files and not key_events:
        gap_checks.append("No reliable event chronology has been reconstructed yet.")
    if parsed_files and not iocs.get("iocs"):
        gap_checks.append("No high-confidence IOCs were extracted from current evidence.")
    if parsed_files and not laws.get("applicable_laws"):
        gap_checks.append("Legal mapping is currently thin or not applicable.")
    if parsed_files and not knowledge_hits:
        gap_checks.append("Knowledge-base enrichment did not add strong supporting context.")

    if gap_checks:
        lines.append("- Current evidence gaps:")
        for gap in gap_checks[:4]:
            lines.append(f"  - {gap}")

    next_actions: List[str] = []
    question = (user_message or "").lower()
    if "why" in question or "how" in question:
        next_actions.append("Explain the evidence chain instead of only listing findings.")
    if any(token in question for token in ["which", "what ip", "ioc", "hash", "domain"]):
        next_actions.append("Answer with exact artifacts first, then short interpretation.")
    if any(token in question for token in ["timeline", "when", "sequence"]):
        next_actions.append("Anchor the response on chronology and key timestamps.")
    if parsed_files and any(f.get("type") == "pcap" for f in parsed_files):
        next_actions.append("Correlate network indicators with host or log evidence where possible.")
    if parsed_files and any(f.get("type") in {"pdf", "json", "csv"} for f in parsed_files):
        next_actions.append("Cross-check document and structured-data artifacts against extracted IOCs.")
    if not next_actions:
        next_actions.append("Close with the most useful next forensic step, not generic advice.")

    lines.append("- Response behavior:")
    for action in next_actions[:4]:
        lines.append(f"  - {action}")

    return "\n".join(lines)


def _detect_user_focus(user_message: str) -> Dict[str, bool]:
    text = (user_message or "").lower()
    return {
        "wants_iocs": any(k in text for k in ["ioc", "indicator", "ip", "hash", "domain"]),
        "wants_timeline": any(k in text for k in ["timeline", "sequence", "when", "chronolog"]),
        "wants_risk": any(k in text for k in ["risk", "severity", "score", "critical", "high", "impact"]),
        "wants_legal": any(k in text for k in ["legal", "law", "it act", "cert", "ipc", "dpdp", "compliance"]),
        "wants_remediation": any(k in text for k in ["remediation", "mitigation", "fix", "prevent", "recommend"]),
        "wants_brief": any(k in text for k in ["summary", "brief", "short", "quick", "tldr"]),
    }


def _build_user_priority_evidence_context(user_message: str, pipeline_result: Dict[str, Any]) -> str:
    iocs = pipeline_result.get("iocs", {})
    risk = pipeline_result.get("risk", {})
    timeline = pipeline_result.get("timeline", {})
    laws = pipeline_result.get("laws", {})

    evidence_parts: List[str] = []
    evidence_parts.append("[DETERMINISTIC FINDINGS]")

    evidence_parts.append(f"- RISK LEVEL: {risk.get('severity', 'UNKNOWN')} ({risk.get('score', 0)}/100)")

    phases = timeline.get("attack_phases_detected", [])
    if phases:
        evidence_parts.append(f"- DETECTED ATTACK PHASES: {', '.join(phases)}")

    parsed_files = pipeline_result.get("parsed_files", [])
    has_many_files = len(parsed_files) > 2
    max_iocs = 30 if has_many_files else 150

    ioc_list = iocs.get("iocs", [])
    if ioc_list:
        evidence_parts.append("- EXTRACTED INDICATORS OF COMPROMISE (IOCs):")
        for i, ioc in enumerate(ioc_list[:max_iocs]):
            val = ioc.get("value")
            itype = ioc.get("type", "unknown")
            evidence_parts.append(f"  {i+1}. [{itype.upper()}] {val}")
        if len(ioc_list) > max_iocs:
            evidence_parts.append(f"  ... and {len(ioc_list) - max_iocs} more IOCs (Full list extracted securely)")
    else:
        evidence_parts.append("- [!] No IOCs were extracted by the automatic parser.")

    law_titles = [l.get("title") for l in laws.get("applicable_laws", []) if l.get("title")]
    if law_titles:
        evidence_parts.append(f"- APPLICABLE LEGAL REFS: {', '.join(law_titles)}")

    ips = [i.get("value") for i in ioc_list if i.get("type") == "ipv4"]
    if ips:
        evidence_parts.append("\n[LOCATION LEADS]")
        from tools.ioc_extractor import enrich_ips
        max_ips = 10 if has_many_files else 50
        geo_data = enrich_ips(ips[:max_ips])
        for ip, lead in geo_data.items():
            evidence_parts.append(f"• **{ip}**: {lead}")

    web_analyses = pipeline_result.get("web_analyses", [])
    if web_analyses:
        evidence_parts.append("\n[WEB ACCESS LOG CLASSIFICATION]")
        max_web_logs = 2 if has_many_files else 5
        for wa in web_analyses[:max_web_logs]:
            evidence_parts.append(f"- Attack detected: {wa.get('attack_detected', False)}")
            evidence_parts.append(f"- Anomaly score: {wa.get('anomaly_score', 0)}/100")
            if wa.get("attack_types"):
                evidence_parts.append(f"- Attack types: {', '.join(wa['attack_types'])}")
            evidence_parts.append(f"- Login pattern: {wa.get('login_analysis', {}).get('classification', 'N/A')}")
            evidence_parts.append(f"- Suspicious payloads: {wa.get('suspicious_payload_count', 0)}")
            evidence_parts.append(f"- CONCLUSION: {wa.get('conclusion', 'Analysis complete.')}")

    # M5 Pro: Dropped raw evidence snippets entirely to rely on RAG and deterministic findings.
    
    return "\n\n".join(evidence_parts)


def _build_fallback_chat_response(user_message: str, mode: str, pipeline_result: Dict[str, Any]) -> str:
    """
    Called when the local LLM (Ollama) is unavailable.
    Returns a deterministic, context-aware summary instead of a plain offline notice.
    """
    metrics = pipeline_result.get("metrics", {}) if isinstance(pipeline_result, dict) else {}
    iocs = pipeline_result.get("iocs", {}) if isinstance(pipeline_result, dict) else {}
    timeline = pipeline_result.get("timeline", {}) if isinstance(pipeline_result, dict) else {}
    risk = pipeline_result.get("risk", {}) if isinstance(pipeline_result, dict) else {}

    ioc_list = iocs.get("iocs", []) if isinstance(iocs, dict) else []
    ioc_snippets = []
    for ioc in ioc_list[:5]:
        val = ioc.get("value")
        itype = ioc.get("type")
        if val:
            ioc_snippets.append(f"{itype or 'IOC'}: {val}")

    lines = []
    lines.append("AI model unavailable — providing deterministic summary instead, tailored to your request.")
    if metrics:
        lines.append(f"Files: {metrics.get('files', 0)} | Events: {metrics.get('events', 0)} | IOCs: {iocs.get('total', 0)} | Risk: {risk.get('severity', 'UNKNOWN')} ({risk.get('score', 0)}/100)")
    if ioc_snippets:
        lines.append("Top IOCs: " + "; ".join(ioc_snippets))
    if timeline.get("attack_phases_detected"):
        phases = timeline.get("attack_phases_detected", [])
        lines.append("Attack phases: " + ", ".join(phases[:5]))
    if timeline.get("time_range"):
        tr = timeline.get("time_range", {})
        start = tr.get("start")
        end = tr.get("end")
        if start or end:
            lines.append(f"Timeline range: {start or 'n/a'} → {end or 'n/a'}")

    # Heuristic tailoring to user intent
    low = (user_message or "").lower()
    if any(k in low for k in ["title", "doc", "documentation", "outline"]):
        lines.append("Requested output: titles/outline")
        titles = []
        bases = [
            "Incident Overview",
            "Evidence Collected",
            "IOC Findings",
            "Risk Assessment",
            "Suspect Activity Timeline",
            "Gaps & Unknowns",
            "Legal Considerations",
            "Recommended Actions",
            "Containment & Eradication",
            "Next Steps for Intern"
        ]
        for i, t in enumerate(bases, 1):
            titles.append(f"{i}. {t}")
        lines.extend(titles)
    else:
        lines.append("Next actions:")
        lines.append("- Corroborate the listed IOCs against proxy/DNS/email gateways.")
        lines.append("- If browser history has timestamps, rebuild a simple timeline.")
        lines.append("- Re-run with Ollama online to get a richer narrative, but findings above are ground truth.")

    return "\n".join(lines)


def _knowledge_search(query_text: str, k: int = 10) -> List[Dict[str, str]]:
    """Search knowledge from Qdrant vector store first, fall back to JSON files."""
    results = []
    try:
        from agent.knowledge_seeder import search_knowledge
        qdrant_results = search_knowledge(query_text, k=k)
        for r in qdrant_results:
            content = r.get("content", "")
            meta = r.get("metadata", {})
            results.append({
                "source": f"qdrant:{meta.get('type', 'knowledge')}",
                "path": meta.get("id", ""),
                "text": content[:600],  # M5 Pro: 600 (was 300)
            })
    except Exception as e:
        print(f"[KNOWLEDGE] Qdrant search failed, falling back to JSON: {e}")

    if len(results) < k:
        remaining = k - len(results)
        base = Path("./knowledge")
        if base.exists():
            tokens = {t for t in query_text.lower().split() if len(t) > 2}
            if tokens:
                docs: List[Dict[str, str]] = []

                def walk(obj: Any, source: str, prefix: str = ""):
                    if isinstance(obj, dict):
                        for kk, vv in obj.items():
                            walk(vv, source, f"{prefix}.{kk}" if prefix else kk)
                        return
                    if isinstance(obj, list):
                        for i, item in enumerate(obj):
                            walk(item, source, f"{prefix}[{i}]" if prefix else f"[{i}]")
                        return
                    txt = str(obj).strip()
                    if txt:
                        docs.append({"source": source, "path": prefix, "text": txt})

                for file in sorted(base.glob("*.json")):
                    walk(_safe_load_json_file(file), file.name)

                scored = []
                for d in docs:
                    hay = d["text"].lower()
                    overlap = sum(1 for t in tokens if t in hay)
                    if overlap:
                        scored.append((overlap, d))

                scored.sort(key=lambda x: x[0], reverse=True)
                results.extend([d for _, d in scored[:remaining]])

    return results[:k]


def _parse_single_file(
    file_info: Dict[str, Any],
    cache: Dict[str, Any],
    parse_profile: str = "full",
) -> Dict[str, Any]:
    path = file_info.get("path", "")
    name = file_info.get("name", Path(path).name)
    file_type = file_info.get("type", "unknown")
    resolved_path = resolve_evidence_path(path)

    if not resolved_path:
        return {
            "name": name,
            "path": path,
            "type": file_type,
            "error": f"File not found: {path}",
            "parsed": {},
            "events": [],
            "text_blob": "",
        }

    try:
        stat = os.stat(resolved_path)
        cache_key = f"{resolved_path}:{int(stat.st_mtime)}:{stat.st_size}:{parse_profile}"
    except Exception:
        cache_key = f"{resolved_path}:{parse_profile}"

    if cache_key in cache:
        return cache[cache_key]

    suffix = resolved_path.suffix.lower()

    raw_preview = ""
    if parse_profile == "fast" and suffix in {".log", ".txt", ".auth"}:
        raw_preview = _read_filtered_log_preview(resolved_path)
        parsed = parse_log_text(raw_preview) if raw_preview else {"events": [], "total_events": 0}
    else:
        if suffix in {".log", ".txt", ".auth", ".xml", ".eml"}:
            try:
                raw_preview = resolved_path.read_text(encoding="utf-8", errors="replace")[:200000]
            except Exception:
                raw_preview = ""

        parsed = None

    if parsed is None and (file_type == "log" or suffix in {".log", ".auth", ".xml"}):
        parsed = parse_logs(str(resolved_path))
    elif parsed is None and suffix == ".txt":
        # Route .txt to log parser which handles raw text gracefully
        parsed = parse_logs(str(resolved_path))
    elif parsed is None and (file_type == "csv" or suffix == ".csv"):
        parsed = read_csv(str(resolved_path))
    elif parsed is None and (file_type == "pdf" or suffix == ".pdf"):
        parsed = read_pdf(str(resolved_path))
    elif parsed is None and (file_type == "pcap" or suffix in {".pcap", ".pcapng"}):
        parsed = analyze_pcap(str(resolved_path))
    elif parsed is None and (file_type == "json" or suffix == ".json"):
        parsed = read_json(str(resolved_path))
    elif parsed is None and (file_type == "eml" or suffix in {".eml", ".msg"}):
        parsed = read_eml(str(resolved_path))
    elif parsed is None and (file_type == "image" or suffix in {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff", ".gif"}):
        # OCR + metadata for image evidence
        from tools.image_ocr import extract_text_from_image
        from tools.image_metadata import extract_image_metadata
        ocr_result = extract_text_from_image(str(resolved_path))
        meta_result = extract_image_metadata(str(resolved_path))
        ocr_text = ocr_result.get("text", "")
        raw_preview = ocr_text  # Use OCR text as the text_blob
        flags = meta_result.get("flags", [])
        ioc_hints = ocr_result.get("ioc_hints", [])
        parsed = {
            "events": [],
            "ocr_text": ocr_text,
            "ocr_method": ocr_result.get("method", "none"),
            "word_count": ocr_result.get("word_count", 0),
            "metadata_flags": flags,
            "ai_signatures": meta_result.get("ai_signatures_found", []),
            "has_camera_info": meta_result.get("has_camera_info", False),
            "has_gps": meta_result.get("has_gps", False),
            "ioc_hints": ioc_hints,
            "dimensions": meta_result.get("dimensions"),
        }
        # Synthesize events from OCR content + metadata flags
        for hint in ioc_hints[:10]:
            parsed["events"].append({
                "message": f"IOC in image: [{hint['type'].upper()}] {hint['value']}",
                "severity": "HIGH",
                "mitre_phase": "Collection",
                "source": "image_ocr",
            })
        for flag in flags[:5]:
            parsed["events"].append({
                "message": f"Image forensics: {flag}",
                "severity": "MEDIUM",
                "mitre_phase": "Collection",
                "source": "image_metadata",
            })
        if meta_result.get("ai_signatures_found"):
            parsed["events"].append({
                "message": f"AI-generated image detected: {', '.join(meta_result['ai_signatures_found'][:3])}",
                "severity": "HIGH",
                "mitre_phase": "Defense Evasion",
                "source": "image_metadata",
            })
    elif parsed is None:
        # Generic fallback: try log parser first, then JSON
        try:
            parsed = parse_logs(str(resolved_path))
        except Exception:
            parsed = {"raw_text": raw_preview[:5000], "events": [], "error": "Unknown file format"}

    events = []
    if isinstance(parsed, dict):
        if isinstance(parsed.get("events"), list):
            events = parsed["events"]
        elif isinstance(parsed.get("timeline"), list):
            events = parsed["timeline"]

        # CSV-type parsers don't produce "events" — synthesize them from findings
        if not events and isinstance(parsed, dict):
            log_type = str(parsed.get("log_type", "")).lower()
            # Browser history: suspicious URLs → events
            for entry in (parsed.get("suspicious_urls") or [])[:50]:
                url = entry.get("url") or entry if isinstance(entry, str) else str(entry)
                events.append({
                    "message": f"Suspicious URL visited: {str(url)[:120]}",
                    "severity": "HIGH",
                    "mitre_phase": "Initial Access",
                    "source": "browser_history",
                })
            for url in (parsed.get("malicious_tld_urls") or [])[:20]:
                events.append({
                    "message": f"Malicious TLD domain accessed: {str(url)[:120]}",
                    "severity": "HIGH",
                    "mitre_phase": "Reconnaissance",
                    "source": "browser_history",
                })
            # Transaction fraud → events
            for indicator in (parsed.get("fraud_indicators") or [])[:20]:
                events.append({
                    "message": str(indicator)[:160],
                    "severity": "HIGH",
                    "mitre_phase": "Credential Access",
                    "source": "transaction_log",
                })
            # VoIP CDR → events
            for indicator in (parsed.get("fraud_indicators") or [])[:20]:
                if "VOIP" in str(indicator).upper() or "vishing" in str(indicator).lower():
                    events.append({
                        "message": str(indicator)[:160],
                        "severity": "HIGH",
                        "mitre_phase": "Initial Access (Vishing)",
                        "source": "voip_cdr",
                    })
            # Generic IOC-based events for any CSV with iocs but no events
            if not events:
                for ioc in (parsed.get("iocs") or parsed.get("all_iocs") or [])[:10]:
                    val = ioc.get("value") if isinstance(ioc, dict) else str(ioc)
                    itype = ioc.get("type", "ioc") if isinstance(ioc, dict) else "ioc"
                    sev = ioc.get("severity", "MEDIUM") if isinstance(ioc, dict) else "MEDIUM"
                    events.append({
                        "message": f"IOC detected [{itype.upper()}]: {str(val)[:100]}",
                        "severity": sev,
                        "mitre_phase": "Collection",
                        "source": "csv_analysis",
                    })

    # Build text_blob: prefer raw_preview for txt/eml/log, or narrative for JSON, or string repr
    if raw_preview.strip():
        text_blob = raw_preview.strip()
    elif isinstance(parsed, dict) and parsed.get("narrative"):
        # JSON/EML have a pre-built narrative for RAG
        text_blob = parsed["narrative"]
    else:
        text_blob = _trim_text(str(parsed), 50000)

    # Propagate attack phases from new parsers
    if isinstance(parsed, dict) and parsed.get("attack_phases_detected"):
        parsed.setdefault("attack_phases_detected", parsed["attack_phases_detected"])

    # Malware scan for relevant file types (non-blocking, graceful)
    malware_result = {}
    if suffix in {".exe", ".dll", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                   ".docm", ".xlsm", ".pdf", ".js", ".vbs", ".ps1", ".bat", ".sh",
                   ".elf", ".msi", ".cab", ".scr", ".hta", ".jar"}:
        try:
            from tools.malware_scanner import scan_file
            malware_result = scan_file(str(resolved_path))
            # Add malware scan events
            for threat in malware_result.get("threats_found", [])[:5]:
                events.append({
                    "message": f"Malware scan: {threat}",
                    "severity": "CRITICAL",
                    "mitre_phase": "Execution",
                    "source": "malware_scanner",
                })
        except Exception as e:
            print(f"[MALWARE_SCAN] {name}: {e}")

    result = {
        "name": name,
        "path": path,
        "resolved_path": str(resolved_path),
        "type": file_type or suffix.lstrip("."),
        "parsed": parsed,
        "events": events,
        "text_blob": text_blob,
        "parse_profile": parse_profile,
        "malware_scan": malware_result,
    }
    cache[cache_key] = result
    return result


# ── ASYNC PIPELINE (M5 Pro) ─────────────────────────────────

async def run_fast_pipeline_async(
    uploaded_files: List[Dict[str, Any]],
    session_context: Dict[str, Any],
    user_message: str = "",
) -> Dict[str, Any]:
    """
    Fully async pipeline with parallel stages.
    Stage 1: Parallel file parsing (no worker cap)
    Stage 2: IOCs + Timeline in parallel
    Stage 3: Risk + Laws in parallel (depends on Stage 2)
    Stage 4: Knowledge search + RAG indexing (fire-and-forget)
    """
    import hashlib
    import json
    
    file_cache = session_context.setdefault("_fast_file_cache", {})
    user_message = user_message or str(session_context.get("last_user_message", "") or "")
    parse_profile = "fast" if _should_use_fast_profile(uploaded_files, user_message) else "full"
    total_upload_bytes = _uploaded_size_bytes(uploaded_files)

    # Compute a signature for the uploaded files to check if we can skip the pipeline
    files_sig_data = [
        {"path": f.get("path"), "size": f.get("size"), "profile": parse_profile}
        for f in uploaded_files
    ]
    files_sig = hashlib.md5(json.dumps(files_sig_data, sort_keys=True).encode()).hexdigest()
    
    cached_result = session_context.get("_pipeline_cache_result")
    cached_sig = session_context.get("_pipeline_cache_sig")
    
    # If the files haven't changed, return the instantly cached deterministic findings!
    if cached_result and cached_sig == files_sig:
        print("[FAST_PIPELINE] Using cached deterministic results to bypass rescanning delay.")
        return cached_result

    # ── Stage 1: Parallel file parsing ───────────────────────
    parsed_files: List[Dict[str, Any]] = []
    if uploaded_files:
        tasks = []
        loop = asyncio.get_running_loop()
        for f_to_parse in uploaded_files:
            # Use run_in_executor for better linter compatibility
            def parse_fn(fp=f_to_parse, c=file_cache, profile=parse_profile):
                return _parse_single_file(fp, c, profile)
            tasks.append(loop.run_in_executor(None, parse_fn))
        
        parsed_results = await asyncio.gather(*tasks)
        temp_parsed: List[Dict[str, Any]] = []
        for res in parsed_results:
            if isinstance(res, dict):
                temp_parsed.append(res)
        parsed_files = temp_parsed

        # Restore upload order
        order = {f.get("path", ""): i for i, f in enumerate(uploaded_files)}
        parsed_files.sort(key=lambda x: order.get(x.get("path", ""), 999999))

        # Fire-and-forget RAG indexing
        session_id = session_context.get("id")
        if session_id:
            asyncio.create_task(_index_rag_background(session_id, parsed_files))

    combined_text = "\n\n".join([f.get("text_blob", "") for f in parsed_files])
    combined_events = []
    for f in parsed_files:
        ev = f.get("events", [])
        if isinstance(ev, list):
            combined_events.extend(ev)

    loop = asyncio.get_running_loop()
    ioc_future = loop.run_in_executor(None, extract_iocs, combined_text)
    if combined_events:
        timeline_input = combined_events[:_FAST_TIMELINE_EVENT_CAP] if parse_profile == "fast" else combined_events
        timeline_future = loop.run_in_executor(None, build_timeline, timeline_input)
    else:
        timeline_future = loop.run_in_executor(None, _empty_timeline)

    ioc_result, timeline_dict = await asyncio.gather(ioc_future, timeline_future)
    timeline: Dict[str, Any] = timeline_dict

    # Stage 2.5 removed — deterministic only, zero hallucination.
    # IOCs and timeline are ground-truth from parsers, not LLM-refined.
    ipv4_iocs = [x.get("value") for x in ioc_result.get("iocs", []) if x.get("type") == "ipv4"]


    af_data: dict = {}
    # Aggregate attack phases from both timeline and individual parsed files
    phases_to_dedup: List[str] = []
    tl_phases = timeline.get("attack_phases_detected")
    if isinstance(tl_phases, list):
        phases_to_dedup.extend([str(p) for p in tl_phases if p])

    for f in parsed_files:
        parsed_data = f.get("parsed")
        if isinstance(parsed_data, dict):
            af = parsed_data.get("attack_findings")
            if isinstance(af, dict):
                # Extract phases from attack findings if present
                p_list = af.get("attack_phases", [])
                if isinstance(p_list, list):
                    phases_to_dedup.extend([str(p) for p in p_list if p])

                for key, val in af.items():
                    if isinstance(val, list):
                        if key not in af_data:
                            af_data[key] = []
                        target = af_data[key]
                        if isinstance(target, list):
                            target.extend(val)
                    elif key not in af_data:
                        af_data[key] = val
    
    all_attack_findings = af_data
    all_attack_phases = list(dict.fromkeys(phases_to_dedup))

    # ── Stage 3: Risk + Laws in parallel ─────────────────────
    findings_preview = str(combined_text)[:15000]
    
    risk_input = {
        "evidence_lines": [findings_preview],
        "ips": ipv4_iocs[:250],  # Cap at 250 IPs
        "attack_phases_detected": all_attack_phases,
        "iocs": ioc_result,
        "parsed_files": parsed_files,
    }
    law_input = {
        "risk_score": {},  # placeholder, will be filled after risk completes
        "iocs": ioc_result,
        "findings": findings_preview,  # reuse preview
        "attack_findings": all_attack_findings,
        "attack_phases_detected": all_attack_phases,
    }

    # Risk and laws can run in parallel
    risk_future = loop.run_in_executor(None, score_risk, risk_input)
    law_future = loop.run_in_executor(None, match_laws, law_input)
    
    # Knowledge search with compact query
    if parse_profile == "fast":
        knowledge_future = None
        risk_res, laws_res = await asyncio.gather(risk_future, law_future)
        knowledge_hits_res = []
    else:
        knowledge_query = f"{str(combined_text)[:5000]} {json.dumps(ioc_result, default=str)[:3000]}"
        knowledge_future = asyncio.to_thread(_knowledge_search, knowledge_query, 10)
        risk_res, laws_res, knowledge_hits_res = await asyncio.gather(risk_future, law_future, knowledge_future)
    risk: Dict[str, Any] = risk_res
    laws: Dict[str, Any] = laws_res
    knowledge_hits: List[Dict[str, str]] = knowledge_hits_res

    # Patch law result with actual risk score for accuracy
    laws["risk_context"] = risk

    # Collect web analysis briefs
    web_analyses = []
    has_web_logs = False
    for f in parsed_files:
        parsed = f.get("parsed", {})
        if isinstance(parsed, dict):
            wa = parsed.get("web_analysis")
            if wa:
                has_web_logs = True
                web_analyses.append(wa)

    # Build executive summary
    summary_lines = []
    summary_lines.append("Core facts")
    summary_lines.append(f"- Files analyzed: {len(parsed_files)}")
    summary_lines.append(f"- Total extracted events: {timeline.get('total_events', 0)}")
    summary_lines.append(f"- Total IOCs: {ioc_result.get('total', 0)}")
    summary_lines.append(f"- Risk: {risk.get('severity', 'UNKNOWN')} ({risk.get('score', 0)}/100)")

    if timeline.get("attack_phases_detected"):
        summary_lines.append("Observed phases")
        for phase in list(timeline.get("attack_phases_detected", []))[:15]:
            summary_lines.append(f"- {phase}")

    if laws.get("applicable_laws"):
        summary_lines.append("Potential legal references")
        for law_val in list(laws.get("applicable_laws", []))[:10]:
            summary_lines.append(f"- {law_val.get('title', 'N/A')}")

    for wa in web_analyses:
        web_brief = build_web_analysis_brief(wa)
        if web_brief:
            summary_lines.append("")
            summary_lines.append(web_brief)

    brief = "\n".join(summary_lines)

    result_payload = {
        "parsed_files": parsed_files,
        "combined_text": combined_text,
        "combined_events": combined_events,
        "iocs": ioc_result,
        "risk": risk,
        "timeline": timeline,
        "laws": laws,
        "knowledge_hits": knowledge_hits,
        "brief": brief,
        "has_web_logs": has_web_logs,
        "web_analyses": web_analyses,
        "metrics": {
            "files": len(parsed_files),
            "events": timeline.get("total_events", 0),
            "iocs": ioc_result.get("total", 0),
            "risk_score": risk.get("score", 0),
            "risk_severity": risk.get("severity", "LOW"),
            "session_id": session_context.get("id"),
            "pipeline_profile": parse_profile,
            "total_upload_bytes": total_upload_bytes,
        },
        "session_id": session_context.get("id"),
        "pipeline_profile": parse_profile,
    }
    
    # Save to session cache for follow-ups
    session_context["_pipeline_cache_result"] = result_payload
    session_context["_pipeline_cache_sig"] = files_sig

    # Record IOCs into threat intel DB + check for cross-session correlations (fire-and-forget)
    session_id_str = str(session_context.get("id", ""))
    all_ioc_list = ioc_result.get("iocs", [])
    if session_id_str and all_ioc_list:
        def _do_intel():
            try:
                from tools.threat_intel import record_session_iocs, find_related_cases, check_watchlist
                record_session_iocs(session_id_str, all_ioc_list)
                # Check watchlist hits
                ioc_values = [i.get("value", "") for i in all_ioc_list[:200]]
                watchlist_hits = check_watchlist(ioc_values)
                # Find related cases
                related = find_related_cases(all_ioc_list[:100], session_id_str)
                session_context["_watchlist_hits"] = watchlist_hits
                session_context["_related_cases"] = related
            except Exception as e:
                print(f"[THREAT_INTEL] pipeline integration error: {e}")
        import threading
        threading.Thread(target=_do_intel, daemon=True).start()

    return result_payload


async def _index_rag_background(session_id: str, parsed_files: List[Dict[str, Any]]):
    """Fire-and-forget RAG indexing — runs in background thread."""
    try:
        def _do_index():
            rag = EnterpriseRAG(session_id)
            for f in parsed_files:
                blob = f.get("text_blob", "")
                if blob:
                    rag.index_evidence(blob, file_name=f.get("name"), file_type=f.get("type", "log"))
        await asyncio.to_thread(_do_index)
    except Exception as e:
        print(f"[RAG_BACKGROUND] Index failed (non-blocking): {e}")


# ── SYNC WRAPPER (backward compatibility) ────────────────────

def run_fast_pipeline(
    uploaded_files: List[Dict[str, Any]],
    session_context: Dict[str, Any],
    user_message: str = "",
) -> Dict[str, Any]:
    """Sync wrapper around async pipeline. Use run_fast_pipeline_async directly when possible."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # Already in an async context — run sync fallback
        return _run_fast_pipeline_sync(uploaded_files, session_context, user_message)
    else:
        return asyncio.run(run_fast_pipeline_async(uploaded_files, session_context, user_message))


def _run_fast_pipeline_sync(
    uploaded_files: List[Dict[str, Any]],
    session_context: Dict[str, Any],
    user_message: str = "",
) -> Dict[str, Any]:
    """Pure sync fallback when called from within an existing event loop."""
    import hashlib
    import json
    
    file_cache = session_context.setdefault("_fast_file_cache", {})
    user_message = user_message or str(session_context.get("last_user_message", "") or "")
    parse_profile = "fast" if _should_use_fast_profile(uploaded_files, user_message) else "full"
    total_upload_bytes = _uploaded_size_bytes(uploaded_files)
    
    # Compute signature to bypass
    files_sig_data = [
        {"path": f.get("path"), "size": f.get("size"), "profile": parse_profile}
        for f in uploaded_files
    ]
    files_sig = hashlib.md5(json.dumps(files_sig_data, sort_keys=True).encode()).hexdigest()
    
    cached_result = session_context.get("_pipeline_cache_result")
    cached_sig = session_context.get("_pipeline_cache_sig")
    if cached_result and cached_sig == files_sig:
        print("[FAST_PIPELINE] Using cached deterministic results (sync).")
        return cached_result

    parsed_files: List[Dict[str, Any]] = []
    if uploaded_files:
        with ThreadPoolExecutor(max_workers=5) as ex:  # Capped at 5 to prevent OS file handle exhaustion
            futures = [ex.submit(_parse_single_file, f, file_cache, parse_profile) for f in uploaded_files]
            for fut in as_completed(futures):
                parsed_files.append(fut.result())

        order = {f.get("path", ""): i for i, f in enumerate(uploaded_files)}
        parsed_files.sort(key=lambda x: order.get(x.get("path", ""), 999999))

        session_id = session_context.get("id")
        if session_id:
            try:
                rag = EnterpriseRAG(session_id)
                for f in parsed_files:
                    blob = f.get("text_blob", "")
                    if blob:
                        rag.index_evidence(blob, file_name=f.get("name"), file_type=f.get("type", "log"))
            except Exception as e:
                print(f"[RAG_ERROR] Failed to index evidence: {e}")

    combined_text = "\n\n".join([f.get("text_blob", "") for f in parsed_files])
    combined_events = []
    for f in parsed_files:
        ev = f.get("events", [])
        if isinstance(ev, list):
            combined_events.extend(ev)

    ioc_result = extract_iocs(combined_text)
    ipv4_iocs = [x.get("value") for x in ioc_result.get("iocs", []) if x.get("type") == "ipv4"]

    timeline = build_timeline(combined_events[:_FAST_TIMELINE_EVENT_CAP]) if (parse_profile == "fast" and combined_events) else (
        build_timeline(combined_events) if combined_events else _empty_timeline()
    )

    phases = []
    for f in parsed_files:
        parsed = f.get("parsed", {})
        if isinstance(parsed, dict):
            p = parsed.get("attack_phases_detected")
            if isinstance(p, list):
                phases.extend(p)
    if timeline.get("attack_phases_detected"):
        phases.extend(timeline["attack_phases_detected"])

    af_sync_data: dict = {}
    all_attack_phases = list(dict.fromkeys(phases))
    for f in parsed_files:
        parsed_data = f.get("parsed")
        if isinstance(parsed_data, dict):
            af = parsed_data.get("attack_findings")
            if isinstance(af, dict):
                for key, val in af.items():
                    if isinstance(val, list):
                        if key not in af_sync_data:
                            af_sync_data[key] = []
                        target = af_sync_data[key]
                        if isinstance(target, list):
                            target.extend(val)
                    elif key not in af_sync_data:
                        af_sync_data[key] = val
    all_attack_findings = af_sync_data

    findings_sync = str(combined_text)[:15000]

    risk_input = {
        "evidence_lines": [findings_sync],
        "ips": ipv4_iocs[:250],
        "attack_phases_detected": all_attack_phases,
        "iocs": ioc_result,
        "parsed_files": parsed_files,
    }
    risk = score_risk(risk_input)

    law_input = {
        "risk_score": risk,
        "iocs": ioc_result,
        "findings": findings_sync,
        "attack_findings": all_attack_findings,
        "attack_phases_detected": all_attack_phases,
    }
    laws = match_laws(law_input)

    knowledge_hits = [] if parse_profile == "fast" else _knowledge_search(
        f"{str(combined_text)[:5000]} {json.dumps(risk, default=str)[:3000]}",
        k=10,
    )

    web_analyses = []
    has_web_logs = False
    for f in parsed_files:
        parsed = f.get("parsed", {})
        if isinstance(parsed, dict):
            wa = parsed.get("web_analysis")
            if wa:
                has_web_logs = True
                web_analyses.append(wa)

    summary_lines = []
    summary_lines.append("Core facts")
    summary_lines.append(f"- Files analyzed: {len(parsed_files)}")
    summary_lines.append(f"- Total extracted events: {timeline.get('total_events', 0)}")
    summary_lines.append(f"- Total IOCs: {ioc_result.get('total', 0)}")
    summary_lines.append(f"- Risk: {risk.get('severity', 'UNKNOWN')} ({risk.get('score', 0)}/100)")

    if timeline.get("attack_phases_detected"):
        summary_lines.append("Observed phases")
        for phase in list(timeline.get("attack_phases_detected", []))[:15]:
            summary_lines.append(f"- {phase}")

    if laws.get("applicable_laws"):
        summary_lines.append("Potential legal references")
        for law_val in list(laws.get("applicable_laws", []))[:10]:
            summary_lines.append(f"- {law_val.get('title', 'N/A')}")

    for wa in web_analyses:
        web_brief = build_web_analysis_brief(wa)
        if web_brief:
            summary_lines.append("")
            summary_lines.append(web_brief)

    brief = "\n".join(summary_lines)

    result_payload = {
        "parsed_files": parsed_files,
        "combined_text": combined_text,
        "combined_events": combined_events,
        "iocs": ioc_result,
        "risk": risk,
        "timeline": timeline,
        "laws": laws,
        "knowledge_hits": knowledge_hits,
        "brief": brief,
        "has_web_logs": has_web_logs,
        "web_analyses": web_analyses,
        "metrics": {
            "files": len(parsed_files),
            "events": timeline.get("total_events", 0),
            "iocs": ioc_result.get("total", 0),
            "risk_score": risk.get("score", 0),
            "risk_severity": risk.get("severity", "LOW"),
            "session_id": session_context.get("id"),
            "pipeline_profile": parse_profile,
            "total_upload_bytes": total_upload_bytes,
        },
        "session_id": session_context.get("id"),
        "pipeline_profile": parse_profile,
    }
    
    session_context["_pipeline_cache_result"] = result_payload
    session_context["_pipeline_cache_sig"] = files_sig
    return result_payload


# ── ASYNC LLM DRAFTING ──────────────────────────────────────

async def adraft_final_response(
    user_message: str,
    mode: str,
    pipeline_result: Dict[str, Any],
    previous_findings: str = "",
    conversation_context: str = "",
    tool_context: str = "",
) -> str:
    """Async one-pass local LLM drafting over deterministic brief."""
    system_prompt, prompt, _ = build_final_prompt(
        user_message=user_message,
        mode=mode,
        pipeline_result=pipeline_result,
        previous_findings=previous_findings,
        conversation_context=conversation_context,
        tool_context=tool_context,
    )

    try:
        content = await achat(system_prompt=system_prompt, user_message=prompt)
        content = (content or "").strip()
        if content:
            return content
        return _build_fallback_chat_response(user_message, mode, pipeline_result)
    except Exception:
        return _build_fallback_chat_response(user_message, mode, pipeline_result)


def draft_final_response(
    user_message: str,
    mode: str,
    pipeline_result: Dict[str, Any],
    previous_findings: str = "",
    conversation_context: str = "",
    tool_context: str = "",
) -> str:
    """Sync one-pass local LLM drafting (backward compat)."""
    system_prompt, prompt, _ = build_final_prompt(
        user_message=user_message,
        mode=mode,
        pipeline_result=pipeline_result,
        previous_findings=previous_findings,
        conversation_context=conversation_context,
        tool_context=tool_context,
    )

    try:
        content = chat(system_prompt=system_prompt, user_message=prompt)
        content = (content or "").strip()
        if content:
            return content
        return _build_fallback_chat_response(user_message, mode, pipeline_result)
    except Exception:
        return _build_fallback_chat_response(user_message, mode, pipeline_result)


def _detect_format_instruction(user_message: str) -> str:
    """
    Detect the response format the user is implicitly or explicitly requesting
    and return a concrete, unambiguous format directive for the LLM.
    """
    q = (user_message or "").lower().strip()

    # Steps / procedures
    if any(k in q for k in ["steps", "how do i", "how to", "procedure", "process", "what should i", "guide me", "walk me"]):
        return "FORMAT: Respond with a clear numbered list (1. 2. 3.). Each step on its own line. No long paragraphs."

    # Yes/no questions
    if q.startswith(("is ", "was ", "did ", "does ", "are ", "can ", "could ", "has ", "have ", "should ", "will ", "do ")):
        return "FORMAT: Start with Yes or No. Then give 1-2 sentences of supporting reasoning. Keep it short."

    # Listings
    if any(k in q for k in ["list", "what are the", "show me", "which ", "give me the", "enumerate", "top ", "all the"]):
        return "FORMAT: Respond with bullet points (- item). One item per line. No lengthy prose."

    # Definitions / explanations
    if any(k in q for k in ["what is", "what does", "explain", "define", "describe", "meaning of", "what's", "tell me about"]):
        return "FORMAT: Respond in 2-4 clear sentences of prose. No bullet lists unless multiple items are needed."

    # Summaries
    if any(k in q for k in ["summarize", "summary", "overview", "brief", "tldr", "in short"]):
        return "FORMAT: Write a concise 1-2 paragraph summary. Use plain prose. No bullet lists."

    # Comparisons
    if any(k in q for k in ["compare", "difference", "vs", "versus", "better", "which is"]):
        return "FORMAT: Use a short parallel bullet list or a simple table comparing the key points."

    # Report sections
    if any(k in q for k in ["report", "write a", "draft", "section", "document", "generate a"]):
        return "FORMAT: Use markdown headings (## Section Name) followed by bullet points or short paragraphs for each section."

    # Timeline/sequence
    if any(k in q for k in ["timeline", "sequence", "chronological", "when did", "order of"]):
        return "FORMAT: Present events as a chronological numbered list with timestamps where available."

    # Help/assist
    if any(k in q for k in ["help", "assist", "can you", "could you"]):
        return "FORMAT: Give a direct, brief answer in 2-3 sentences. Offer to elaborate if needed."

    # Default — short and direct
    return "FORMAT: Give a direct, focused answer. Use bullets if listing items, prose if explaining. Keep it concise — no filler text."


def build_final_prompt(
    user_message: str,
    mode: str,
    pipeline_result: Dict[str, Any],
    previous_findings: str = "",
    conversation_context: str = "",
    tool_context: str = "",
) -> tuple[str, str, str]:
    deterministic_context = pipeline_result.get("brief", "")
    knowledge_hits = pipeline_result.get("knowledge_hits", [])
    focus = _detect_user_focus(user_message)

    rag_lines = []
    rag_limit = 10 if any(focus.values()) else 15  # M5 Pro: Increased baseline knowledge hits
    for hit in knowledge_hits:
        if len(rag_lines) >= rag_limit:
            break
        source = hit.get("source", "knowledge")
        path = hit.get("path", "")
        text_val = str(hit.get("text", "")).strip()
        if text_val:
            rag_lines.append(f"[{source}:{path}] {text_val[:300]}")

    # Enterprise RAG: Evidence Retrieval
    session_id = pipeline_result.get("session_id") or pipeline_result.get("metrics", {}).get("session_id")

    if session_id:
        try:
            rag = EnterpriseRAG(session_id)
            k_val = 60 if mode == "investigate" else 40  # M5 Pro: Massive context retrieval
            evidence_chunks = rag.search(user_message, k=k_val)

            if evidence_chunks:
                rag_lines.append("\n[DEEP RETRIEVAL]")
                for doc in evidence_chunks:
                    file_src = doc.metadata.get("file", "unknown")
                    ftype = doc.metadata.get("type", "log")
                    rag_lines.append(f"[{file_src} | {ftype}] {doc.page_content[:300]}")
        except Exception as e:
            print(f"[RAG_ERROR] Retrieval failed: {e}")

    rag_context = "\n".join(rag_lines)

    contract_instruction = _build_contract_instruction(user_message=user_message, mode=mode)
    evidence_context = _build_user_priority_evidence_context(user_message=user_message, pipeline_result=pipeline_result)
    agent_context = _build_agent_operational_context(user_message=user_message, pipeline_result=pipeline_result)
    has_current_evidence = bool(pipeline_result.get("parsed_files"))

    # Token-saving context limits
    if previous_findings:
        prior_limit = 2000 if has_current_evidence else 4000
        prior_context = previous_findings[:prior_limit]
    else:
        prior_context = ""
    prior_context_block = (
        f"Previous findings context (use for continuity with current session):\n{prior_context}\n\n"
        if prior_context
        else ""
    )

    c_slice = str(conversation_context)[:2000]
    e_slice = str(evidence_context)[:6000]
    r_slice = str(rag_context)[:2000]
    a_slice = str(agent_context)[:1800]
    t_slice = str(tool_context)[:2000]

    t_slice_block = f"[LIVE TOOL FINDINGS]\n{t_slice}\n\n" if t_slice else ""

    prompt = (
        f"[RECENT CONVERSATION]\n{c_slice}\n\n"
        f"{prior_context_block}"
        f"[DETERMINISTIC FINDINGS — GROUND TRUTH]\n{deterministic_context}\n\n"
        f"[EVIDENCE FROM FILES]\n{e_slice}\n\n"
        f"[KNOWLEDGE BASE & RAG CHUNKS]\n{r_slice}\n\n"
        f"{t_slice_block}"
        "IMPORTANT: Do not invent IPs, hashes, or findings not present in the data above.\n\n"
        f"==>>> ANALYST INSTRUCTION START (HIGHEST PRIORITY) <<<==\n"
        f"{user_message}\n"
        f"==>>> ANALYST INSTRUCTION END <<<==\n\n"
        "Directly address the Analyst Instruction above using the provided context."
    )
    system_prompt = CYBERWING_PERSONA + (
        "\nYou are analyzing digital forensic evidence as Cyrex. "
        "The evidence has been pre-processed by a deterministic pipeline — treat the DETERMINISTIC FINDINGS as ground truth. "
        "Behave like a live investigator: synthesize, prioritize, test likely interpretations, and guide the next step when useful. "
        "\n\nCRITICAL: Always answer the user's explicit request FIRST. "
        "If they ask 'what IPs were involved?' — answer with the IPs. "
        "If they ask 'summarize' — give a summary. "
        "If they ask a general cybersecurity question — answer from knowledge, don't force-fit the evidence. "
        "If they ask for a format change — follow their custom format entirely. "
        "Never invent findings. If something is not in the evidence, simply say so. "
        "If the evidence is incomplete, say what is confirmed and what still needs validation."
    )
    
    # Actually append the context instructions required for constraint.
    format_instruction = _detect_format_instruction(user_message)
    system_prompt += f"\n\n[FORMATTING INSTRUCTIONS]\n{contract_instruction}\n{format_instruction}"

    if pipeline_result.get("has_web_logs"):
        system_prompt += "\n\n" + WEB_LOG_GUARDRAIL

    # Always inject format guardrail to prevent prompt leakage / enforce clean output
    system_prompt += "\n\n" + RESPONSE_FORMAT_GUARDRAIL

    return system_prompt, prompt, deterministic_context



async def astream_final_response(
    user_message: str,
    mode: str,
    pipeline_result: Dict[str, Any],
    previous_findings: str = "",
    conversation_context: str = "",
    tool_context: str = "",
    model_name: str = "qwen2.5",
):
    """Async streaming from local LLM."""
    system_prompt, prompt, _ = build_final_prompt(
        user_message=user_message,
        mode=mode,
        pipeline_result=pipeline_result,
        previous_findings=previous_findings,
        conversation_context=conversation_context,
        tool_context=tool_context,
    )

    try:
        async for token in astream_chat(system_prompt=system_prompt, user_message=prompt, model_name=model_name):
            if token:
                yield token
    except Exception:
        yield _build_fallback_chat_response(user_message, mode, pipeline_result)


def stream_final_response(
    user_message: str,
    mode: str,
    pipeline_result: Dict[str, Any],
    previous_findings: str = "",
    conversation_context: str = "",
    tool_context: str = "",
):
    """Sync streaming from local LLM (backward compat)."""
    system_prompt, prompt, _ = build_final_prompt(
        user_message=user_message,
        mode=mode,
        pipeline_result=pipeline_result,
        previous_findings=previous_findings,
        conversation_context=conversation_context,
        tool_context=tool_context,
    )

    try:
        for token in stream_chat(system_prompt=system_prompt, user_message=prompt):
            if token:
                yield token
    except Exception:
        yield _build_fallback_chat_response(user_message, mode, pipeline_result)
