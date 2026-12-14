"""
JSON Evidence Reader for CyberWing.
Handles structured JSON evidence types:
  - Social media impersonation metadata
  - Crypto transaction trails
  - Generic JSON incident data

Extracts IOCs, entities, and structured narrative for Qdrant indexing.
"""
import json
import re
from pathlib import Path
from typing import Any, Dict, List


# IOC extraction patterns
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_EMAIL_RE = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
_URL_RE = re.compile(r'https?://[^\s"\'<>]+')
_HASH_RE = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
_WALLET_RE = re.compile(r'\b(?:1[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59}|0x[a-fA-F0-9]{40})\b')
_PHONE_RE = re.compile(r'\b(?:\+91|91)?[6-9]\d{9}\b')


def read_json(path: str) -> dict:
    """
    Parse a JSON evidence file and return structured findings.
    Auto-detects the type of JSON evidence and runs appropriate analysis.
    """
    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}"}

    try:
        content = p.read_text(encoding="utf-8", errors="replace")
        data = json.loads(content)
    except json.JSONDecodeError as e:
        # Graceful: treat as raw text if not valid JSON
        return {
            "error": f"Invalid JSON: {e}",
            "raw_text": Path(path).read_text(encoding="utf-8", errors="replace")[:5000],
            "events": [],
            "iocs": [],
        }
    except Exception as e:
        return {"error": str(e), "events": [], "iocs": []}

    result = {
        "filename": p.name,
        "format": "JSON",
        "record_type": _detect_json_type(data),
        "raw_text": content[:50000],
        "events": [],
        "iocs": [],
        "entities": {},
        "findings": {},
    }

    # Extract all IOCs from JSON text representation
    flat_text = _flatten_to_text(data)
    result["iocs"] = _extract_iocs_from_text(flat_text)
    result["total_iocs"] = len(result["iocs"])

    # Type-specific analysis
    json_type = result["record_type"]
    if json_type == "social_media_impersonation":
        result["findings"] = _analyze_social_media(data)
    elif json_type == "crypto_transaction":
        result["findings"] = _analyze_crypto_trail(data)
    elif json_type == "case_metadata":
        result["findings"] = _analyze_case_metadata(data)
    else:
        result["findings"] = _analyze_generic_json(data)

    # Build narrative text for RAG indexing
    result["narrative"] = _build_narrative(result)
    result["attack_phases_detected"] = result["findings"].get("attack_phases", [])

    return result


def _detect_json_type(data: Any) -> str:
    """Detect the type of JSON evidence."""
    if not isinstance(data, dict):
        return "generic"
    keys = {k.lower() for k in data.keys()}
    
    if "suspect_profiles" in keys or "reported_platform" in keys or "evidence_messages" in keys:
        return "social_media_impersonation"
    if "currency" in keys or "trace" in keys or "wallet" in keys or "btc" in str(data).lower():
        return "crypto_transaction"
    if "case_id" in keys or "victim" in keys:
        return "case_metadata"
    if "logs" in keys or "events" in keys or "records" in keys:
        return "log_data"
    return "generic"


def _flatten_to_text(obj: Any, depth: int = 0) -> str:
    """Recursively flatten JSON to a single text blob for IOC extraction."""
    if depth > 10:
        return str(obj)
    if isinstance(obj, dict):
        parts = []
        for k, v in obj.items():
            parts.append(f"{k}: {_flatten_to_text(v, depth+1)}")
        return " | ".join(parts)
    if isinstance(obj, list):
        return " ".join(_flatten_to_text(item, depth+1) for item in obj)
    return str(obj)


def _extract_iocs_from_text(text: str) -> List[Dict[str, str]]:
    """Extract all IOC types from a text blob."""
    iocs = []
    
    for ip in set(_IP_RE.findall(text)):
        # Skip obviously non-global IPs for severity
        is_private = ip.startswith(("10.", "192.168.", "127.", "172.16.", "172.17."))
        iocs.append({"type": "ipv4", "value": ip, "severity": "LOW" if is_private else "HIGH"})

    for email in set(_EMAIL_RE.findall(text)):
        iocs.append({"type": "email", "value": email, "severity": "MEDIUM"})

    for url in set(_URL_RE.findall(text)):
        iocs.append({"type": "url", "value": url, "severity": "HIGH"})

    for wallet in set(_WALLET_RE.findall(text)):
        iocs.append({"type": "crypto_wallet", "value": wallet, "severity": "HIGH"})

    for phone in set(_PHONE_RE.findall(text)):
        iocs.append({"type": "phone_number", "value": phone, "severity": "MEDIUM"})

    return iocs


def _analyze_social_media(data: dict) -> dict:
    """Analyze social media impersonation evidence."""
    findings = {
        "attack_type": "Social Media Impersonation / Identity Fraud",
        "attack_phases": ["Initial Access (Phishing)", "Collection (Identity Impersonation)"],
        "severity": "HIGH",
        "victim": data.get("victim", "Unknown"),
        "platform": data.get("reported_platform", "Unknown"),
        "suspect_count": len(data.get("suspect_profiles", [])),
        "suspect_profiles": data.get("suspect_profiles", []),
        "evidence_messages": data.get("evidence_messages", []),
        "fraud_indicators": [],
        "applicable_laws": [
            "IT Act 2000 - Section 66D (identity theft/cheating by personation)",
            "IPC Section 420 (Cheating)",
        ],
    }

    # Check messages for financial fraud indicators
    messages = data.get("evidence_messages", [])
    for msg in messages:
        content = msg.get("content", "").lower()
        if any(k in content for k in ["gpay", "paytm", "upi", "bank", "rs", "money", "pay", "transfer"]):
            findings["fraud_indicators"].append(f"Financial solicitation detected: '{msg.get('content', '')[:100]}'")
        if any(k in content for k in ["aadhar", "pan", "otp", "password", "credentials"]):
            findings["fraud_indicators"].append(f"Credential/PII solicitation: '{msg.get('content', '')[:100]}'")

    findings["summary"] = (
        f"Social media impersonation case on {findings['platform']}. "
        f"Victim: {findings['victim']}. "
        f"{findings['suspect_count']} fake profile(s) detected. "
        f"{len(findings['fraud_indicators'])} financial fraud indicator(s) in messages."
    )
    return findings


def _analyze_crypto_trail(data: dict) -> dict:
    """Analyze cryptocurrency transaction trail."""
    findings = {
        "attack_type": "Cryptocurrency-based Extortion / Ransomware Payment",
        "attack_phases": ["Impact (Ransomware/Extortion)", "Exfiltration (Crypto Payment)"],
        "severity": "CRITICAL",
        "currency": data.get("currency", "Unknown"),
        "case_name": data.get("case_name", "Unknown"),
        "target_address": data.get("target_address", ""),
        "transaction_hops": len(data.get("trace", [])),
        "trace": data.get("trace", []),
        "mixing_detected": False,
        "applicable_laws": [
            "IT Act 2000 - Section 66C (identity theft)",
            "IT Act 2000 - Section 43A (data protection failure)",
            "Prevention of Money Laundering Act (PMLA)",
        ],
    }

    # Check for mixing/tumbling (obfuscation)
    trace = data.get("trace", [])
    for hop in trace:
        addr = str(hop.get("to", "") + hop.get("from", "")).lower()
        if "mixer" in addr or "tumbl" in addr:
            findings["mixing_detected"] = True
            findings["attack_phases"].append("Defense Evasion (Crypto Mixing)")

    total_value = sum(float(h.get("amount", 0)) for h in trace)
    findings["total_value"] = total_value
    findings["summary"] = (
        f"Crypto extortion trail ({findings['currency']}). "
        f"Case: {findings['case_name']}. "
        f"{findings['transaction_hops']} transaction hops traced. "
        f"Total: {total_value:.4f} {findings['currency']}. "
        f"Mixing/tumbling: {'DETECTED' if findings['mixing_detected'] else 'Not detected'}."
    )
    return findings


def _analyze_case_metadata(data: dict) -> dict:
    """Analyze generic case metadata JSON."""
    findings = {
        "attack_type": "Cyber Crime Case Record",
        "attack_phases": [],
        "severity": "MEDIUM",
        "case_id": data.get("case_id", "N/A"),
        "victim": data.get("victim", "Unknown"),
        "entities_extracted": {},
    }
    flat = _flatten_to_text(data)
    if any(k in flat.lower() for k in ["phishing", "fraud", "scam", "impersonation"]):
        findings["attack_phases"].append("Initial Access (Phishing/Social Engineering)")
    if any(k in flat.lower() for k in ["ransomware", "encrypt", "extort"]):
        findings["attack_phases"].append("Impact (Ransomware/Extortion)")
        findings["severity"] = "CRITICAL"
    findings["summary"] = f"Case {findings['case_id']}: Victim {findings['victim']}. Phases: {', '.join(findings['attack_phases']) or 'Unclassified'}."
    return findings


def _analyze_generic_json(data: Any) -> dict:
    """Generic JSON analysis fallback."""
    flat = _flatten_to_text(data)
    findings = {
        "attack_type": "JSON Evidence (Unclassified)",
        "attack_phases": [],
        "severity": "LOW",
        "character_count": len(flat),
    }
    # Pattern-based severity bump
    if any(k in flat.lower() for k in ["malware", "exploit", "ransomware", "c2", "command and control"]):
        findings["severity"] = "HIGH"
        findings["attack_phases"].append("Malware Activity Detected")
    findings["summary"] = f"Generic JSON evidence file. {len(flat)} characters of data."
    return findings


def _build_narrative(result: dict) -> str:
    """Build a narrative text blob for RAG/Qdrant indexing."""
    parts = [
        f"JSON EVIDENCE FILE: {result['filename']}",
        f"Type: {result['record_type']}",
    ]
    findings = result.get("findings", {})
    if findings.get("summary"):
        parts.append(f"Summary: {findings['summary']}")
    if findings.get("attack_type"):
        parts.append(f"Attack Type: {findings['attack_type']}")
    if findings.get("severity"):
        parts.append(f"Severity: {findings['severity']}")
    if findings.get("applicable_laws"):
        parts.append(f"Applicable Laws: {', '.join(findings['applicable_laws'])}")
    iocs = result.get("iocs", [])
    if iocs:
        parts.append(f"IOCs ({len(iocs)}): " + ", ".join(f"{i['type']}:{i['value']}" for i in iocs[:20]))
    parts.append(f"\nRaw Data:\n{result.get('raw_text', '')[:5000]}")
    return "\n".join(parts)
