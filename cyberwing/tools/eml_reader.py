"""
EML Email Evidence Reader for CyberWing.
Parses raw .eml files (RFC 2822) and extracts:
  - From/To/Cc/Subject headers
  - Received chain with originating IPs
  - Spoofing indicators (SPF/DKIM/DMARC)
  - Suspicious URLs from body
  - X-Mailer and User-Agent strings
  - Business Email Compromise (BEC) signals
"""
import re
import email
import email.policy
from pathlib import Path
from typing import Dict, List, Any, Optional, Union


# IOC extraction patterns
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_URL_RE = re.compile(r'https?://[^\s"\'<>]+')
_EMAIL_ADDR_RE = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
_DOMAIN_RE = re.compile(r'(?:@|from |domain of )([\w\-\.]+\.[a-z]{2,})', re.IGNORECASE)

# BEC / Phishing keywords
_BEC_PATTERNS = re.compile(
    r'\b(?:urgent|invoice|payment|wire transfer|bank details|updated account|'
    r'confidential|action required|immediate|confirm|deadline|penalty|overdue)\b',
    re.IGNORECASE
)
_CREDENTIAL_PATTERNS = re.compile(
    r'\b(?:password|otp|one.time.pin|aadhar|pan|bank|account number|'
    r'verify your|click here|login|sign in|reset)\b',
    re.IGNORECASE
)


def read_eml(path: str) -> dict:
    """
    Parse a .eml file and return structured forensic findings.
    """
    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}"}

    try:
        raw_content = p.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return {"error": str(e), "events": [], "iocs": []}

    try:
        msg = email.message_from_string(raw_content, policy=email.policy.default)
    except Exception as e:
        full_raw_str = str(raw_content)
        raw_slice = "".join([full_raw_str[i] for i in range(min(5000, len(full_raw_str)))])
        return {"error": f"EML parse failed: {e}", "raw_text": raw_slice}

    full_raw_str = str(raw_content)
    raw_slice = "".join([full_raw_str[i] for i in range(min(50000, len(full_raw_str)))])
    result: Dict[str, Any] = {
        "filename": p.name,
        "format": "EML (Email)",
        "raw_text": raw_slice,
        "headers": {},
        "received_chain": [],
        "originating_ips": [],
        "iocs": [],
        "spoofing_indicators": [],
        "bec_indicators": [],
        "phishing_indicators": [],
        "findings": {},
        "events": [],
        "attack_phases_detected": [],
    }

    # Extract key headers
    result["headers"] = _extract_headers(msg)

    # Parse received chain (most critical for IP tracing)
    result["received_chain"] = _parse_received_chain(msg)
    result["originating_ips"] = _extract_originating_ips(result["received_chain"])

    # Extract body text and URLs
    body_text = _extract_body(msg)
    full_body_str = str(body_text)
    body_slice = "".join([full_body_str[i] for i in range(min(5000, len(full_body_str)))])
    result["body_text"] = body_slice

    # Extract IOCs from full email
    all_text = raw_content
    result["iocs"] = _extract_all_iocs(all_text)

    # Spoofing detection
    result["spoofing_indicators"] = _detect_spoofing(result["headers"], result["received_chain"])

    # BEC / Phishing indicators
    bec_hits = _BEC_PATTERNS.findall(body_text)
    cred_hits = _CREDENTIAL_PATTERNS.findall(body_text)
    if bec_hits:
        result["bec_indicators"] = [f"BEC keyword: '{kw}'" for kw in set(bec_hits)]
    if cred_hits:
        result["phishing_indicators"] = [f"Phishing keyword: '{kw}'" for kw in set(cred_hits)]

    # Build final findings
    result["findings"] = _build_findings(result)
    result["attack_phases_detected"] = result["findings"].get("attack_phases", [])

    # Narrative for Qdrant
    result["narrative"] = _build_narrative(result)

    return result


def _extract_headers(msg) -> dict:
    """Extract key email headers."""
    headers = {}
    important_keys = [
        "from", "to", "cc", "subject", "date", "reply-to",
        "message-id", "x-mailer", "user-agent",
        "x-originating-ip", "x-sender-ip",
        "authentication-results", "dkim-signature",
        "received-spf", "arc-seal",
        "return-path", "content-type",
    ]
    for key in important_keys:
        val = msg.get(key)
        if val:
            headers[key] = str(val).strip()
    return headers


def _parse_received_chain(msg) -> List[dict]:
    """Parse all 'Received' headers into a structured chain (email travels from last to first)."""
    chain = []
    received_headers = msg.get_all("received") or []
    for idx, h in enumerate(reversed(received_headers)):
        raw_h = str(h)
        full_h_str = str(raw_h)
        raw_slice = "".join([full_h_str[i] for i in range(min(300, len(full_h_str)))])
        hop = {
            "hop": idx + 1,
            "raw": raw_slice,
            "ips": _IP_RE.findall(raw_h),
            "from_domain": None,
            "by_domain": None,
            "timestamp": None,
        }
        # Extract from/by domains
        from_match = re.search(r'from\s+([\w\.\-]+)\s*\(', raw_h, re.IGNORECASE)
        by_match = re.search(r'by\s+([\w\.\-]+)\s*(?:with|\()', raw_h, re.IGNORECASE)
        ts_match = re.search(r';\s*(.{10,40}(?:GMT|UTC|[+-]\d{4}))', raw_h, re.IGNORECASE)
        if from_match:
            hop["from_domain"] = from_match.group(1)
        if by_match:
            hop["by_domain"] = by_match.group(1)
        if ts_match:
            hop["timestamp"] = ts_match.group(1).strip()
        chain.append(hop)
    return chain


def _extract_originating_ips(chain: List[dict]) -> List[str]:
    """Extract all unique IPs from the received chain, excluding known mail infrastructure."""
    seen = set()
    ips: List[str] = []
    for hop in chain:
        hop_ips = hop.get("ips", [])
        if isinstance(hop_ips, list):
            for ip in hop_ips:
                ip_str = str(ip)
                if ip_str not in seen and not _is_loopback(ip_str):
                    seen.add(ip_str)
                    ips.append(ip_str)
    return ips


def _is_loopback(ip: str) -> bool:
    return ip.startswith(("127.", "::1", "0.0.0.0"))


def _extract_body(msg) -> str:
    """Extract plain text body from email."""
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    body_parts.append(str(part.get_payload(decode=True) or b"", "utf-8", errors="replace"))
    else:
        try:
            body_parts.append(msg.get_content())
        except Exception:
            payload = msg.get_payload(decode=True)
            if payload:
                body_parts.append(payload.decode("utf-8", errors="replace"))
            else:
                body_parts.append(str(msg.get_payload() or ""))
    return "\n".join(body_parts)


def _extract_all_iocs(text: str) -> List[dict]:
    """Extract all IOC types from the full email text."""
    iocs = []
    for ip in set(_IP_RE.findall(text)):
        if not _is_loopback(ip):
            is_private = ip.startswith(("10.", "192.168.", "172.16."))
            iocs.append({"type": "ipv4", "value": ip, "severity": "LOW" if is_private else "HIGH"})
    for url in set(_URL_RE.findall(text)):
        iocs.append({"type": "url", "value": url[:200], "severity": "HIGH"})
    for email_addr in set(_EMAIL_ADDR_RE.findall(text)):
        iocs.append({"type": "email", "value": email_addr, "severity": "MEDIUM"})
    return iocs


def _detect_spoofing(headers: dict, chain: List[dict]) -> List[str]:
    """Detect common email spoofing indicators."""
    indicators = []
    
    # From vs Return-Path mismatch
    from_h = headers.get("from", "")
    return_path = headers.get("return-path", "")
    from_domain = _get_domain_from_addr(from_h)
    rp_domain = _get_domain_from_addr(return_path)
    if from_domain and rp_domain and from_domain.lower() != rp_domain.lower():
        indicators.append(f"SPOOFING: From domain '{from_domain}' ≠ Return-Path domain '{rp_domain}'")

    # SPF fail/softfail
    spf = headers.get("received-spf", "").lower()
    if "fail" in spf:
        indicators.append(f"SPF FAIL: {headers.get('received-spf', '')[:200]}")
    elif "softfail" in spf:
        indicators.append(f"SPF SOFTFAIL: Sender not authorized but not hard-rejected")

    # DKIM absent
    if "dkim-signature" not in headers:
        indicators.append("DKIM ABSENT: No DKIM signature — cannot verify email integrity")

    # Authentication-Results
    auth_results = headers.get("authentication-results", "").lower()
    if "dmarc=fail" in auth_results:
        indicators.append("DMARC FAIL: Email failed domain alignment checks")

    # Suspicious X-Originating-IP
    orig_ip = headers.get("x-originating-ip", "")
    if orig_ip:
        indicators.append(f"X-Originating-IP: {orig_ip} (sender's real IP logged by mail server)")

    # Reply-to mismatch
    reply_to = headers.get("reply-to", "")
    if reply_to and from_domain:
        rt_domain = _get_domain_from_addr(reply_to)
        if rt_domain and rt_domain.lower() != from_domain.lower():
            indicators.append(f"REPLY-TO MISMATCH: From '{from_domain}' but replies go to '{rt_domain}' — classic BEC indicator")

    return indicators


def _get_domain_from_addr(addr: str) -> Optional[str]:
    """Extract domain from an email address or display-name format."""
    m = _EMAIL_ADDR_RE.search(addr)
    if m:
        parts = m.group(0).split("@")
        return parts[1] if len(parts) == 2 else None
    return None


def _build_findings(result: dict) -> dict:
    """Build consolidated findings from all extracted data."""
    headers = result["headers"]
    spoofing = result["spoofing_indicators"]
    bec = result["bec_indicators"]
    phishing = result["phishing_indicators"]

    attack_phases = []
    severity = "LOW"

    if spoofing:
        severity = "HIGH"
        attack_phases.append("Initial Access (Email Spoofing)")
    if bec:
        severity = "HIGH"
        attack_phases.append("Initial Access (Business Email Compromise)")
    if phishing:
        if severity != "HIGH":
            severity = "MEDIUM"
        attack_phases.append("Initial Access (Phishing)")

    return {
        "attack_type": "Email-Based Attack" if attack_phases else "Email Evidence",
        "attack_phases": attack_phases,
        "severity": severity,
        "from": headers.get("from", "Unknown"),
        "to": headers.get("to", "Unknown"),
        "subject": headers.get("subject", "Unknown"),
        "date": headers.get("date", "Unknown"),
        "spoofing_count": len(spoofing),
        "bec_indicator_count": len(bec),
        "phishing_indicator_count": len(phishing),
        "originating_ip_count": len(result.get("originating_ips", [])),
        "applicable_laws": [
            "IT Act 2000 - Section 66C (Identity Theft)",
            "IT Act 2000 - Section 66D (Cheating by personation using computer)",
            "IPC 420 (Cheating)",
        ] if attack_phases else [],
        "summary": (
            f"Email from {headers.get('from', '?')} to {headers.get('to', '?')}. "
            f"Subject: '{headers.get('subject', '?')}'. "
            f"{len(spoofing)} spoofing indicator(s), "
            f"{len(bec)} BEC indicator(s), "
            f"{len(phishing)} phishing keyword(s). "
            f"Severity: {severity}."
        ),
    }


def _build_narrative(result: dict) -> str:
    """Build narrative for RAG indexing."""
    parts = [
        f"EMAIL EVIDENCE: {result['filename']}",
        f"From: {result['headers'].get('from', 'Unknown')}",
        f"To: {result['headers'].get('to', 'Unknown')}",
        f"Subject: {result['headers'].get('subject', 'Unknown')}",
        f"Date: {result['headers'].get('date', 'Unknown')}",
    ]
    if result["spoofing_indicators"]:
        parts.append("SPOOFING INDICATORS:")
        parts.extend(f"  - {s}" for s in result["spoofing_indicators"])
    if result["bec_indicators"]:
        parts.append("BEC INDICATORS:")
        parts.extend(f"  - {b}" for b in result["bec_indicators"])
    if result["originating_ips"]:
        parts.append(f"Originating IPs: {', '.join(result['originating_ips'])}")
    findings = result.get("findings", {})
    if findings.get("summary"):
        parts.append(f"Summary: {findings['summary']}")
    parts.append(f"\nBody Text:\n{result.get('body_text', '')[:3000]}")
    return "\n".join(parts)
