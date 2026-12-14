"""
Parse common log formats:
- Linux auth.log / syslog (syslog format)
- Apache/Nginx access logs (combined log format)
- Windows Event Log (XML export)
- Generic timestamped logs
Returns structured list of events with deep attack detection.
"""
import re
from pathlib import Path
from datetime import datetime
from typing import Union, Dict, List, Any, Optional
from collections import defaultdict

from tools.web_log_analyzer import analyze_web_log, build_web_analysis_brief


# RFC1918 private IP ranges for lateral movement detection
_RFC1918_RE = re.compile(
    r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|192\.168\.\d{1,3}\.\d{1,3}'
    r'|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b'
)

# Large response threshold: 500 KB
_LARGE_RESPONSE_BYTES = 500_000

# Exfil-related URI patterns
_EXFIL_URI_PATTERNS = re.compile(
    r'(?:dump|export|backup|download|extract|migrate|\.sql|\.zip|\.tar|\.gz|\.bak|\.csv|'
    r'users\?|password|shadow|credentials|database|db_backup|full_backup|'
    r'select\+.*\+from|union\+select)',
    re.IGNORECASE,
)

# Known sensitive file patterns
_SENSITIVE_FILE_RE = re.compile(
    r'(?:/etc/(?:shadow|passwd|sudoers)|id_rsa|\.ssh/|\.env|wp-config|'
    r'config\.php|database\.yml|credentials|secret|\.key|\.pem|'
    r'\.htpasswd|web\.config|applicationhost\.config)',
    re.IGNORECASE,
)


def parse_logs(path: str) -> dict:
    """
    Parse a log file and return structured events with deep attack analysis.
    Auto-detects log format.
    """
    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}", "events": []}

    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return {"error": str(e), "events": []}

    return parse_log_text(content)


def parse_log_text(content: str) -> dict:
    """
    Parse raw log text and return structured events with deep attack analysis.
    Auto-detects log format.
    """
    events = []

    # Detect format and parse
    if re.search(r'<Event xmlns', content):
        events = _parse_windows_event_xml(content)
    elif re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*HTTP/\d', content):
        events = _parse_web_access_log(content)
    else:
        events = _parse_syslog(content)

    # Statistics
    failed_logins = [e for e in events if "failed" in e.get("message", "").lower() or
                     "invalid" in e.get("message", "").lower()]
    unique_ips = list({e.get("source_ip") for e in events if e.get("source_ip")})

    detected_format = _detect_format(content)

    # Deep attack pattern analysis
    attack_findings = _analyze_attack_patterns(events)

    # Track how many lines were unparsed (fallback-captured)
    unparsed_count = sum(1 for e in events if e.get("unparsed_line"))
    total_lines = sum(1 for ln in content.splitlines() if ln.strip())

    ev_slice = [events[i] for i in range(min(2000, len(events)))]
    result: Dict[str, Any] = {
        "format_detected": detected_format,
        "total_events": len(events),
        "total_lines_in_file": total_lines,
        "unparsed_lines": unparsed_count,
        "parse_coverage": f"{((total_lines - unparsed_count) / max(total_lines, 1)) * 100:.1f}%",
        "failed_auth_events": len(failed_logins),
        "unique_source_ips": unique_ips,
        "events": ev_slice,  # M5 Pro: 2K events (was 200)
        "severity_distribution": _count_severity(events),
        "attack_findings": attack_findings,
    }

    # Propagate attack phases from findings
    af_phases = attack_findings.get("attack_phases")
    if isinstance(af_phases, list):
        result["attack_phases_detected"] = af_phases

    # Deep web log analysis (Layer 1+2) for web access logs
    if detected_format == "Web Access Log":
        web_classification = analyze_web_log(events)
        result["web_analysis"] = web_classification
        result["web_analysis_brief"] = build_web_analysis_brief(web_classification)
        # Propagate attack phases from web analysis
        web_phases = []
        for atype in (web_classification.get("attack_types") or []):
            phase = _web_attack_to_mitre_phase(atype)
            if phase:
                web_phases.append(phase)
        if web_phases:
            existing = result.get("attack_phases_detected", [])
            result["attack_phases_detected"] = list(set(existing + web_phases))
        # Re-classify event severity using web analysis insights
        _enhance_web_event_severity(events, web_classification)
        result["severity_distribution"] = _count_severity(events)

    return result


def _parse_syslog(content: str) -> List[Dict[str, Any]]:
    """Parse standard syslog format. NEVER drops a line — unmatched lines get a fallback entry."""
    events = []
    # Standard syslog: "Mar  1 14:22:33 hostname process[pid]: message"
    pattern = re.compile(
        r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'
    )
    # Alternate: "2026-03-01 14:22:33 hostname process: message"
    alt_pattern = re.compile(
        r'(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'
    )
    # Generic timestamped: starts with some timestamp-like pattern
    generic_ts = re.compile(
        r'^(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}[^\s]*)\s+(.*)'
    )

    for line_num, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue

        m = pattern.match(line)
        if m:
            msg = m.group(5)
            events.append({
                "timestamp": m.group(1),
                "host": m.group(2),
                "process": m.group(3),
                "pid": m.group(4),
                "message": msg,
                "source_ip": _extract_ip_from_message(msg),
                "severity": _classify_severity(msg),
            })
            continue

        m = alt_pattern.match(line)
        if m:
            msg = m.group(5)
            events.append({
                "timestamp": m.group(1),
                "host": m.group(2),
                "process": m.group(3),
                "pid": m.group(4),
                "message": msg,
                "source_ip": _extract_ip_from_message(msg),
                "severity": _classify_severity(msg),
            })
            continue

        m = generic_ts.match(line)
        if m:
            msg = m.group(2)
            events.append({
                "timestamp": m.group(1),
                "host": "",
                "process": "",
                "pid": None,
                "message": msg,
                "source_ip": _extract_ip_from_message(msg),
                "severity": _classify_severity(msg),
            })
            continue

        # ── FALLBACK: Never drop a line ──
        # Any non-empty line that doesn't match known formats still gets captured
        events.append({
            "timestamp": "",
            "host": "",
            "process": "",
            "pid": None,
            "message": line,
            "source_ip": _extract_ip_from_message(line),
            "severity": _classify_severity(line),
            "unparsed_line": line_num,
        })

    return events


def _parse_web_access_log(content: str) -> List[Dict[str, Any]]:
    """Parse Apache/Nginx combined log format with response size extraction. NEVER drops a line."""
    events = []
    # Full combined log format: IP ident user [date] "METHOD PATH PROTO" status bytes "referer" "UA"
    pattern = re.compile(
        r'(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+|-)'
        r'(?:\s+"([^"]*)"\s+"([^"]*)")?'
    )
    # Common log format (no referer/UA): IP ident user [date] "METHOD PATH PROTO" status bytes
    clf_pattern = re.compile(
        r'(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+|-)'
    )
    # Minimal: IP [date] "request" status bytes
    minimal_pattern = re.compile(
        r'(\S+)\s+.*?\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+|-)'
    )

    for line_num, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue

        m = pattern.match(line)
        if m:
            status = int(m.group(5))
            raw_bytes = m.group(6)
            response_bytes = int(raw_bytes) if raw_bytes and raw_bytes != '-' else 0
            user_agent = m.group(8) or ""
            path = m.group(4)

            severity = _classify_web_severity(status, response_bytes, path, user_agent)

            events.append({
                "timestamp": m.group(2),
                "source_ip": m.group(1),
                "method": m.group(3),
                "path": path,
                "status_code": status,
                "response_bytes": response_bytes,
                "user_agent": user_agent,
                "message": f"{m.group(3)} {path} -> {status} ({_format_bytes(response_bytes)})",
                "severity": severity,
            })
            continue

        # Try CLF (no UA/referer)
        m = clf_pattern.match(line)
        if m:
            status = int(m.group(5))
            raw_bytes = m.group(6)
            response_bytes = int(raw_bytes) if raw_bytes and raw_bytes != '-' else 0
            path = m.group(4)
            severity = _classify_web_severity(status, response_bytes, path, "")
            events.append({
                "timestamp": m.group(2),
                "source_ip": m.group(1),
                "method": m.group(3),
                "path": path,
                "status_code": status,
                "response_bytes": response_bytes,
                "user_agent": "",
                "message": f"{m.group(3)} {path} -> {status} ({_format_bytes(response_bytes)})",
                "severity": severity,
            })
            continue

        # Try minimal
        m = minimal_pattern.match(line)
        if m:
            request_str = m.group(3)
            parts = request_str.split()
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) > 1 else request_str
            status = int(m.group(4))
            raw_bytes = m.group(5)
            response_bytes = int(raw_bytes) if raw_bytes and raw_bytes != '-' else 0
            severity = _classify_web_severity(status, response_bytes, path, "")
            events.append({
                "timestamp": m.group(2),
                "source_ip": m.group(1),
                "method": method,
                "path": path,
                "status_code": status,
                "response_bytes": response_bytes,
                "user_agent": "",
                "message": f"{method} {path} -> {status} ({_format_bytes(response_bytes)})",
                "severity": severity,
            })
            continue

        # ── FALLBACK: Never drop a line ──
        events.append({
            "timestamp": "",
            "source_ip": _extract_ip_from_message(line),
            "method": "",
            "path": "",
            "status_code": 0,
            "response_bytes": 0,
            "user_agent": "",
            "message": line,
            "severity": _classify_severity(line),
            "unparsed_line": line_num,
        })

    return events


def _classify_web_severity(status: int, response_bytes: int, path: str, user_agent: str) -> str:
    """Classify web event severity based on multiple signals."""
    # Large data response = potential exfiltration
    if response_bytes > _LARGE_RESPONSE_BYTES:
        if _EXFIL_URI_PATTERNS.search(path):
            return "CRITICAL"
        return "HIGH"

    # Sensitive file access
    if _SENSITIVE_FILE_RE.search(path):
        return "CRITICAL"

    # Status-based
    if status in (401, 403):
        return "HIGH"
    if status == 500:
        return "HIGH"

    # Suspicious user agents
    ua_lower = user_agent.lower()
    if any(s in ua_lower for s in ["sqlmap", "nikto", "masscan", "nmap", "dirbuster", "gobuster"]):
        return "HIGH"

    return "INFO"


def _parse_windows_event_xml(content: str) -> List[Dict[str, Any]]:
    """Parse Windows Event Log XML export."""
    import xml.etree.ElementTree as ET
    events = []
    try:
        wrapped = f"<Events>{content}</Events>" if not content.startswith("<Events>") else content
        root = ET.fromstring(wrapped)
        for event in root.findall(".//Event"):
            system = event.find("System")
            if system is not None:
                event_id = system.findtext("EventID", "")
                time_created = system.find("TimeCreated")
                timestamp = time_created.get("SystemTime", "") if time_created is not None else ""
                level = system.findtext("Level", "0")
                events.append({
                    "timestamp": timestamp,
                    "event_id": event_id,
                    "level": level,
                    "message": f"Windows Event ID: {event_id}",
                    "severity": "HIGH" if event_id in ["4625", "4648", "4720", "4728", "7045"] else "INFO"
                })
    except Exception as e:
        events.append({"error": str(e), "message": "XML parse failed", "severity": "INFO"})
    return events


def _extract_ip_from_message(msg: str) -> Optional[str]:
    m = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', msg)
    if m:
        return str(m.group(1))
    return None


def _classify_severity(msg: str) -> str:
    msg_lower = msg.lower()
    if any(k in msg_lower for k in ["failed", "invalid", "error", "denied", "attack", "exploit",
                                     "/etc/shadow", "id_rsa", "mimikatz"]):
        return "HIGH"
    if any(k in msg_lower for k in ["warning", "sudo", "su ", "root", "privilege", "wget", "curl",
                                     "scp", "tar ", "nmap", "useradd", "new user"]):
        return "MEDIUM"
    return "INFO"


def _detect_format(content: str) -> str:
    if re.search(r'<Event xmlns', content): return "Windows Event XML"
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*HTTP/\d', content): return "Web Access Log"
    return "Syslog"


def _count_severity(events: list) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "INFO": 0}
    for e in events:
        sev = e.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _format_bytes(b: int) -> str:
    if b >= 1_048_576:
        return f"{b / 1_048_576:.1f} MB"
    if b >= 1024:
        return f"{b / 1024:.1f} KB"
    return f"{b} B"


# ───────────────────────────────────────────────────────────────
# Deep Attack Pattern Analysis
# ───────────────────────────────────────────────────────────────

def _analyze_attack_patterns(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Deep deterministic analysis of ALL events.
    Detects: brute force + rate, account enumeration, lateral movement (all RFC1918),
    data exfiltration (by volume and sensitive file access), privilege escalation
    (success vs failure), persistence, malware downloads, and more.
    """
    findings: Dict[str, Any] = {
        "brute_force": [],
        "account_enumeration": [],
        "lateral_movement": [],
        "data_exfiltration": [],
        "privilege_escalation": [],
        "persistence": [],
        "malware_download": [],
        "credential_dumping": [],
        "backdoor_users": [],
        "large_data_transfers": [],
        "sensitive_file_access": [],
        "attack_phases": [],
    }

    # Track per-IP metrics
    ip_failures: Dict[str, int] = {}
    ip_invalid_users: Dict[str, int] = {}
    ip_successes: Dict[str, int] = {}
    ip_timestamps: Dict[str, List[str]] = {}
    total_exfil_bytes_val: int = 0

    for e in events:
        msg = e.get("message", "").lower()
        ip = e.get("source_ip", "")
        path = e.get("path", "")
        response_bytes = e.get("response_bytes", 0)
        timestamp = e.get("timestamp", "")

        # ── Brute force tracking ──
        if "failed password" in msg or "authentication failure" in msg:
            fail_val = ip_failures.get(ip, 0)
            ip_failures[ip] = fail_val + 1
            if timestamp:
                ts_list = ip_timestamps.get(ip, [])
                ts_list.append(str(timestamp))
                ip_timestamps[ip] = ts_list
        if "invalid user" in msg:
            fail_val = ip_invalid_users.get(ip, 0)
            ip_invalid_users[ip] = fail_val + 1
            if timestamp:
                ts_list = ip_timestamps.get(ip, [])
                ts_list.append(str(timestamp))
                ip_timestamps[ip] = ts_list

        # ── Successful login tracking ──
        if "accepted password" in msg or "accepted publickey" in msg:
            succ_val = ip_successes.get(ip, 0)
            ip_successes[ip] = succ_val + 1

        # ── Privilege escalation (distinguish success vs attempt) ──
        if "sudo" in msg:
            if "command=" in msg or "allowed" in msg.lower():
                findings["privilege_escalation"].append({
                    "type": "sudo_success",
                    "ip": ip,
                    "timestamp": timestamp,
                    "detail": e.get("message", "")[:200],
                })
            elif "denied" in msg or "not allowed" in msg or "failed" in msg:
                findings["privilege_escalation"].append({
                    "type": "sudo_denied",
                    "ip": ip,
                    "timestamp": timestamp,
                    "detail": e.get("message", "")[:200],
                })
            else:
                findings["privilege_escalation"].append({
                    "type": "sudo_activity",
                    "ip": ip,
                    "timestamp": timestamp,
                    "detail": e.get("message", "")[:200],
                })

        # ── Malware download ──
        if any(x in msg for x in ["wget", "curl http", "download", "/tmp/"]):
            findings["malware_download"].append({
                "ip": ip, "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })

        # ── Backdoor user creation ──
        if "new user" in msg or "useradd" in e.get("process", "").lower():
            findings["backdoor_users"].append({
                "ip": ip, "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })

        # ── Cron/service persistence ──
        if e.get("process", "").lower() in ("cron", "crontab", "systemd"):
            findings["persistence"].append({
                "type": e.get("process", ""),
                "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })
        if any(x in msg for x in ["schtasks", "startup", "autostart", "service install"]):
            findings["persistence"].append({
                "type": "service_install",
                "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })

        # ── Credential dumping ──
        if any(x in msg for x in ["scp", "tar czf", "/etc/shadow", "id_rsa",
                                    "mimikatz", ".ssh/", "credential", "hashdump"]):
            findings["credential_dumping"].append({
                "ip": ip, "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })

        # ── Lateral movement: ALL RFC1918 ranges ──
        if _RFC1918_RE.search(e.get("message", "")):
            if any(x in msg for x in ["nmap", "scan", "lateral", "ssh", "rdp", "smb",
                                        "psexec", "wmic", "winrm"]):
                findings["lateral_movement"].append({
                    "ip": ip, "timestamp": timestamp,
                    "detail": e.get("message", "")[:200],
                })

        # ── Data exfiltration: large response sizes ──
        if response_bytes > _LARGE_RESPONSE_BYTES:
            total_exfil_bytes_val += response_bytes
            entry = {
                "ip": ip,
                "path": path[:200],
                "response_bytes": response_bytes,
                "response_size": _format_bytes(response_bytes),
                "timestamp": timestamp,
                "status_code": e.get("status_code"),
            }
            findings["large_data_transfers"].append(entry)
            # If it's a suspicious path + large response, it's exfiltration
            if _EXFIL_URI_PATTERNS.search(path) or response_bytes > 5_000_000:
                findings["data_exfiltration"].append(entry)
                e["severity"] = "CRITICAL"

        # ── Sensitive file access ──
        if _SENSITIVE_FILE_RE.search(path) or _SENSITIVE_FILE_RE.search(msg):
            findings["sensitive_file_access"].append({
                "ip": ip, "path": path, "timestamp": timestamp,
                "detail": e.get("message", "")[:200],
            })

    # ── Post-processing: brute force with rate analysis ──
    for ip, count in ip_failures.items():
        if count >= 3:
            rate_per_min = _estimate_rate_per_minute(ip_timestamps.get(ip, []))
            compromised = ip in ip_successes
            severity = "CRITICAL" if count >= 10 or rate_per_min > 10 else "HIGH" if count >= 5 else "MEDIUM"
            findings["brute_force"].append({
                "ip": ip,
                "attempts": count,
                "rate_per_minute": float(round(float(rate_per_min), 1)),
                "severity": severity,
                "compromised_after": compromised,
                "success_count": ip_successes.get(ip, 0),
            })

    # ── Account enumeration (many invalid users from single IP) ──
    for ip, count in ip_invalid_users.items():
        if count >= 3:
            findings["account_enumeration"].append({
                "ip": ip,
                "invalid_user_attempts": count,
                "severity": "HIGH" if count >= 5 else "MEDIUM",
            })

    # ── Total exfil volume ──
    if total_exfil_bytes_val > 0:
        findings["total_exfil_bytes"] = total_exfil_bytes_val
        findings["total_exfil_size"] = _format_bytes(total_exfil_bytes_val)

    # ── Build attack phases from findings ──
    phases = set()
    if findings["brute_force"]:
        phases.add("Credential Access (Brute Force)")
    if findings["account_enumeration"]:
        phases.add("Reconnaissance (Account Enumeration)")
    if findings["lateral_movement"]:
        phases.add("Lateral Movement")
    if findings["data_exfiltration"] or findings["large_data_transfers"]:
        phases.add("Data Exfiltration")
    if findings["privilege_escalation"]:
        phases.add("Privilege Escalation")
    if findings["persistence"]:
        phases.add("Persistence")
    if findings["malware_download"]:
        phases.add("Execution (Malware Download)")
    if findings["credential_dumping"]:
        phases.add("Credential Access (Credential Dumping)")
    if findings["backdoor_users"]:
        phases.add("Persistence (Backdoor Account)")
    if findings["sensitive_file_access"]:
        phases.add("Collection (Sensitive File Access)")
    if any(bf.get("compromised_after") for bf in findings["brute_force"] if isinstance(bf, dict)):
        phases.add("Initial Access (Compromised Credentials)")
    
    findings["attack_phases"] = [p for p in phases]

    return findings


def _estimate_rate_per_minute(timestamps: list) -> float:
    """Estimate attempts per minute from a list of timestamp strings."""
    if len(timestamps) < 2:
        return 0.0
    formats = [
        "%b %d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ]
    parsed = []
    for ts in timestamps:
        ts_clean = ts.strip().split(" +")[0].split(" -")[0]  # strip timezone
        for fmt in formats:
            try:
                parsed.append(datetime.strptime(ts_clean, fmt))
                break
            except Exception:
                continue
    if len(parsed) < 2:
        return float(len(timestamps))  # Can't parse, assume 1/sec as fallback
    parsed.sort()
    span_seconds = (parsed[-1] - parsed[0]).total_seconds()
    if span_seconds <= 0:
        return float(len(timestamps)) * 60  # All in same second = very fast
    return (len(timestamps) / span_seconds) * 60


def _web_attack_to_mitre_phase(attack_type: str) -> str:
    """Map web attack types to MITRE ATT&CK phases."""
    mapping = {
        "sql_injection": "Exploitation (SQL Injection)",
        "xss": "Exploitation (Cross-Site Scripting)",
        "command_injection": "Exploitation (Command Injection)",
        "path_traversal": "Exploitation (Path Traversal)",
        "admin_probe": "Reconnaissance (Admin Panel Probing)",
        "info_disclosure": "Reconnaissance (Information Disclosure)",
        "webshell": "Persistence (Web Shell)",
        "scanner": "Reconnaissance (Automated Scanner)",
        "brute_force_web_login": "Credential Access (Web Brute Force)",
        "credential_stuffing": "Credential Access (Credential Stuffing)",
        "high_rate_scanning": "Reconnaissance (High-Rate Scanning)",
    }
    return mapping.get(attack_type, "")


def _enhance_web_event_severity(events: list, web_classification: dict) -> None:
    """Re-classify event severity based on web analysis findings."""
    suspicious_paths = {p["path"] for p in web_classification.get("suspicious_payloads", [])}
    flagged_ips = {f["ip"] for f in web_classification.get("burst_analysis", {}).get("flagged_ips", [])}
    brute_ips = set(web_classification.get("login_analysis", {}).get("top_failure_ips", {}).keys())

    for e in events:
        path = e.get("path", "")
        ip = e.get("source_ip", "")
        status = e.get("status_code", 0)

        if path in suspicious_paths:
            e["severity"] = "HIGH"
        elif ip in brute_ips and status in (401, 403):
            e["severity"] = "HIGH"
        elif ip in flagged_ips:
            if e["severity"] == "INFO":
                e["severity"] = "MEDIUM"


def get_summary_for_llm(parse_result: dict) -> str:
    """
    Converts raw parse_result into structured facts for the LLM.
    Python extracts everything. LLM only sees confirmed facts.
    """
    lines = ["LOG ANALYSIS FACTS (extracted by Python — do not invent beyond this):"]
    lines.append(f"Total events parsed: {parse_result['total_events']}")
    lines.append(f"Total lines in file: {parse_result.get('total_lines_in_file', '?')}")
    lines.append(f"Parse coverage: {parse_result.get('parse_coverage', '?')}")
    unparsed = parse_result.get('unparsed_lines', 0)
    if unparsed > 0:
        lines.append(f"WARNING: {unparsed} lines could not be parsed into standard format (still captured as raw)")
    lines.append(f"Failed auth events: {parse_result['failed_auth_events']}")
    lines.append(f"Format: {parse_result['format_detected']}")
    lines.append(f"Severity breakdown: {parse_result['severity_distribution']}")
    lines.append(f"Unique source IPs: {parse_result['unique_source_ips']}")
    lines.append("")

    # ── Attack findings (deep analysis) ──
    af = parse_result.get("attack_findings", {})

    if af.get("attack_phases"):
        lines.append(f"DETECTED ATTACK PHASES: {', '.join(af['attack_phases'])}")
        lines.append("")

    # Brute force with rate
    brute = af.get("brute_force", [])
    if brute:
        lines.append("BRUTE FORCE ATTACKS DETECTED:")
        brute_sorted = sorted(brute, key=lambda x: -int(x.get("attempts", 0)))
        for i in range(min(10, len(brute_sorted))):
            bf = brute_sorted[i]
            comp = " ** COMPROMISED (login succeeded after brute force) **" if bf.get("compromised_after") else ""
            lines.append(f"  IP {bf['ip']}: {bf['attempts']} failed attempts, "
                         f"{bf['rate_per_minute']}/min rate, severity={bf['severity']}{comp}")

    # Account enumeration
    acct_enum = af.get("account_enumeration", [])
    if acct_enum:
        lines.append("ACCOUNT ENUMERATION DETECTED:")
        for ae in acct_enum:
            lines.append(f"  IP {ae['ip']}: {ae['invalid_user_attempts']} invalid user probes")

    # Data exfiltration
    exfil = af.get("data_exfiltration", [])
    large = af.get("large_data_transfers", [])
    if exfil or large:
        lines.append("DATA EXFILTRATION / LARGE TRANSFERS DETECTED:")
        if af.get("total_exfil_size"):
            lines.append(f"  TOTAL DATA VOLUME: {af['total_exfil_size']}")
        seen = set()
        for entry in (exfil + large):
            key = (entry.get("ip"), entry.get("path", "")[:60])
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"  IP {entry.get('ip')}: {entry.get('response_size', '?')} "
                         f"from {entry.get('path', '?')[:100]} "
                         f"(status {entry.get('status_code', '?')})")

    # Sensitive file access
    sensitive = af.get("sensitive_file_access", [])
    if sensitive:
        lines.append("SENSITIVE FILE ACCESS DETECTED:")
        for s in sensitive[:10]:
            lines.append(f"  IP {s.get('ip')}: accessed {s.get('path') or s.get('detail', '')[:100]}")

    # Privilege escalation
    privesc = af.get("privilege_escalation", [])
    if privesc:
        lines.append(f"PRIVILEGE ESCALATION ({len(privesc)} events):")
        for i in range(min(8, len(privesc))):
            pe = privesc[i]
            lines.append(f"  [{pe.get('type', 'sudo')}] {pe.get('detail', '')[:120]}")

    # Lateral movement
    lateral = af.get("lateral_movement", [])
    if lateral:
        lines.append(f"LATERAL MOVEMENT DETECTED ({len(lateral)} events):")
        for i in range(min(6, len(lateral))):
            lm = lateral[i]
            lines.append(f"  {lm.get('detail', '')[:120]}")

    # Malware download
    malware = af.get("malware_download", [])
    if malware:
        lines.append("MALWARE DOWNLOAD COMMANDS:")
        for i in range(min(6, len(malware))):
            m = malware[i]
            lines.append(f"  {m.get('detail', '')[:120]}")

    # Backdoor users
    backdoor = af.get("backdoor_users", [])
    if backdoor:
        lines.append("BACKDOOR USER CREATED:")
        for i in range(min(4, len(backdoor))):
            b = backdoor[i]
            lines.append(f"  {b.get('detail', '')[:120]}")

    # Credential dumping
    cred = af.get("credential_dumping", [])
    if cred:
        lines.append("CREDENTIAL DUMPING:")
        for i in range(min(4, len(cred))):
            c = cred[i]
            lines.append(f"  {c.get('detail', '')[:120]}")

    # Persistence
    persist = af.get("persistence", [])
    if persist:
        lines.append(f"PERSISTENCE ({len(persist)} events):")
        for i in range(min(4, len(persist))):
            p = persist[i]
            lines.append(f"  [{p.get('type', '?')}] {p.get('detail', '')[:120]}")

    # Successful logins (non-findings based)
    events = parse_result.get("events", [])
    success = [e for e in events if "accepted" in e.get("message", "").lower()]
    if success:
        lines.append(f"SUCCESSFUL LOGINS ({len(success)}):")
        for i in range(min(6, len(success))):
            e = success[i]
            lines.append(f"  [{e.get('timestamp','')}] {e.get('source_ip','?')} — {e.get('message','')[:100]}")

    # HIGH severity events summary
    lines.append("")
    lines.append("HIGH/CRITICAL SEVERITY EVENTS:")
    high_events = [e for e in events if e.get("severity") in ("HIGH", "CRITICAL")]
    for i in range(min(100, len(high_events))):
        e = high_events[i]
        lines.append(f"  [{e.get('timestamp','')}] {e.get('source_ip','N/A')} — {e.get('message','')[:120]}")

    # Web access log deep analysis (if available)
    web_brief = parse_result.get("web_analysis_brief")
    if web_brief:
        lines.append("")
        lines.append(web_brief)

    return "\n".join(lines)
