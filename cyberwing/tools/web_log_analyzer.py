"""
Deterministic web access log analyzer (Layer 1 + Layer 2).

Provides deep structured analysis of Apache/Nginx access logs:
- Status code intelligence (distribution, anomaly detection)
- Login abuse detection (brute-force, credential stuffing)
- Suspicious URI pattern detection (SQLi, XSS, traversal, shells)
- Burst rate analysis (requests per IP per minute)
- Clean classification output with attack_detected flag

This module ensures the LLM never needs to speculate about web attacks.
If no malicious indicators are found, it explicitly says so.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote


# ---------------------------------------------------------------------------
# 1. Suspicious URI pattern signatures
# ---------------------------------------------------------------------------

SUSPICIOUS_URI_PATTERNS: List[Tuple[str, str, str]] = [
    # (regex_pattern, attack_type, description)
    # Path traversal
    (r'\.\./|\.\.\\', "path_traversal", "Directory traversal attempt"),
    (r'%2e%2e[%/\\]', "path_traversal", "Encoded directory traversal"),
    # SQL injection
    (r"(?:UNION\s+(?:ALL\s+)?SELECT)", "sql_injection", "UNION SELECT injection"),
    (r"(?:SELECT\s+.+\s+FROM\s+)", "sql_injection", "SELECT FROM injection"),
    (r"(?:INSERT\s+INTO\s+)", "sql_injection", "INSERT INTO injection"),
    (r"(?:DROP\s+TABLE)", "sql_injection", "DROP TABLE injection"),
    (r"(?:OR\s+1\s*=\s*1)", "sql_injection", "OR 1=1 tautology injection"),
    (r"(?:AND\s+1\s*=\s*1)", "sql_injection", "AND 1=1 tautology injection"),
    (r"(?:SLEEP\s*\(\s*\d+\s*\))", "sql_injection", "Time-based blind SQLi (SLEEP)"),
    (r"(?:BENCHMARK\s*\()", "sql_injection", "Time-based blind SQLi (BENCHMARK)"),
    (r"(?:WAITFOR\s+DELAY)", "sql_injection", "MSSQL time-based blind SQLi"),
    (r"%27|'(?:\s*(?:OR|AND|UNION|SELECT|DROP|INSERT|UPDATE|DELETE))", "sql_injection", "Quote-based SQL injection"),
    # XSS
    (r"<script[^>]*>", "xss", "Script tag injection"),
    (r"javascript\s*:", "xss", "JavaScript URI injection"),
    (r"on(?:error|load|click|mouseover)\s*=", "xss", "Event handler XSS"),
    (r"alert\s*\(", "xss", "XSS alert probe"),
    (r"%3cscript", "xss", "Encoded script tag injection"),
    # Command injection
    (r"cmd\s*=", "command_injection", "Command parameter injection"),
    (r"(?:;|\|)\s*(?:cat|ls|id|whoami|uname|pwd|wget|curl|nc|bash|sh)\b", "command_injection", "Shell command injection"),
    (r"\$\{.*\}", "command_injection", "Expression language injection (OGNL/EL/Log4Shell)"),
    (r"%24%7b", "command_injection", "Encoded expression injection"),
    # Admin/shell probes
    (r"/wp-admin", "admin_probe", "WordPress admin probe"),
    (r"/wp-login\.php", "admin_probe", "WordPress login probe"),
    (r"/wp-content/uploads", "admin_probe", "WordPress upload directory probe"),
    (r"/administrator", "admin_probe", "Joomla admin probe"),
    (r"/phpmyadmin", "admin_probe", "phpMyAdmin probe"),
    (r"/adminer", "admin_probe", "Adminer database probe"),
    (r"/\.env", "info_disclosure", "Environment file probe"),
    (r"/\.git", "info_disclosure", "Git repository probe"),
    (r"/\.htaccess", "info_disclosure", "Htaccess file probe"),
    (r"/config\.(php|yml|yaml|json|xml|ini)", "info_disclosure", "Config file probe"),
    (r"/server-status", "info_disclosure", "Apache server-status probe"),
    (r"/debug", "info_disclosure", "Debug endpoint probe"),
    # Web shells
    (r"/(?:c99|r57|b374k|webshell|shell|cmd)\.(php|asp|jsp)", "webshell", "Known web shell path"),
    (r"eval\s*\(", "webshell", "Eval injection (web shell indicator)"),
    (r"base64_decode\s*\(", "webshell", "Base64 decode injection"),
    # Scanner fingerprints (common in URI or user-agent)
    (r"nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wfuzz|burp|acunetix|nessus|openvas", "scanner", "Known scanner signature"),
]

# Compile patterns once at import
_COMPILED_URI_PATTERNS = [
    (re.compile(p, re.IGNORECASE), atype, desc)
    for p, atype, desc in SUSPICIOUS_URI_PATTERNS
]

# Login endpoints
LOGIN_ENDPOINTS = re.compile(
    r"(?:/login|/signin|/auth|/authenticate|/wp-login|/admin/login|"
    r"/user/login|/api/login|/api/auth|/session|/token|/oauth)"
    r"(?:\.\w+)?(?:\?.*)?$",
    re.IGNORECASE,
)

# HTTP timestamp format: 01/Jan/2024:12:00:00 +0530
_HTTP_TS_RE = re.compile(r"(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})")
_HTTP_TS_FMT = "%d/%b/%Y:%H:%M:%S"


# ---------------------------------------------------------------------------
# 2. Core analysis functions
# ---------------------------------------------------------------------------

def analyze_web_log(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Deep deterministic analysis of parsed web access log events.

    Expects events from log_parser._parse_web_access_log(), each having:
      source_ip, method, path, status_code, timestamp, message, severity

    Returns a structured classification dict that the LLM can reference
    without needing to speculate.
    """
    if not events:
        return _empty_classification("No web access log events provided.")

    # ---- Status code intelligence ----
    status_dist = _status_code_distribution(events)
    status_anomalies = _detect_status_anomalies(status_dist, len(events))

    # ---- Login abuse detection ----
    login_analysis = _analyze_login_patterns(events)

    # ---- Suspicious URI pattern detection ----
    suspicious_payloads = _detect_suspicious_uris(events)

    # ---- Burst rate analysis ----
    burst_analysis = _analyze_burst_rate(events)

    # ---- Method analysis ----
    method_dist = Counter(e.get("method", "UNKNOWN") for e in events)
    unusual_methods = {m: c for m, c in method_dist.items()
                       if m not in ("GET", "POST", "HEAD", "OPTIONS")}

    # ---- Unique IPs ----
    unique_ips = list({e.get("source_ip") for e in events if e.get("source_ip")})

    # ---- Aggregate attack detection ----
    attack_types_found: List[str] = []
    anomaly_score = 0

    # From suspicious URIs
    uri_attack_types = list({p["attack_type"] for p in suspicious_payloads})
    if uri_attack_types:
        attack_types_found.extend(uri_attack_types)
        anomaly_score += min(40, len(suspicious_payloads) * 5)

    # From login abuse
    if login_analysis["classification"] == "brute_force":
        attack_types_found.append("brute_force_web_login")
        anomaly_score += 30
    elif login_analysis["classification"] == "credential_stuffing":
        attack_types_found.append("credential_stuffing")
        anomaly_score += 25
    elif login_analysis["classification"] == "suspicious_login_activity":
        anomaly_score += 10

    # From status anomalies
    if status_anomalies.get("repeated_401_403"):
        anomaly_score += 15
    if status_anomalies.get("error_500_spike"):
        anomaly_score += 10

    # From burst rate
    if burst_analysis["flagged_ips"]:
        anomaly_score += min(20, len(burst_analysis["flagged_ips"]) * 5)
        if not any("brute" in t for t in attack_types_found):
            attack_types_found.append("high_rate_scanning")

    # From unusual methods
    if unusual_methods:
        anomaly_score += 5

    anomaly_score = min(100, anomaly_score)
    attack_detected = bool(attack_types_found)

    # ---- Build classification ----
    classification = {
        "evidence_type": "webserver_access_log",
        "attack_detected": attack_detected,
        "attack_types": attack_types_found if attack_types_found else None,
        "anomaly_score": anomaly_score,
        "total_requests": len(events),
        "unique_source_ips": len(unique_ips),
        "source_ip_list": unique_ips[:50],
        "status_distribution": dict(status_dist),
        "status_anomalies": status_anomalies,
        "method_distribution": dict(method_dist),
        "unusual_methods": unusual_methods if unusual_methods else None,
        "login_analysis": login_analysis,
        "suspicious_payloads": suspicious_payloads[:50],
        "suspicious_payload_count": len(suspicious_payloads),
        "burst_analysis": burst_analysis,
        "conclusion": _build_conclusion(attack_detected, attack_types_found,
                                         anomaly_score, len(events), len(unique_ips),
                                         suspicious_payloads, login_analysis),
    }

    return classification


# ---------------------------------------------------------------------------
# 3. Status code intelligence
# ---------------------------------------------------------------------------

def _status_code_distribution(events: List[Dict]) -> Counter:
    return Counter(e.get("status_code", 0) for e in events if e.get("status_code"))


def _detect_status_anomalies(status_dist: Counter, total: int) -> Dict[str, Any]:
    anomalies: Dict[str, Any] = {}

    count_401 = status_dist.get(401, 0)
    count_403 = status_dist.get(403, 0)
    count_500 = status_dist.get(500, 0)
    count_200 = status_dist.get(200, 0)
    count_302 = status_dist.get(302, 0)
    count_404 = status_dist.get(404, 0)

    # Repeated 401/403 → access control probing
    auth_failures = count_401 + count_403
    if auth_failures >= 10:
        anomalies["repeated_401_403"] = {
            "count": auth_failures,
            "detail": f"{count_401} Unauthorized + {count_403} Forbidden responses detected",
            "implication": "Repeated access control failures indicate probing or brute-force attempts",
        }
    elif auth_failures >= 3:
        anomalies["low_auth_failures"] = {
            "count": auth_failures,
            "detail": f"{count_401} Unauthorized + {count_403} Forbidden",
            "implication": "Minor access control failures — may be normal user errors",
        }

    # 500 spike — server errors
    if total > 0 and count_500 >= 5:
        error_rate = count_500 / total
        if error_rate > 0.05:
            anomalies["error_500_spike"] = {
                "count": count_500,
                "rate": round(error_rate * 100, 1),
                "implication": "High server error rate may indicate fuzzing, injection attempts, or application instability",
            }

    # 404 spike — directory enumeration
    if count_404 >= 20 and total > 0:
        not_found_rate = count_404 / total
        if not_found_rate > 0.15:
            anomalies["directory_enumeration"] = {
                "count": count_404,
                "rate": round(not_found_rate * 100, 1),
                "implication": "High 404 rate suggests directory/file enumeration scanning",
            }

    anomalies["summary"] = {
        "200": count_200, "302": count_302, "401": count_401,
        "403": count_403, "404": count_404, "500": count_500,
    }

    return anomalies


# ---------------------------------------------------------------------------
# 4. Login abuse detection
# ---------------------------------------------------------------------------

def _analyze_login_patterns(events: List[Dict]) -> Dict[str, Any]:
    """Detect brute-force and credential stuffing on login endpoints."""
    login_events = [
        e for e in events
        if e.get("method") == "POST" and LOGIN_ENDPOINTS.search(e.get("path", ""))
    ]

    if not login_events:
        return {
            "classification": "no_login_activity",
            "login_requests": 0,
            "detail": "No POST requests to login endpoints detected.",
        }

    total_login = len(login_events)
    login_by_ip: Dict[str, List[Dict]] = defaultdict(list)
    for e in login_events:
        login_by_ip[e.get("source_ip", "unknown")].append(e)

    # Count failures per IP (401, 403 on login endpoint)
    failure_ips: Dict[str, int] = {}
    success_ips: Dict[str, int] = {}
    for ip, ip_events in login_by_ip.items():
        failures = sum(1 for e in ip_events if e.get("status_code") in (401, 403))
        successes = sum(1 for e in ip_events if e.get("status_code") in (200, 302))
        if failures:
            failure_ips[ip] = failures
        if successes:
            success_ips[ip] = successes

    total_failures = sum(failure_ips.values())
    total_successes = sum(success_ips.values())

    # Time window analysis for login events
    login_timestamps = _parse_event_timestamps(login_events)
    time_window_seconds = 0
    if len(login_timestamps) >= 2:
        time_window_seconds = (login_timestamps[-1] - login_timestamps[0]).total_seconds()

    # Classification logic
    classification = "normal"
    detail = ""

    # Brute force: single IP, many failures, short window
    top_failure_ip = max(failure_ips, key=failure_ips.get) if failure_ips else None
    top_failure_count = failure_ips.get(top_failure_ip, 0) if top_failure_ip else 0

    if top_failure_count >= 10:
        rate_per_min = (top_failure_count / max(time_window_seconds, 1)) * 60
        classification = "brute_force"
        detail = (f"IP {top_failure_ip} made {top_failure_count} failed login attempts"
                  f" ({rate_per_min:.1f}/min). Classic brute-force pattern.")
    elif len(failure_ips) >= 5 and total_failures >= 10:
        # Multiple IPs with failures → credential stuffing
        classification = "credential_stuffing"
        detail = (f"{len(failure_ips)} distinct IPs produced {total_failures} total "
                  f"login failures. Possible credential stuffing attack.")
    elif total_failures >= 5:
        classification = "suspicious_login_activity"
        detail = f"{total_failures} login failures from {len(failure_ips)} IP(s) detected."
    elif total_login > 0 and total_failures == 0:
        classification = "normal"
        detail = f"{total_login} login requests, all successful or non-failure. Normal login behavior."
    else:
        classification = "normal"
        detail = f"{total_login} login requests with {total_failures} failures. Within normal range."

    # Detect success-after-failure (potential compromise)
    compromised_ips = [ip for ip in failure_ips if ip in success_ips]

    return {
        "classification": classification,
        "login_requests": total_login,
        "login_failures": total_failures,
        "login_successes": total_successes,
        "unique_login_ips": len(login_by_ip),
        "top_failure_ips": dict(sorted(failure_ips.items(), key=lambda x: -x[1])[:10]),
        "success_after_failure": compromised_ips[:10] if compromised_ips else [],
        "time_window_seconds": time_window_seconds,
        "detail": detail,
    }


# ---------------------------------------------------------------------------
# 5. Suspicious URI pattern detection
# ---------------------------------------------------------------------------

def _detect_suspicious_uris(events: List[Dict]) -> List[Dict[str, Any]]:
    """Scan all request paths for known malicious patterns."""
    findings: List[Dict[str, Any]] = []
    seen: set = set()

    for e in events:
        raw_path = e.get("path", "")
        if not raw_path:
            continue

        # Decode URL-encoding to catch evasion
        try:
            decoded_path = unquote(unquote(raw_path))
        except Exception:
            decoded_path = raw_path

        # Check both raw and decoded against patterns
        for compiled_re, attack_type, description in _COMPILED_URI_PATTERNS:
            if compiled_re.search(raw_path) or compiled_re.search(decoded_path):
                # Deduplicate by (ip, attack_type, path)
                key = (e.get("source_ip", ""), attack_type, raw_path[:100])
                if key in seen:
                    continue
                seen.add(key)

                findings.append({
                    "source_ip": e.get("source_ip"),
                    "timestamp": e.get("timestamp"),
                    "method": e.get("method"),
                    "path": raw_path[:200],
                    "status_code": e.get("status_code"),
                    "attack_type": attack_type,
                    "description": description,
                })
                break  # One match per event is enough

    return findings


# ---------------------------------------------------------------------------
# 6. Burst rate analysis
# ---------------------------------------------------------------------------

def _analyze_burst_rate(events: List[Dict]) -> Dict[str, Any]:
    """Compute requests per IP per minute, flag anomalies."""
    ip_minute_buckets: Dict[str, Counter] = defaultdict(Counter)
    unparseable = 0

    for e in events:
        ip = e.get("source_ip", "unknown")
        ts_str = e.get("timestamp", "")
        minute_key = _timestamp_to_minute_key(ts_str)
        if minute_key:
            ip_minute_buckets[ip][minute_key] += 1
        else:
            unparseable += 1

    # Find peak rates per IP
    ip_peak_rates: Dict[str, Dict[str, Any]] = {}
    for ip, buckets in ip_minute_buckets.items():
        if not buckets:
            continue
        peak_minute = buckets.most_common(1)[0]
        total_reqs = sum(buckets.values())
        avg_rate = total_reqs / max(len(buckets), 1)
        ip_peak_rates[ip] = {
            "total_requests": total_reqs,
            "peak_requests_per_minute": peak_minute[1],
            "peak_minute": peak_minute[0],
            "avg_requests_per_minute": round(avg_rate, 1),
            "active_minutes": len(buckets),
        }

    # Flag IPs with unusually high burst rates
    # Threshold: >60 requests/min OR >30 req/min sustained for 3+ minutes
    flagged: List[Dict[str, Any]] = []
    for ip, stats in ip_peak_rates.items():
        is_burst = stats["peak_requests_per_minute"] >= 60
        is_sustained = (stats["avg_requests_per_minute"] >= 30 and
                        stats["active_minutes"] >= 3)
        if is_burst or is_sustained:
            flagged.append({
                "ip": ip,
                "reason": "burst" if is_burst else "sustained_high_rate",
                **stats,
            })

    # Sort flagged by peak rate descending
    flagged.sort(key=lambda x: x["peak_requests_per_minute"], reverse=True)

    # Top talkers (by total requests)
    top_talkers = sorted(ip_peak_rates.items(), key=lambda x: -x[1]["total_requests"])[:10]

    return {
        "flagged_ips": flagged[:20],
        "flagged_count": len(flagged),
        "top_talkers": [{"ip": ip, **stats} for ip, stats in top_talkers],
        "total_ips_analyzed": len(ip_peak_rates),
    }


# ---------------------------------------------------------------------------
# 7. Conclusion builder
# ---------------------------------------------------------------------------

def _build_conclusion(
    attack_detected: bool,
    attack_types: List[str],
    anomaly_score: int,
    total_requests: int,
    unique_ips: int,
    suspicious_payloads: List[Dict],
    login_analysis: Dict,
) -> str:
    """Build a deterministic, evidence-backed conclusion string."""
    if not attack_detected and anomaly_score < 15:
        return (
            "No indicators of compromise detected in provided access log. "
            f"Analyzed {total_requests} requests from {unique_ips} unique IP(s). "
            "All request patterns fall within normal web traffic behavior. "
            "No suspicious URI payloads, login abuse, or anomalous burst rates identified."
        )

    parts: List[str] = []

    if attack_detected:
        type_str = ", ".join(sorted(set(attack_types)))
        parts.append(f"Attack indicators detected: {type_str}.")

    if suspicious_payloads:
        type_counts = Counter(p["attack_type"] for p in suspicious_payloads)
        breakdown = ", ".join(f"{t}: {c}" for t, c in type_counts.most_common())
        parts.append(f"Suspicious payloads found ({len(suspicious_payloads)} total): {breakdown}.")

        # Top offending IPs
        ip_counts = Counter(p["source_ip"] for p in suspicious_payloads)
        top_attackers = ip_counts.most_common(5)
        if top_attackers:
            attacker_str = ", ".join(f"{ip} ({c} payloads)" for ip, c in top_attackers)
            parts.append(f"Top source IPs for malicious payloads: {attacker_str}.")

    if login_analysis.get("classification") in ("brute_force", "credential_stuffing"):
        parts.append(login_analysis["detail"])
        compromised = login_analysis.get("success_after_failure", [])
        if compromised:
            parts.append(
                f"CRITICAL: {len(compromised)} IP(s) had successful login after repeated failures: "
                f"{', '.join(compromised[:5])}. Potential account compromise."
            )

    if not attack_detected and anomaly_score >= 15:
        parts.append(
            f"No confirmed attack but anomaly score is elevated ({anomaly_score}/100). "
            "Recommend monitoring. Anomalies are minor and do not confirm unauthorized access."
        )

    parts.append(f"Anomaly score: {anomaly_score}/100 across {total_requests} requests from {unique_ips} IP(s).")

    return " ".join(parts)


# ---------------------------------------------------------------------------
# 8. Summary builder for LLM context
# ---------------------------------------------------------------------------

def build_web_analysis_brief(classification: Dict[str, Any]) -> str:
    """
    Build a concise, structured text summary of web log analysis
    for inclusion in the LLM prompt as ground truth.
    """
    if not classification or classification.get("evidence_type") != "webserver_access_log":
        return ""

    lines: List[str] = []
    lines.append("=== WEB ACCESS LOG ANALYSIS (Deterministic — Layer 1+2) ===")
    lines.append(f"Total requests analyzed: {classification.get('total_requests', 0)}")
    lines.append(f"Unique source IPs: {classification.get('unique_source_ips', 0)}")
    lines.append(f"Attack detected: {classification.get('attack_detected', False)}")
    lines.append(f"Anomaly score: {classification.get('anomaly_score', 0)}/100")

    if classification.get("attack_types"):
        lines.append(f"Attack types: {', '.join(classification['attack_types'])}")

    # Status distribution
    sd = classification.get("status_distribution", {})
    if sd:
        status_str = ", ".join(f"{k}: {v}" for k, v in sorted(sd.items(), key=lambda x: -x[1])[:8])
        lines.append(f"Status codes: {status_str}")

    # Status anomalies
    anomalies = classification.get("status_anomalies", {})
    for key in ("repeated_401_403", "error_500_spike", "directory_enumeration"):
        if key in anomalies:
            a = anomalies[key]
            lines.append(f"  [{key.upper()}] {a.get('detail', '')} — {a.get('implication', '')}")

    # Login analysis
    login = classification.get("login_analysis", {})
    if login.get("classification") != "no_login_activity":
        lines.append(f"Login pattern: {login.get('classification', 'unknown')}")
        lines.append(f"  {login.get('detail', '')}")
        compromised = login.get("success_after_failure", [])
        if compromised:
            lines.append(f"  ALERT: Success-after-failure IPs: {', '.join(compromised[:5])}")

    # Suspicious payloads summary
    payloads = classification.get("suspicious_payloads", [])
    if payloads:
        lines.append(f"Suspicious payloads: {len(payloads)} detected")
        type_counts = Counter(p["attack_type"] for p in payloads)
        for atype, count in type_counts.most_common():
            sample = next((p for p in payloads if p["attack_type"] == atype), {})
            lines.append(f"  - {atype} ({count}x): e.g. {sample.get('path', '')[:80]}")
    else:
        lines.append("Suspicious payloads: none detected")

    # Burst rate
    burst = classification.get("burst_analysis", {})
    flagged = burst.get("flagged_ips", [])
    if flagged:
        lines.append(f"High-rate IPs flagged: {len(flagged)}")
        for f in flagged[:5]:
            lines.append(f"  - {f['ip']}: peak {f['peak_requests_per_minute']} req/min ({f['reason']})")
    else:
        lines.append("Burst rate: no anomalous request rates detected")

    # Method distribution
    methods = classification.get("method_distribution", {})
    if methods:
        method_str = ", ".join(f"{m}: {c}" for m, c in sorted(methods.items(), key=lambda x: -x[1]))
        lines.append(f"HTTP methods: {method_str}")

    # Conclusion (always present)
    lines.append("")
    lines.append(f"CONCLUSION: {classification.get('conclusion', 'Analysis complete.')}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_event_timestamps(events: List[Dict]) -> List[datetime]:
    """Parse and sort timestamps from web log events."""
    timestamps: List[datetime] = []
    for e in events:
        ts = _parse_http_timestamp(e.get("timestamp", ""))
        if ts:
            timestamps.append(ts)
    timestamps.sort()
    return timestamps


def _parse_http_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse HTTP log timestamp: 01/Jan/2024:12:00:00 +0530"""
    m = _HTTP_TS_RE.search(ts_str or "")
    if m:
        try:
            return datetime.strptime(m.group(1), _HTTP_TS_FMT)
        except Exception:
            pass
    return None


def _timestamp_to_minute_key(ts_str: str) -> Optional[str]:
    """Convert timestamp to YYYY-MM-DD HH:MM bucket key."""
    dt = _parse_http_timestamp(ts_str)
    if dt:
        return dt.strftime("%Y-%m-%d %H:%M")
    return None


def _empty_classification(reason: str) -> Dict[str, Any]:
    return {
        "evidence_type": "webserver_access_log",
        "attack_detected": False,
        "attack_types": None,
        "anomaly_score": 0,
        "total_requests": 0,
        "unique_source_ips": 0,
        "source_ip_list": [],
        "status_distribution": {},
        "status_anomalies": {},
        "method_distribution": {},
        "unusual_methods": None,
        "login_analysis": {"classification": "no_login_activity", "login_requests": 0, "detail": reason},
        "suspicious_payloads": [],
        "suspicious_payload_count": 0,
        "burst_analysis": {"flagged_ips": [], "flagged_count": 0, "top_talkers": [], "total_ips_analyzed": 0},
        "conclusion": reason,
    }
