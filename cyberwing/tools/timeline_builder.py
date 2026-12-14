"""
Build chronological attack timeline from events.
Classifies every event into MITRE ATT&CK phases with deep heuristic matching.
Handles: syslog, web access logs, Windows events, firewall logs, CSV rows.
"""
from datetime import datetime
import re

# ──────────────────────────  timestamp formats  ──────────────────────────
_TS_FORMATS = [
    "%b %d %H:%M:%S",                # syslog: Mar 01 14:22:33
    "%b  %d %H:%M:%S",               # syslog single-digit day
    "%Y-%m-%dT%H:%M:%S.%fZ",         # ISO 8601 UTC
    "%Y-%m-%dT%H:%M:%S.%f",          # ISO 8601 no Z
    "%Y-%m-%dT%H:%M:%SZ",            # ISO 8601 no ms
    "%Y-%m-%dT%H:%M:%S",             # ISO 8601 bare
    "%d/%b/%Y:%H:%M:%S",             # Apache CLF: 01/Mar/2026:14:22:33
    "%d/%b/%Y:%H:%M:%S %z",          # CLF with timezone
    "%Y-%m-%d %H:%M:%S",             # standard datetime
    "%Y-%m-%d %H:%M:%S.%f",          # with microseconds
    "%m/%d/%Y %H:%M:%S",             # US format
    "%m/%d/%Y %I:%M:%S %p",          # US 12-hour
    "%d-%m-%Y %H:%M:%S",             # EU format
    "%Y%m%d%H%M%S",                  # compact
    "%b %d %Y %H:%M:%S",             # syslog with year
]

# ──────────────────── RFC1918 / private IP detection ─────────────────────
_RFC1918_RE = re.compile(
    r'^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0|255\.255\.255\.255)'
)

# ──────────────────── large response size threshold ──────────────────────
_LARGE_RESPONSE_BYTES = 500_000  # 500 KB

# ──────────────────── sensitive file patterns ────────────────────────────
_SENSITIVE_FILE_RE = re.compile(
    r'(?:/etc/(?:passwd|shadow|sudoers|ssh/)|'
    r'id_rsa|authorized_keys|\.env|\.git/|wp-config|web\.config|'
    r'\.htpasswd|credentials|secrets?\.|token|\.pem|\.key|\.pfx|'
    r'SAM|SYSTEM|NTDS\.dit|\.kdbx)',
    re.IGNORECASE
)

# ──────────────────── exfiltration URI patterns ──────────────────────────
_EXFIL_URI_RE = re.compile(
    r'(?:dump|export|backup|database|\.sql|\.tar|\.gz|\.zip|\.7z|\.rar|'
    r'\.bak|\.old|phpMyAdmin.*export|download.*all|bulk)',
    re.IGNORECASE
)

# ──────────────────── Windows Security Event IDs ─────────────────────────
_WIN_EVENT_PHASES = {
    # Credential Access
    "4625": "Credential Access (Failed Logon)",
    "4648": "Credential Access (Explicit Credentials)",
    "4771": "Credential Access (Kerberos Pre-Auth Failed)",
    "4776": "Credential Access (NTLM Auth Failed)",
    # Initial Access / Logon
    "4624": "Initial Access (Successful Logon)",
    "4634": "Lateral Movement (Logoff)",
    "4647": "Lateral Movement (User-Initiated Logoff)",
    # Persistence
    "4720": "Persistence (User Account Created)",
    "4722": "Persistence (Account Enabled)",
    "4728": "Persistence (User Added to Global Group)",
    "4732": "Persistence (User Added to Local Group)",
    "4738": "Persistence (User Account Changed)",
    "7045": "Persistence (Service Installed)",
    "4697": "Persistence (Service Installed)",
    # Privilege Escalation
    "4672": "Privilege Escalation (Special Privileges Assigned)",
    "4673": "Privilege Escalation (Privileged Service Called)",
    "4674": "Privilege Escalation (Privileged Operation)",
    # Defense Evasion
    "1102": "Defense Evasion (Audit Log Cleared)",
    "4719": "Defense Evasion (Audit Policy Changed)",
    "1100": "Defense Evasion (Event Logging Shutdown)",
    "4688": "Execution (Process Created)",
    "4689": "Execution (Process Terminated)",
    # Lateral Movement
    "4648_type3": "Lateral Movement (Network Logon)",
    "4769": "Lateral Movement (Kerberos Service Ticket)",
    # Discovery
    "4798": "Discovery (User Local Group Enumeration)",
    "4799": "Discovery (Security Group Enumeration)",
}


def build_timeline(events: list) -> dict:
    """
    Takes a list of event dicts and returns a sorted timeline
    with deep attack phase classification.
    """
    if not events:
        return {"error": "No events provided", "timeline": [], "attack_phases_detected": []}

    timeline = []
    phase_counts = {}

    for event in events:
        if not isinstance(event, dict):
            continue

        timestamp = event.get("timestamp", "")
        parsed_ts = _parse_timestamp(timestamp)

        # Build rich context for classification
        message = event.get("message", "")
        event_id = str(event.get("event_id", ""))
        source_ip = event.get("source_ip", "")
        dest_ip = event.get("dest_ip", event.get("destination_ip", ""))
        method = event.get("method", "")
        uri = event.get("uri", event.get("path", ""))
        status = str(event.get("status", event.get("status_code", "")))
        response_bytes = event.get("response_bytes", 0)
        severity = event.get("severity", "INFO")
        process = event.get("process", "")
        user = event.get("user", event.get("username", ""))

        # Classify attack phase with full context
        phase = _classify_attack_phase(
            message=str(message or ""),
            event_id=str(event_id or ""),
            source_ip=str(source_ip or ""),
            dest_ip=str(dest_ip or ""),
            method=str(method or ""),
            uri=str(uri or ""),
            status=str(status or ""),
            response_bytes=int(response_bytes or 0),
            process=str(process or ""),
            user=str(user or ""),
            severity=str(severity or "INFO"),
        )

        # Boost severity based on phase
        if phase and phase != "Unknown":
            if any(kw in phase for kw in ["CRITICAL", "Exfiltration", "Impact", "Exploitation"]):
                severity = "CRITICAL"
            elif any(kw in phase for kw in ["Credential Access", "Privilege Escalation", "Persistence", "Defense Evasion"]):
                severity = "HIGH"
            elif severity == "INFO" and any(kw in phase for kw in ["Reconnaissance", "Discovery"]):
                severity = "MEDIUM"

        # Track phase distribution
        if phase and phase != "Unknown":
            base_phase = phase.split("(")[0].strip()
            phase_counts[base_phase] = phase_counts.get(base_phase, 0) + 1

        entry = {
            "timestamp": timestamp,
            "parsed_ts": parsed_ts.isoformat() if parsed_ts else timestamp,
            "source_ip": source_ip or None,
            "dest_ip": dest_ip or None,
            "process": process,
            "message": message[:300],
            "severity": severity,
            "mitre_phase": phase,
            "user": user or None,
        }

        # Include response bytes if significant
        if response_bytes and int(response_bytes) > 0:
            entry["response_bytes"] = int(response_bytes)

        timeline.append(entry)

    # Sort by parsed timestamp
    timeline.sort(key=lambda x: str(x.get("parsed_ts", "") or ""))

    # Identify key events (HIGH + CRITICAL)
    key_events = [e for e in timeline if e["severity"] in ("HIGH", "CRITICAL")]

    # Detect attack narrative (ordered phases)
    attack_phases = list(set(e["mitre_phase"] for e in timeline if e["mitre_phase"] and e["mitre_phase"] != "Unknown"))

    # Build kill chain summary
    kill_chain = _build_kill_chain_summary(timeline, phase_counts)

    return {
        "total_events": len(timeline),
        "key_events_count": len(key_events),
        "critical_events_count": len([e for e in timeline if e["severity"] == "CRITICAL"]),
        "timeline": [timeline[i] for i in range(min(2000, len(timeline)))],  # M5 Pro: 2K events (was 200)
        "key_events": [key_events[i] for i in range(min(200, len(key_events)))],  # M5 Pro: 200 (was 50)
        "time_range": {
            "start": timeline[0]["timestamp"] if len(timeline) > 0 else None,
            "end": timeline[len(timeline)-1]["timestamp"] if len(timeline) > 0 else None,
        },
        "attack_phases_detected": attack_phases,
        "phase_distribution": phase_counts,
        "kill_chain_summary": kill_chain,
    }


def _parse_timestamp(ts_str: str) -> datetime:
    if not ts_str:
        return datetime.now() # Fallback to avoid None return if declared as -> datetime

    # Clean common prefixes/suffixes
    cleaned = ts_str.strip().rstrip(",").rstrip(".")

    # Try removing timezone offset like +0530, -0700
    tz_stripped = re.sub(r'\s*[+-]\d{4}$', '', cleaned)

    for candidate in [cleaned, tz_stripped]:
        for fmt in _TS_FORMATS:
            try:
                return datetime.strptime(candidate, fmt)
            except (ValueError, TypeError):
                continue

    # Last resort: try extracting datetime-like pattern from string
    m = re.search(r'(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2})', cleaned)
    if m:
        try:
            return datetime.strptime(m.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")
        except (ValueError, TypeError):
            pass

    return datetime.now()  # Fallback to avoid None


def _classify_attack_phase(
    message: str = "",
    event_id: str = "",
    source_ip: str = "",
    dest_ip: str = "",
    method: str = "",
    uri: str = "",
    status: str = "",
    response_bytes: int = 0,
    process: str = "",
    user: str = "",
    severity: str = "",
) -> str:
    msg = message.lower()
    uri_lower = (uri or "").lower()
    method_upper = (method or "").upper()
    proc = (process or "").lower()

    # ── Windows Event ID classification (highest priority) ──────────
    if event_id in _WIN_EVENT_PHASES:
        return _WIN_EVENT_PHASES[event_id]

    # ── Data Exfiltration (check FIRST — high impact) ───────────────
    resp_bytes = 0
    try:
        resp_bytes = int(response_bytes) if response_bytes else 0
    except (ValueError, TypeError):
        pass

    if resp_bytes > _LARGE_RESPONSE_BYTES:
        mb = resp_bytes / (1024 * 1024)
        if _EXFIL_URI_RE.search(uri_lower) or _EXFIL_URI_RE.search(msg):
            return f"Exfiltration (Large Data Transfer {mb:.1f} MB)"
        if _SENSITIVE_FILE_RE.search(uri_lower) or _SENSITIVE_FILE_RE.search(msg):
            return f"Exfiltration (Sensitive File {mb:.1f} MB)"
        return f"Exfiltration (Large Response {mb:.1f} MB)"

    # Even for moderate sizes on sensitive paths
    if resp_bytes > 50_000 and (_SENSITIVE_FILE_RE.search(uri_lower) or _SENSITIVE_FILE_RE.search(msg)):
        return "Collection (Sensitive File Access)"

    # ── Sensitive File Access (even without large response) ─────────
    if _SENSITIVE_FILE_RE.search(uri_lower) or _SENSITIVE_FILE_RE.search(msg):
        if status in ("200", "301", "302"):
            return "Collection (Sensitive File Accessed - Success)"
        return "Reconnaissance (Sensitive File Probing)"

    # ── Web Exploitation ────────────────────────────────────────────
    web_attack_patterns = [
        (r"union\s+select|union%20select|union\+select", "Exploitation (SQL Injection)"),
        (r"(?:select|insert|update|delete|drop|alter)\s+(?:from|into|table|database)", "Exploitation (SQL Injection)"),
        (r"(?:%27|')\s*(?:or|and)\s+(?:%27|'|\d)", "Exploitation (SQL Injection)"),
        (r"<script|%3cscript|javascript:|onerror=|onload=", "Exploitation (XSS)"),
        (r"\.\./|\.\.\\|%2e%2e|path\s*traversal", "Exploitation (Path Traversal)"),
        (r"cmd=|exec=|system\(|passthru|eval\(|base64_decode|shell_exec", "Exploitation (Command Injection)"),
        (r"(?:;|\||`)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc\s)", "Exploitation (Command Injection)"),
        (r"ldap://|jndi:|log4j|log4shell", "Exploitation (Log4Shell)"),
        (r"{{.*}}|{%.*%}|\$\{.*\}", "Exploitation (Template Injection)"),
        (r"(?:file|php|data|expect|input)://", "Exploitation (LFI/RFI)"),
    ]
    for pattern, phase in web_attack_patterns:
        if re.search(pattern, msg, re.IGNORECASE) or re.search(pattern, uri_lower, re.IGNORECASE):
            if status == "200":
                return phase + " - SUCCESS"
            return phase

    # ── Web Shell / Backdoor ────────────────────────────────────────
    webshell_patterns = [
        r"/(?:shell|c99|r57|b374k|webshell|cmd|backdoor|hack)\.(?:php|asp|aspx|jsp)",
        r"/(?:uploads?|images?|tmp|temp)/[a-z0-9]+\.(?:php|asp|jsp)",
    ]
    for pattern in webshell_patterns:
        if re.search(pattern, uri_lower) or re.search(pattern, msg):
            if status == "200":
                return "Persistence (Web Shell Active)"
            return "Persistence (Web Shell Attempt)"

    # ── Credential Access (auth failures) ───────────────────────────
    auth_fail_kw = [
        "failed password", "authentication failure", "invalid user",
        "login failed", "access denied", "unauthorized", "bad password",
        "incorrect password", "auth failed", "logon failure",
        "account locked", "too many attempts", "throttled",
    ]
    if any(k in msg for k in auth_fail_kw):
        return "Credential Access (Authentication Failure)"

    # Web brute force on login endpoints
    if method_upper == "POST" and any(p in uri_lower for p in ["/login", "/auth", "/signin", "/wp-login", "/api/login", "/session"]):
        if status in ("401", "403", "429"):
            return "Credential Access (Web Brute Force)"

    # ── Initial Access (successful auth) ────────────────────────────
    auth_success_kw = [
        "accepted password", "session opened", "logged in", "successful login",
        "authentication successful", "accepted publickey", "new session",
        "logon successful", "successful logon",
    ]
    if any(k in msg for k in auth_success_kw):
        if "ssh" in msg: return "Initial Access (SSH Login Success)"
        if "rdp" in msg or "remote desktop" in msg: return "Initial Access (RDP Login Success)"
        return "Initial Access (Successful Authentication)"

    if method_upper == "POST" and any(p in uri_lower for p in ["/login", "/auth", "/signin", "/wp-login"]):
        if status in ("200", "302"):
            return "Initial Access (Web Login Success)"

    # ── Lateral Movement ────────────────────────────────────────────
    lateral_kw = [
        "ssh", "rdp", "psexec", "wmi", "winrm", "smbclient", "net use",
        "remote desktop", "lateral", "pivot", "impacket", "mimikatz",
    ]
    if any(k in msg for k in lateral_kw):
        if source_ip and dest_ip and _RFC1918_RE.match(source_ip) and _RFC1918_RE.match(dest_ip):
            if any(k in msg for k in auth_success_kw):
                return "Lateral Movement (Internal Auth Success)"
            return "Lateral Movement (Internal Probing)"
        return "Lateral Movement"

    # Internal-to-internal traffic with auth
    if source_ip and dest_ip:
        if _RFC1918_RE.match(source_ip) and _RFC1918_RE.match(dest_ip):
            if any(k in msg for k in auth_success_kw):
                return "Lateral Movement (Internal Auth)"

    # ── Privilege Escalation ────────────────────────────────────────
    privesc_kw = [
        "sudo", "su ", "su:", "privilege", "root", "admin", "runas",
        "elevation", "setuid", "setgid", "chmod +s", "chmod u+s",
        "pkexec", "doas", "newgrp",
    ]
    if any(k in msg for k in privesc_kw):
        if any(fail in msg for fail in ["failed", "denied", "not permitted", "incorrect"]):
            return "Privilege Escalation (Failed Attempt)"
        return "Privilege Escalation"

    # ── Persistence ─────────────────────────────────────────────────
    persist_kw = [
        "cron", "crontab", "at ", "startup", "autostart", "persist",
        "scheduled task", "schtasks", "systemctl enable", "service --add",
        "registry run", "useradd", "adduser", "net user /add",
        "authorized_keys", "bashrc", "profile", "init.d", "rc.local",
    ]
    if any(k in msg for k in persist_kw):
        return "Persistence"

    # ── Discovery / Reconnaissance ──────────────────────────────────
    recon_kw = [
        "scan", "probe", "discovery", "enumerate", "nmap", "masscan",
        "nikto", "dirb", "gobuster", "ffuf", "wfuzz", "sqlmap",
        "reconnaissance", "fingerprint", "version", "banner grab",
    ]
    if any(k in msg for k in recon_kw):
        return "Reconnaissance"

    # Web probing / directory enumeration
    web_probe_paths = [
        "/wp-admin", "/wp-content", "/wp-includes", "/phpmyadmin", "/adminer",
        "/.env", "/.git", "/server-status", "/server-info", "/info.php",
        "/phpinfo", "/test.php", "/admin", "/administrator", "/console",
        "/manager", "/actuator", "/swagger", "/api-docs", "/graphql",
        "/robots.txt", "/sitemap.xml", "/.well-known", "/xmlrpc.php",
        "/.htaccess", "/.htpasswd", "/web.config", "/crossdomain.xml",
    ]
    if any(p in uri_lower for p in web_probe_paths):
        if status == "200":
            return "Reconnaissance (Exposed Admin/Config - SUCCESS)"
        return "Reconnaissance (Web Probing)"

    # 404 spray (directory enumeration)
    if status == "404" and any(ext in uri_lower for ext in [
        ".php", ".asp", ".aspx", ".jsp", ".bak", ".old", ".sql",
        ".tar", ".gz", ".zip", ".conf", ".cfg", ".ini", ".log",
    ]):
        return "Reconnaissance (Directory Enumeration)"

    # ── Execution ───────────────────────────────────────────────────
    exec_kw = [
        "execute", "command", "powershell", "cmd.exe", "bash -c",
        "python -c", "perl -e", "ruby -e", "nc -e", "mshta",
        "wscript", "cscript", "regsvr32", "msiexec", "certutil",
        "bitsadmin",
    ]
    if any(k in msg for k in exec_kw) or any(k in proc for k in exec_kw):
        return "Execution"

    # ── Defense Evasion ─────────────────────────────────────────────
    evasion_kw = [
        "log clear", "audit clear", "history -c", "rm.*\\.log",
        "truncate", "shred.*log", "wevtutil cl", "event log",
        "firewall disable", "selinux.*permissive", "ufw disable",
        "iptables -F", "defender.*disable",
    ]
    for kw in evasion_kw:
        if re.search(kw, msg, re.IGNORECASE):
            return "Defense Evasion"

    # ── Collection / Staging ────────────────────────────────────────
    collect_kw = [
        "tar ", "zip ", "7z ", "rar ", "compress", "archive",
        "dump", "export", "staging", "collect",
    ]
    if any(k in msg for k in collect_kw):
        return "Collection"

    # ── Exfiltration (download tools) ───────────────────────────────
    exfil_kw = [
        "wget", "curl", "scp", "sftp", "ftp", "upload",
        "transfer", "exfil", "nc ", "ncat", "netcat",
    ]
    if any(k in msg for k in exfil_kw):
        return "Exfiltration / C2"

    # ── Impact ──────────────────────────────────────────────────────
    impact_kw = [
        "rm -rf", "delete", "wipe", "shred", "format", "destroy",
        "ransom", "encrypt", "locked", "bitcoin", "monero", "pay",
        "defaced", "deface", "drop table", "truncate table",
    ]
    if any(k in msg for k in impact_kw):
        return "Impact"

    # ── Account Enumeration ─────────────────────────────────────────
    if "invalid user" in msg or "unknown user" in msg or "no such user" in msg:
        return "Credential Access (Account Enumeration)"

    # ── Firewall / IDS events ───────────────────────────────────────
    if any(k in msg for k in ["blocked", "dropped", "denied", "reject"]):
        if any(k in msg for k in ["firewall", "iptables", "ufw", "pf"]):
            return "Defense (Firewall Block)"

    return "Unknown"


def _build_kill_chain_summary(timeline: list, phase_counts: dict) -> str:
    """Build a human-readable kill chain narrative from detected phases."""
    if not phase_counts:
        return "No attack phases detected."

    # Order phases by kill chain stage
    kill_chain_order = [
        "Reconnaissance", "Initial Access", "Execution",
        "Persistence", "Privilege Escalation", "Defense Evasion",
        "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Exfiltration", "Exfiltration / C2",
        "Exploitation", "Impact", "Defense",
    ]

    detected_ordered = []
    for phase in kill_chain_order:
        matching = {k: v for k, v in phase_counts.items() if k.startswith(phase)}
        if matching:
            total = sum(matching.values())
            detected_ordered.append(f"{phase} ({total} events)")

    if not detected_ordered:
        return "Attack phases detected but could not be ordered into kill chain."

    return " → ".join(detected_ordered)


def get_summary_for_llm(result: dict) -> str:
    """Return a concise summary string for the LLM to reference."""
    lines = []
    lines.append(f"TIMELINE: {result.get('total_events', 0)} events, "
                 f"{result.get('key_events_count', 0)} high-severity, "
                 f"{result.get('critical_events_count', 0)} critical")

    tr = result.get("time_range", {})
    if tr.get("start") and tr.get("end"):
        lines.append(f"TIME RANGE: {tr['start']} → {tr['end']}")

    phases = result.get("attack_phases_detected", [])
    if phases:
        lines.append(f"ATTACK PHASES ({len(phases)}): {', '.join(sorted(phases))}")

    kill_chain = result.get("kill_chain_summary", "")
    if kill_chain and "No attack" not in kill_chain:
        lines.append(f"KILL CHAIN: {kill_chain}")

    dist = result.get("phase_distribution", {})
    if dist:
        # Robust slicing for TOP PHASES
        dist_raw = list(dist.items())
        dist_items = sorted(dist_raw, key=lambda x: -int(x[1]))
        top_limit = min(5, len(dist_items))
        top = [dist_items[i] for i in range(top_limit)]
        lines.append("TOP PHASES: " + ", ".join(f"{k}={v}" for k, v in top))

    key_events = result.get("key_events", [])
    if key_events:
        limit = min(len(key_events), 15)
        lines.append(f"\nKEY EVENTS (top {limit}):")
        for i in range(limit):
            ev = key_events[i]
            ts = ev.get("timestamp", "?")
            phase = ev.get("mitre_phase", "Unknown")
            sev = ev.get("severity", "?")
            src = ev.get("source_ip", "")
            msg = ev.get("message", "")[:120]
            line = f"  [{sev}] {ts} | {phase} | {src} | {msg}"
            lines.append(line)

    return "\n".join(lines)
