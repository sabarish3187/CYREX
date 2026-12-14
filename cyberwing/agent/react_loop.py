"""
CyberWing Investigation Engine.

Architecture:
  - Python tools do ALL heavy lifting: parsing, extraction, scoring, brief-building.
  - LLM (qwen2.5) only reads a clean, pre-formatted brief and writes a short answer.
  - Intent detection controls response length — "in 5 words" stays 5 words.
  - SSE streaming interface preserved for the frontend.
"""

import json
import re
import datetime
from pathlib import Path
from typing import Generator, List, Dict, Any, Optional, Union, Counter
from collections import Counter

from langchain_core.tools import tool
from langchain_core.prompts import PromptTemplate
from langchain_ollama import ChatOllama

import queue
import threading
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.agents import AgentAction, AgentFinish

# ── LLM SINGLETON ──────────────────────────────────────────────────

_llm_instance = None

def _get_llm(model_name: str = "qwen2.5") -> ChatOllama:
    """Returns a ChatOllama instance for the requested model."""
    return ChatOllama(
        model=model_name,
        temperature=0.2,   
        top_p=0.8,
    )


class SSECallbackHandler(BaseCallbackHandler):
    """Pushes each agent step to a queue as it happens so the generator can stream live."""
    def __init__(self, step_queue: queue.Queue, session_context: dict):
        super().__init__()
        self.q = step_queue
        self.ctx = session_context
        self._step = 0

    def _emit(self, event: dict):
        self._step += 1
        self.q.put({**event, "step": self._step})

    def on_llm_start(self, serialized, prompts, **kwargs):
        self._emit({"type": "think", "content": "Thinking..."})

    def on_agent_action(self, action: AgentAction, **kwargs):
        input_str = str(action.tool_input)
        tip = input_str[:80]
        self._emit({"type": "act", "content": f"{action.tool}({tip}{'...' if len(input_str) > 80 else ''})"})

    def on_tool_end(self, output: str, **kwargs):
        out_str = str(output)
        self._emit({"type": "observe", "content": out_str[:500]})

    def on_tool_error(self, error, **kwargs):
        self._emit({"type": "error", "content": f"Tool error: {error}"})

    def on_agent_finish(self, finish: AgentFinish, **kwargs):
        self._emit({"type": "think", "content": "Finalizing report..."})


# ── PYTHON TOOLS (all heavy lifting happens here) ───────────────────

@tool
def parse_auth_log(path: str) -> str:
    """Parse authentication/SSH log files (auth.log, secure).
    Extracts failed logins, brute-force patterns, successful auths, and suspicious users.
    Use this for files containing SSH, PAM, or login events."""
    p = Path(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"
    content = p.read_text(encoding="utf-8", errors="replace")
    lines = content.strip().split('\n')

    failed = []
    success = []
    brute_ips = Counter()
    users_targeted = Counter()

    for line in lines:
        line_lower = line.lower()
        ip_match = re.search(r'from\s+([\d.]+)', line)
        ip = ip_match.group(1) if ip_match else None
        user_match = re.search(r'for\s+(?:invalid\s+user\s+)?(\S+)', line)
        user = user_match.group(1) if user_match else None

        if "failed password" in line_lower or "authentication failure" in line_lower:
            failed.append({"line": line.strip()[:150], "ip": ip, "user": user})
            if ip: brute_ips[ip] += 1
            if user: users_targeted[user] += 1
        elif "accepted" in line_lower:
            success.append({"line": line.strip()[:150], "ip": ip, "user": user})

    brute_force_ips = {ip: c for ip, c in brute_ips.items() if c >= 3}

    from tools.ioc_extractor import enrich_ips
    unique_ext_ips = [ip for ip in brute_ips.keys() if ip and not ip.startswith(("10.", "192.168.", "127."))]
    ip_locations = enrich_ips(unique_ext_ips[:15])

    result = {
        "log_type": "Authentication Log",
        "total_lines": len(lines),
        "failed_logins": len(failed),
        "successful_logins": len(success),
        "brute_force_detected": bool(brute_force_ips),
        "brute_force_ips": dict(sorted(brute_force_ips.items(), key=lambda x: -x[1])[:10]),
        "targeted_users": dict(users_targeted.most_common(10)),
        "all_source_ips": list(set(brute_ips.keys())),
        "ip_locations": ip_locations,
        "sample_failed_events": failed[:20],
        "sample_success_events": success[:10],
    }
    res_str = json.dumps(result, indent=2)
    return res_str[:2000] + "\n...(truncated)" if len(res_str) > 2000 else res_str


@tool
def parse_web_log(path: str) -> str:
    """Parse Apache/Nginx web access logs.
    Detects SQL injection, XSS attacks, directory traversal, and traffic anomalies.
    Use this for files containing HTTP requests (GET/POST with status codes)."""
    p = Path(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"
    content = p.read_text(encoding="utf-8", errors="replace")
    lines = content.strip().split('\n')

    sqli_patterns = [r"(?i)union\s+select", r"(?i)or\s+['\"']?\d+['\"']?\s*=\s*['\"']?\d+",
                     r"(?i)drop\s+table", r"(?i);\s*select", r"(?i)information_schema"]
    xss_patterns = [r"(?i)<\s*script", r"(?i)javascript\s*:", r"(?i)on(error|load|click)\s*=",
                    r"(?i)alert\s*\(", r"%3Cscript"]
    traversal_patterns = [r"\.\./", r"(?i)/etc/passwd", r"(?i)/etc/shadow"]

    sqli_hits: List[Dict[str, Any]] = []
    xss_hits: List[Dict[str, Any]] = []
    traversal_hits: List[Dict[str, Any]] = []
    ip_counter: Counter = Counter()
    status_counter: Counter = Counter()
    error_requests: List[Dict[str, Any]] = []

    access_pattern = re.compile(
        r'(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+|-)'
    )

    for line in lines:
        m = access_pattern.match(line.strip())
        if not m:
            continue
        ip, ts, method, path_req, status, size = m.groups()
        status = int(status)
        ip_counter[ip] += 1
        status_counter[str(status)] += 1

        if status >= 400:
            error_requests.append({"ip": ip, "path": path_req[:120], "status": status})

        for pat in sqli_patterns:
            if re.search(pat, path_req):
                sqli_hits.append({"ip": ip, "payload": path_req[:150], "timestamp": ts})
                break
        for pat in xss_patterns:
            if re.search(pat, path_req):
                xss_hits.append({"ip": ip, "payload": path_req[:150], "timestamp": ts})
                break
        for pat in traversal_patterns:
            if re.search(pat, path_req):
                traversal_hits.append({"ip": ip, "payload": path_req[:150], "timestamp": ts})
                break

    high_volume = {ip: c for ip, c in ip_counter.items() if c > 20}

    from tools.ioc_extractor import enrich_ips
    unique_ext_ips = [ip for ip in ip_counter.keys() if ip and not ip.startswith(("10.", "192.168.", "127."))]
    ip_locations = enrich_ips(unique_ext_ips[:15])

    result = {
        "log_type": "Web Access Log",
        "total_requests": len(lines),
        "sql_injection": {"detected": bool(sqli_hits), "count": len(sqli_hits), "samples": sqli_hits[:10]},
        "xss_attacks": {"detected": bool(xss_hits), "count": len(xss_hits), "samples": xss_hits[:10]},
        "directory_traversal": {"detected": bool(traversal_hits), "count": len(traversal_hits), "samples": traversal_hits[:10]},
        "high_volume_ips": high_volume,
        "status_distribution": dict(status_counter),
        "error_requests": error_requests[:15],
        "unique_ips": len(ip_counter),
        "ip_locations": ip_locations,
    }
    res_str = json.dumps(result, indent=2)
    return res_str[:2000] + "\n...(truncated)" if len(res_str) > 2000 else res_str


@tool
def parse_syslog(path: str) -> str:
    """Parse Linux system logs (syslog, messages, kern.log, daemon.log).
    Detects privilege escalation, suspicious processes, OOM kills, service failures.
    Use this for general system event logs."""
    p = Path(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"
    content = p.read_text(encoding="utf-8", errors="replace")
    lines = content.strip().split('\n')

    priv_esc = []
    suspicious_procs = []
    service_issues = []

    priv_patterns = [(r'sudo.*COMMAND', "sudo execution"), (r'su\[.*\].*session opened', "su session"),
                     (r'setuid|setgid', "setuid/setgid"), (r'usermod|passwd|useradd', "user modification")]
    proc_keywords = ["miner", "xmrig", "nc -e", "bash -i", "/dev/tcp", "nmap", "masscan",
                     "Out of memory", "segfault", "killed process"]
    svc_patterns = [(r'systemd.*Failed to start', "failed start"), (r'core dump', "core dump"),
                    (r'segmentation fault', "segfault"), (r'service.*restart', "restart loop")]

    for line in lines:
        for pat, desc in priv_patterns:
            if re.search(pat, line, re.IGNORECASE):
                priv_esc.append({"type": desc, "line": line.strip()[:150]})
                break
        for kw in proc_keywords:
            if kw.lower() in line.lower():
                suspicious_procs.append({"keyword": kw, "line": line.strip()[:150]})
                break
        for pat, desc in svc_patterns:
            if re.search(pat, line, re.IGNORECASE):
                service_issues.append({"type": desc, "line": line.strip()[:150]})
                break

    result = {
        "log_type": "System Log",
        "total_lines": len(lines),
        "privilege_escalation": {"detected": bool(priv_esc), "count": len(priv_esc), "events": priv_esc[:15]},
        "suspicious_processes": {"detected": bool(suspicious_procs), "count": len(suspicious_procs), "events": suspicious_procs[:15]},
        "service_issues": {"detected": bool(service_issues), "count": len(service_issues), "events": service_issues[:10]},
    }
    res_str = json.dumps(result, indent=2)
    return res_str[:2000] + "\n...(truncated)" if len(res_str) > 2000 else res_str


@tool
def parse_malware_ioc(path: str) -> str:
    """Parse malware IOC files or threat intelligence reports.
    Extracts IP addresses, domains, file hashes (MD5/SHA1/SHA256), URLs, emails, CVEs.
    Classifies malware type based on behavioral indicators.
    Use this for files containing threat intel or malware indicators."""
    p = Path(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"
    content = p.read_text(encoding="utf-8", errors="replace")

    ips = list(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', content)))
    domains = list(set(re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|tk|onion|top|biz)\b', content)))
    md5s = list(set(re.findall(r'\b[a-fA-F0-9]{32}\b', content)))
    sha1s = list(set(re.findall(r'\b[a-fA-F0-9]{40}\b', content)))
    sha256s = list(set(re.findall(r'\b[a-fA-F0-9]{64}\b', content)))
    urls = list(set(re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', content)))
    cves = list(set(re.findall(r'CVE-\d{4}-\d{4,7}', content)))
    emails = list(set(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', content)))

    text_lower = content.lower()
    indicators = {
        "ransomware": ["encrypt", "ransom", "bitcoin", "decrypt", "locked", ".onion", "wallet"],
        "trojan": ["backdoor", "reverse shell", "c2", "command and control", "payload", "dropper"],
        "worm": ["propagat", "spread", "replicate", "smb", "exploit"],
        "cryptominer": ["miner", "xmrig", "stratum", "hashrate", "cpu usage", "monero"],
        "rat": ["remote access", "keylog", "screenshot", "webcam", "exfiltrat"],
    }
    malware_class = {}
    for mtype, keywords in indicators.items():
        hits = [kw for kw in keywords if kw in text_lower]
        if hits:
            malware_class[mtype] = hits

    result = {
        "log_type": "Malware IOC Report",
        "iocs": {
            "ips": ips, "domains": domains, "md5": md5s, "sha1": sha1s,
            "sha256": sha256s, "urls": urls, "cves": cves, "emails": emails
        },
        "total_iocs": len(ips) + len(domains) + len(md5s) + len(sha1s) + len(sha256s) + len(urls) + len(cves),
        "malware_classification": malware_class if malware_class else "unknown",
    }
    return json.dumps(result, indent=2)


@tool
def extract_iocs_from_text(text: str) -> str:
    """Extract IOCs (IPs, domains, hashes, URLs, CVEs, emails) from any raw text.
    Use this as a secondary analysis pass on any extracted content."""
    from tools.ioc_extractor import extract_iocs
    result = extract_iocs(text)
    return json.dumps(result, indent=2, default=str)[:3000]


@tool
def score_risk_assessment(findings: str) -> str:
    """Calculate a risk score (0-100) with severity label based on investigation findings.
    Pass a JSON string of findings from previous tool outputs.
    Call this before writing your final answer."""
    from tools.risk_scorer import score_risk
    try:
        data = json.loads(findings)
    except Exception:
        data = findings
    result = score_risk(data)
    return json.dumps(result, indent=2)


@tool
def build_attack_timeline(events_json: str) -> str:
    """Build a chronological attack timeline from parsed log events.
    Pass the events array (JSON string) from a previous parse tool output."""
    from tools.timeline_builder import build_timeline
    try:
        events = json.loads(events_json)
    except json.JSONDecodeError:
        return "ERROR: Could not parse events JSON. Pass the events array from parse output."
    if isinstance(events, dict):
        events = events.get("events", events.get("sample_failed_events", []))
    result = build_timeline(events)
    return json.dumps(result, indent=2, default=str)[:3000]


@tool
def match_legal_sections(findings_json: str) -> str:
    """Match investigation findings to applicable Indian IT Act / IPC sections.
    Call this to provide legal context for the incident."""
    from tools.law_matcher import match_laws
    try:
        data = json.loads(findings_json)
    except json.JSONDecodeError:
        data = {"notes": findings_json}
    result = match_laws(data)
    return json.dumps(result, indent=2, default=str)[:3000]


@tool
def read_pdf_document(path: str) -> str:
    """Extract text content from a PDF document. Use for PDF evidence files."""
    from tools.pdf_reader import read_pdf
    result = read_pdf(path=path)
    if isinstance(result, dict):
        return json.dumps(result, indent=2, default=str)[:3000]
    return str(result)[:3000]


@tool
def read_csv_file(path: str) -> str:
    """Read and parse a CSV file. Use for spreadsheet evidence files."""
    from tools.csv_reader import read_csv
    result = read_csv(path=path)
    if isinstance(result, dict):
        return json.dumps(result, indent=2, default=str)[:6000]
    return str(result)[:6000]


@tool
def analyze_pcap_file(path: str) -> str:
    """Analyze a network packet capture file (PCAP/PCAPNG). Use for network evidence."""
    from tools.pcap_analyzer import analyze_pcap
    result = analyze_pcap(path=path)
    if isinstance(result, dict):
        return json.dumps(result, indent=2, default=str)[:6000]
    return str(result)[:6000]


@tool
def smart_parse_log(path: str) -> str:
    """Auto-detect log format and parse accordingly.
    Uses an LLM to smartly summarize the log file to avoid overwhelming the context.
    Use this when you are unsure which specific parser to use."""
    p = Path(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"

    content = p.read_text(encoding="utf-8", errors="replace")[:5000]

    llm = _get_llm()
    prompt = (
        "You are a log parser. Extract key security events from this file.\n"
        "List: attacker IPs, usernames, attack type, timestamps. Max 200 words.\n\n"
        f"LOG:\n{content}\n\nFindings:"
    )

    try:
        res = llm.invoke(prompt)
        summary = res.content.strip() if hasattr(res, 'content') else str(res).strip()
        return f"Smart Parse:\n{summary}"
    except Exception as e:
        return f"Smart parse failed: {e}. Raw: {content[:800]}"


ALL_TOOLS = [
    smart_parse_log, parse_auth_log, parse_web_log, parse_syslog, parse_malware_ioc,
    extract_iocs_from_text, score_risk_assessment, build_attack_timeline,
    match_legal_sections, read_pdf_document, read_csv_file, analyze_pcap_file,
]


# ── INTENT DETECTION — pure Python, zero LLM cost ──────────────────

def _detect_intent(msg: str) -> dict:
    """
    Detect what kind of response the user wants.
    Returns mode, max_bullets, max_words, instruction.
    Runs entirely in Python before any LLM call.
    """
    m = msg.lower()

    # Exact word count: "in 5 words", "in 10 words"
    wc = re.search(r'in\s+(\d+)\s+words?', m)
    if wc:
        n = int(wc.group(1))
        return {
            "mode": "tiny",
            "instruction": f"Respond in EXACTLY {n} words. Count them. No more, no less."
        }

    # One-liner triggers
    if any(t in m for t in ["one line", "one sentence", "tldr", "tl;dr", "eli5"]):
        return {
            "mode": "tiny",
            "instruction": "Answer in ONE sentence only. Maximum 20 words."
        }

    # Short triggers
    if any(t in m for t in ["quick", "brief", "short", "summarize", "summary",
                              "overview", "simple", "just tell me", "quickly", "basics"]):
        return {
            "mode": "short",
            "instruction": "Give exactly 3-4 bullet points. Each bullet max 15 words. No preamble."
        }

    # Detailed triggers
    if any(t in m for t in ["detailed", "full", "complete", "everything", "deep dive",
                              "in depth", "thorough", "comprehensive", "full report",
                              "explain all", "analyze completely", "full analysis"]):
        return {
            "mode": "detailed",
            "instruction": (
                "Provide a complete analysis. Use these sections:\n"
                "ATTACK SUMMARY | THREAT ACTORS | TIMELINE | RISK LEVEL | RECOMMENDATIONS\n"
                "Use bullet points under each section."
            )
        }

    # Default: normal analysis
    return {
        "mode": "normal",
        "instruction": "Give 5-6 bullet points. Lead with the most critical findings. Include RISK level."
    }


# ── PYTHON BRIEF BUILDER — formats evidence before LLM sees it ─────

def _build_brief(raw_output: str, fname: str, risk_score: dict) -> str:
    """
    Converts raw tool JSON into a clean, readable brief.
    The LLM gets this instead of raw JSON — much easier and faster to summarize.
    """
    lines = []
    try:
        data = json.loads(raw_output)
    except Exception:
        # Not JSON (e.g. smart_parse_log output or truncated)
        return f"FILE: {fname}\n{raw_output[:1000]}"

    log_type = data.get("log_type", fname)
    lines.append(f"=== {fname.upper()} ({log_type}) ===")

    # Auth log analysis
    if "failed_logins" in data:
        lines.append(f"- Failed logins: {data['failed_logins']}")
        lines.append(f"- Successful logins: {data.get('successful_logins', 0)}")

        if data.get("brute_force_detected"):
            top_ips = list(data.get("brute_force_ips", {}).items())[:5]
            lines.append(f"- BRUTE FORCE from: {', '.join(f'{ip}({c}x)' for ip, c in top_ips)}")

        targeted = list(data.get("targeted_users", {}).keys())[:6]
        if targeted:
            lines.append(f"- Targeted usernames: {', '.join(targeted)}")

        locs = data.get("ip_locations", {})
        if locs:
            loc_str = "; ".join(f"{ip}={loc}" for ip, loc in list(locs.items())[:5])
            lines.append(f"- Attacker geolocations: {loc_str}")

        # Flag logins from known attacker IPs as CRITICAL
        bad_ips = set(data.get("brute_force_ips", {}).keys())
        for ev in data.get("sample_success_events", []):
            if ev.get("ip") in bad_ips:
                lines.append(
                    f"- [CRITICAL] Accepted login for '{ev.get('user')}' "
                    f"from attacker IP {ev.get('ip')}"
                )

    # Web log analysis
    if "sql_injection" in data:
        sqli = data["sql_injection"]
        xss = data.get("xss_attacks", {})
        trav = data.get("directory_traversal", {})
        if sqli.get("detected"):  lines.append(f"- SQL INJECTION: {sqli['count']} attempts detected")
        if xss.get("detected"):   lines.append(f"- XSS ATTACKS: {xss['count']} attempts detected")
        if trav.get("detected"):  lines.append(f"- DIR TRAVERSAL: {trav['count']} attempts detected")
        lines.append(f"- Total HTTP requests: {data.get('total_requests', '?')}, "
                     f"Unique IPs: {data.get('unique_ips', '?')}")
        locs = data.get("ip_locations", {})
        if locs:
            lines.append(f"- Attacker geolocations: {'; '.join(f'{ip}={loc}' for ip, loc in list(locs.items())[:4])}")

    # Syslog analysis
    if "privilege_escalation" in data:
        pe = data["privilege_escalation"]
        sp = data.get("suspicious_processes", {})
        if pe.get("detected"):
            lines.append(f"- PRIV ESCALATION: {pe['count']} events")
            for ev in pe.get("events", [])[:3]:
                lines.append(f"  * {ev.get('line', '')[:120]}")
        if sp.get("detected"):
            lines.append(f"- SUSPICIOUS PROCESSES: {sp['count']} (e.g. nmap, nc, xmrig)")

    # Malware IOC analysis
    if "iocs" in data:
        iocs = data["iocs"]
        lines.append(f"- Total IOCs extracted: {data.get('total_iocs', 0)}")
        if iocs.get("ips"):     lines.append(f"- Malicious IPs: {', '.join(iocs['ips'][:8])}")
        if iocs.get("domains"): lines.append(f"- Malicious domains: {', '.join(iocs['domains'][:5])}")
        if iocs.get("urls"):    lines.append(f"- C2/Download URLs: {', '.join(iocs['urls'][:3])}")
        if iocs.get("sha256"):  lines.append(f"- File hashes (SHA256): {len(iocs['sha256'])} found")
        mc = data.get("malware_classification", {})
        if mc and mc != "unknown":
            lines.append(f"- Malware types: {', '.join(mc.keys())}")

    # Always append risk
    score = risk_score.get("score", "?")
    severity = risk_score.get("severity", "UNKNOWN")
    lines.append(f"- OVERALL RISK: {score}/100 — {severity}")

    # Append Legal Sections if present
    legal = data.get("legal_refs", {})
    if not legal and "applicable_laws" in data: # Handle raw tool output vs combined findings
        legal = data
    
    if legal.get("applicable_laws"):
        lines.append("\n=== APPLICABLE INDIAN CYBER LAWS ===")
        for law in legal["applicable_laws"][:4]:
            lines.append(f"- {law['title']}")
            lines.append(f"  * {law['description']}")

    return "\n".join(lines)


# ── MAIN AGENT ENTRY POINTS ─────────────────────────────────────────

def _detect_log_type(path: str) -> str:
    """Dynamically detect file type based on robust content signatures."""
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")[:8000]
        content_lower = content.lower()
        
        # 1. Malware IOCs - precise lookups for hashes, IPs, and threat terms
        if ("indicator of compromise" in content_lower or 
            re.search(r'\b[a-fA-F0-9]{32}\b', content) or # MD5
            re.search(r'\b[a-fA-F0-9]{64}\b', content) or # SHA256
            "malware" in content_lower or 
            "c2 " in content_lower):
            return "ioc"
            
        # 2. Web Access Logs - standard Apache/Nginx format patterns
        if re.search(r'(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+/[^\s]*\s+HTTP/1\.[01]', content):
            return "web"
            
        # 3. Auth Logs - Linux standard PAM/SSH logs
        if re.search(r'(?:sshd|CRON|su|sudo).*?(?:session opened|session closed|failed password|accepted password|invalid user)', content_lower):
            return "auth"
            
        # 4. Syslog - Linux standard daemon/kernel logs
        if re.search(r'(?:systemd|kernel:|NetworkManager|rsyslogd):', content):
            return "syslog"
            
    except Exception:
        pass
    return "unknown"

def _process_files(uploaded_files: list[dict], session_context: dict, step_count: int) -> Generator[dict, None, tuple[int, str, dict]]:
    """Shared pipeline to parse files, score risk, and build the brief. Yields UI steps and returns (new_step_count, full_brief, risk_res)."""
    raw_results = {}   # fname -> raw tool output string

    # STEP 1: Extract evidence with Python tools (no LLM)
    for f in uploaded_files:
        fpath = str(f['path']).replace("\\", "/")
        fname = f['name'].lower()

        if f['type'] == 'log' or fname.endswith('.txt') or fname.endswith('.log'):
            yield {"type": "act", "content": f"Parsing {fname}...", "step": step_count}
            step_count += 1
            try:
                log_type = _detect_log_type(fpath)
                
                if log_type == "auth":
                    res = parse_auth_log.invoke({"path": fpath})
                elif log_type == "web":
                    res = parse_web_log.invoke({"path": fpath})
                elif log_type == "syslog":
                    res = parse_syslog.invoke({"path": fpath})
                elif log_type == "ioc":
                    res = parse_malware_ioc.invoke({"path": fpath})
                else:
                    res = smart_parse_log.invoke({"path": fpath})
                    
                raw_results[fname] = res
                yield {"type": "observe", "content": f"Extracted evidence from {fname}.", "step": step_count}
            except Exception as e:
                yield {"type": "error", "content": f"Parser error on {fname}: {e}", "step": step_count}
            step_count += 1

        elif f['type'] == 'pdf':
            yield {"type": "act", "content": f"Reading PDF {fname}...", "step": step_count}
            step_count += 1
            try:
                res = read_pdf_document.invoke({"path": fpath})
                raw_results[fname] = res
                yield {"type": "observe", "content": "Extracted PDF text.", "step": step_count}
            except Exception as e:
                yield {"type": "error", "content": f"PDF error: {e}", "step": step_count}
            step_count += 1

        elif f['type'] == 'pcap':
            yield {"type": "act", "content": f"Analyzing PCAP {fname}...", "step": step_count}
            step_count += 1
            try:
                res = analyze_pcap_file.invoke({"path": fpath})
                raw_results[fname] = res
                yield {"type": "observe", "content": "Parsed packets.", "step": step_count}
            except Exception as e:
                yield {"type": "error", "content": f"PCAP error: {e}", "step": step_count}
            step_count += 1

        elif f['type'] == 'csv':
            yield {"type": "act", "content": f"Reading CSV {fname}...", "step": step_count}
            step_count += 1
            try:
                res = read_csv_file.invoke({"path": fpath})
                raw_results[fname] = res
                yield {"type": "observe", "content": "Parsed CSV.", "step": step_count}
            except Exception as e:
                yield {"type": "error", "content": f"CSV error: {e}", "step": step_count}
            step_count += 1

    if not raw_results:
        return step_count, "", {"score": 0, "severity": "UNKNOWN"}

    # LAYER A ENRICHMENT: Pass all raw results through Deterministic Extraction Engine
    from agent.layer_a_extractor import extract_all
    layer_a_findings = {}
    for fname, raw in raw_results.items():
        layer_a_findings[fname] = extract_all(raw)

    # STEP 2: Score risk in Python (no LLM) - LAYER B
    parsed_findings = []
    for raw in raw_results.values():
        try:
            parsed_findings.append(json.loads(raw))
        except Exception:
            parsed_findings.append({"notes": raw})
            
    # Combine findings (Old parsers)
    combined = {}
    for p in parsed_findings:
        for k, v in p.items():
            if isinstance(v, int) and isinstance(combined.get(k), int):
                combined[k] += v
            elif isinstance(v, list) and isinstance(combined.get(k, []), list):
                combined.setdefault(k, []).extend(v)
            elif isinstance(v, dict) and isinstance(combined.get(k, {}), dict):
                combined.setdefault(k, {}).update(v)
            else:
                if k not in combined:
                    combined[k] = v

    # Inject Layer A deterministic extractions into combined findings
    for fname, findings in layer_a_findings.items():
         for k, v in findings.items():
             if isinstance(v, list) and isinstance(combined.get(k, []), list):
                 combined.setdefault(k, []).extend(v)
             elif k not in combined:
                 combined[k] = v

    risk_res = {"score": 50, "severity": "MEDIUM"}

    yield {"type": "act", "content": "Scoring risk and matching laws...", "step": step_count}
    step_count += 1
    try:
        from tools.risk_scorer import score_risk
        from tools.law_matcher import match_laws
        
        risk_res = score_risk(combined)
        session_context['risk_score'] = risk_res
        
        legal_res = match_laws(combined)
        session_context['legal_refs'] = legal_res
        # Inject legal refs into the 'combined' dict so _build_brief can find them
        combined['legal_refs'] = legal_res

        yield {"type": "observe",
               "content": f"Risk Score: {risk_res.get('score', 0)}/100 ({risk_res.get('severity', '?')}) | Legal sections matched: {legal_res.get('count', 0)}",
               "step": step_count}
    except Exception as score_err:
        yield {"type": "observe", "content": f"Risk/Law fallback | Error: {score_err}", "step": step_count}
    step_count += 1

    # STEP 3: Build clean, human-readable brief in Python (no LLM)
    brief_parts = []
    for fname, raw in raw_results.items():
        brief_parts.append(_build_brief(raw, fname, risk_res))
        
    # Append Layer A specific findings to the brief so LLM has it strictly separated
    layer_a_block = ["=== LAYER A STRUCTURED EVIDENCE ==="]
    for k in ["ips", "domains", "urls", "hashes", "mitre_techniques", "persistence", "privilege_escalation", "exfiltration", "lateral_movement"]:
        if combined.get(k):
             layer_a_block.append(f"- {k.replace('_', ' ').title()}: {', '.join(combined[k][:20])}")
    full_brief = "\n\n".join(brief_parts) + "\n\n" + "\n".join(layer_a_block)

    session_context['last_brief'] = full_brief  # store for follow-up questions

    return step_count, full_brief, risk_res

def run_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict]
) -> Generator[dict, None, None]:
    """
    Smart RAG pipeline.
    Python does: parse -> score -> build brief.
    LLM does: read brief -> write answer matching user's requested format.
    """
    intent = _detect_intent(user_message)
    yield {"type": "think", "content": f"Mode: {intent['mode'].upper()} — starting analysis"}

    step_count = 1
    
    # Process files
    processor = _process_files(uploaded_files, session_context, step_count)
    try:
        while True:
            yield next(processor)
    except StopIteration as e:
        step_count, full_brief, risk_res = e.value

    if not full_brief:
        yield {"type": "final", "content": "No evidence found in uploaded files.", "step": step_count}
        return

    # LAYER D Constraint Parsing
    from agent.layer_d_validator import parse_constraints, build_instruction, validate_output
    constraints = parse_constraints(user_message)
    dynamic_instruction = build_instruction(constraints)

    # STEP 4: Send compact, mode-controlled prompt to LLM
    yield {"type": "think", "content": "Generating response...", "step": step_count}
    step_count += 1

    # Pre-build the overall risk line so LLM doesn't have to invent it
    risk_line = f"Overall Risk: {risk_res.get('score', 0)}/100 — {risk_res.get('severity', 'UNKNOWN')}"

    # Build Layer C prompt — conditional on Layer D constraints
    has_layer_d_constraints = bool(constraints.get("sections"))
    
    prompt = (
        "You are Cyrex, an offline forensic analysis agent.\n"
        f"Evidence brief:\n{full_brief[:4500]}\n\n"
        f"USER QUESTION: {user_message}\n\n"
        f"INSTRUCTIONS: {intent['instruction']}\n"
        f"{dynamic_instruction}\n"
        "OUTPUT RULES:\n"
    )
    
    if not has_layer_d_constraints:
        # Layer C default: lead with risk line
        prompt += f"- Start your answer with: {risk_line}\n"
    
    prompt += (
        "- Use numbered lists (1. 2. 3.) or short paragraphs. No markdown.\n"
        "- Do not use words like APT, state-sponsored, or nation-state unless found in evidence.\n"
        "- Do not invent IPs, domains, hashes, or techniques not in the evidence.\n"
        "- Answer immediately without preamble.\n\n"
        "ANSWER:"
    )

    llm = _get_llm()
    
    max_attempts = 3
    final_answer = ""
    
    for attempt in range(max_attempts):
        try:
            final_parts = []
            
            # If failing, tell LLM it failed
            retry_prefix = ""
            if attempt > 0:
                retry_prefix = "STRICT FORMAT VIOLATION DETECTED. PREVIOUS ATTEMPT FAILED THE VALIDATOR. FOLLOW EXACT WORD COUNTS AND STRUCTURE.\n"
                
            for chunk in llm.stream(retry_prefix + prompt):
                content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                if content:
                    final_parts.append(content)
                    current_text = "".join(final_parts)
                    # Only stream on first attempt to not spam UI
                    if attempt == 0:
                        yield {"type": "stream_chunk", "content": current_text, "step": step_count}
                    
            final_answer = "".join(final_parts).strip()
            
            # Remove retry string prefix if LLM echoed it
            if "STRICT FORMAT VIOLATION DETECTED" in final_answer:
                final_answer = final_answer.split("STRICT FORMAT VIOLATION DETECTED.")[-1].strip()
                final_answer = final_answer.split("COUNTS AND STRUCTURE.")[-1].strip()

            # Hard-trim for tiny mode so LLM can't exceed the budget
            if intent["mode"] == "tiny":
                sents = re.split(r'(?<=[.!?])\s+', final_answer.strip())
                final_answer = sents[0] if sents else final_answer[:120]
                
            # LAYER D Validation
            is_valid, err_msg = validate_output(final_answer, constraints)
            if is_valid:
                break
            else:
                yield {"type": "think", "content": f"Validator failed (attempt {attempt+1}): {err_msg}", "step": step_count}
                
        except Exception as e:
            yield {"type": "error", "content": f"LLM error: {e}", "step": step_count}
            break

    # Append to ongoing session summaries
    session_context.setdefault("all_summaries", []).append(f"**Query:** {user_message}\n{final_answer}")
    session_context['summary'] = "\n\n---\n\n".join(session_context["all_summaries"])

    # If stream was broken by retries, send a final block to overwrite
    yield {"type": "final", "content": final_answer, "step": step_count}
    step_count += 1

    # Skip report for quick requests — user just wants a fast answer
    if intent["mode"] in ("tiny", "short"):
        yield {"type": "observe", "content": "Analysis complete.", "step": step_count}
        return

    # Generate report for normal / detailed requests
    yield {"type": "act", "content": "Generating PDF and DOCX reports...", "step": step_count}
    try:
        from tools.report_generator import generate_report
        import datetime
        report_result = generate_report({
            "case_id": f"CW-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}",
            "iocs": session_context.get("all_iocs", []),
            "timeline": session_context.get("timeline", {}),
            "risk_score": risk_res,
            "legal_refs": session_context.get("legal_refs", {}),
            "summary": session_context['summary'],
            "files_analyzed": [f["name"] for f in uploaded_files],
            "session_context": session_context,
        })
        session_context["report_paths"] = report_result
        if report_result.get("pdf_path"):
            yield {"type": "report", "content": json.dumps(report_result), "step": step_count + 1}
        else:
            yield {"type": "observe", "content": "Report generation skipped.", "step": step_count + 1}
    except Exception as report_err:
        yield {"type": "error", "content": f"Report error: {report_err}", "step": step_count + 1}

    yield {"type": "observe", "content": "Analysis complete.", "step": step_count + 2}

def run_pentest_agent(user_message: str, session_context: dict, uploaded_files: list[dict]) -> Generator[dict, None, None]:
    """
    Pentest / Deep Investigation mode.
    First generates an outline based on user_message, then sequentially prompts LLM
    to write each section, finally generating the report.
    """
    step_count = 1
    yield {"type": "think", "content": "Mode: PENTEST — starting smart document generation", "step": step_count}
    step_count += 1
    
    llm = _get_llm()
    
    # Process files safely without looping exceptions
    processor = _process_files(uploaded_files, session_context, step_count)
    while True:
        try:
            yield next(processor)
        except StopIteration as e:
            step_count, full_brief, risk_res = e.value
            break

    # If parsing returned no brief but they requested a pentest, it's fine, we will just lack context
    evidence_context = f"\nEVIDENCE BRIEF:\n{full_brief}\n\nIMPORTANT: Use the evidence above to write the section. Do not invent logs if evidence is provided.\n" if full_brief else ""
    
    yield {"type": "act", "content": "Parsing target sections...", "step": step_count}
    step_count += 1
    
    titles = [t.strip() for t in user_message.split('\n') if t.strip()]
    if not titles:
        titles = ["Executive Summary", "Findings", "Recommendations"]
        
    yield {"type": "observe", "content": f"Processing {len(titles)} sections:\n" + "\n".join(f"- {t}" for t in titles), "step": step_count}
    step_count += 1
    
    # LAYER D Constraints for Pentest
    from agent.layer_d_validator import parse_constraints, build_instruction, validate_output
    constraints = parse_constraints(user_message)
    dynamic_instruction = build_instruction(constraints)

    full_report_parts = []
    
    for i, title in enumerate(titles):
        yield {"type": "act", "content": f"Drafting section {i+1}/{len(titles)}: {title}...", "step": step_count}
        step_count += 1
        
        # Build context of already written sections
        previous_context = ""
        if len(full_report_parts) > 0:
            previous_context = "\nPREVIOUSLY WRITTEN SECTIONS (Do NOT repeat information from these):\n"
            # Just show a snippet of previous parts if they are too long to save context window
            for part in full_report_parts:
                previous_context += f"{part[:300]}...\n---\n"
                
        section_prompt = (
            "You are an expert cybersecurity penetration tester writing a formal report.\n"
            "CRITICAL DIRECTIVE: You are generating this report ONE SECTION AT A TIME.\n"
            f"Your current task is to ONLY draft the section titled: '{title}'.\n"
            "DO NOT write or answer anything other than this specific topic. Stop immediately after finishing this specific section.\n\n"
            f"{dynamic_instruction}\n"
            "STRICT LAYER C RULES:\n"
            f"1. You MUST directly focus ONLY on '{title}'. If it asks for '10 points', give EXACTLY 10 points. If it asks 'under 10 words', keep them short!\n"
            "2. DO NOT use these formatting symbols at all: '*', '-', '#'. \n"
            "   Instead, ONLY use numbered lists (1., 2.) or actual bullet points (•) for all styling.\n"
            "3. Use the evidence provided below. Do NOT invent logs, IPs, or events.\n"
            "4. NEVER start with a generic preamble or header like 'Methodology' or 'In this report'. Answer the prompt IMMEDIATELY.\n"
            "5. STOP GENERATING once you have completed the specific section. Do NOT invent infinite loops or extraneous examples.\n"
            "6. Avoid using raw markdown `**` if it breaks formatting, but standard bolding is okay.\n"
            f"7. Do NOT answer any other sections in this response. Stick ONLY to '{title}'.\n"
            "8. DO NOT use words 'APT', 'state-sponsored', 'nation-state', 'sophisticated threat actor' unless explicitly found in evidence.\n\n"
            f"{previous_context}\n"
            f"{evidence_context}\n"
            "SECTION DRAFT:"
        )

        max_attempts = 3
        content = ""
        
        for attempt in range(max_attempts):
            try:
                final_parts = []
                retry_prefix = ""
                if attempt > 0:
                    retry_prefix = "STRICT FORMAT VIOLATION DETECTED. PREVIOUS ATTEMPT FAILED THE VALIDATOR. FOLLOW EXACT WORD COUNTS AND STRUCTURE.\n"

                for chunk in llm.stream(retry_prefix + section_prompt):
                    c = chunk.content if hasattr(chunk, 'content') else str(chunk)
                    if c:
                        final_parts.append(c)
                        current_text = "".join(final_parts)
                        if attempt == 0:
                            yield {"type": "stream_chunk", "content": current_text, "step": step_count}
                        
                content = "".join(final_parts).strip()
                
                # Cleanup retry string
                if "STRICT FORMAT VIOLATION DETECTED" in content:
                    content = content.split("STRICT FORMAT VIOLATION DETECTED.")[-1].strip()
                    content = content.split("COUNTS AND STRUCTURE.")[-1].strip()
                    
                # LAYER D Validation
                is_valid, err_msg = validate_output(content, constraints)
                if is_valid:
                    break
                else:
                    yield {"type": "think", "content": f"Validator failed on {title} (attempt {attempt+1}): {err_msg}", "step": step_count}

            except Exception as e:
                yield {"type": "error", "content": f"Failed to draft {title}: {e}", "step": step_count}
                content = f"Error generating section: {e}"
                break
            
        # Ensure it starts with a header
        if not content.startswith("#"):
            content = f"## {title}\n\n{content}"
            
        full_report_parts.append(content)
        
        # Send the complete section as a chat block immediately
        yield {"type": "section_done", "content": content, "step": step_count}
        yield {"type": "observe", "content": f"Completed {title}.", "step": step_count}
        step_count += 1
        
    full_report_md = "\n\n".join(full_report_parts)
    
    yield {"type": "think", "content": "Compiling final document...", "step": step_count}
    step_count += 1
    
    # Save the huge text to the chat summary
    session_context.setdefault("all_summaries", []).append(f"**Pentest Report:** {user_message}\n\n{full_report_md}")
    session_context['summary'] = full_report_md
    
    yield {"type": "final", "content": f"**Pentest Complete**\nGenerated a {len(titles)}-part document. See the downloadable report below.", "step": step_count}
    step_count += 1
    
    yield {"type": "act", "content": "Generating PDF and DOCX reports...", "step": step_count}
    
    try:
        from tools.report_generator import generate_report
        import datetime
        report_result = generate_report({
            "case_id": f"PT-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}",
            "iocs": session_context.get("all_iocs", []),
            "timeline": session_context.get("timeline", {}),
            "risk_score": risk_res, # Use calculated Layer B score
            "legal_refs": session_context.get("legal_refs", {}),
            "summary": full_report_md,
            "files_analyzed": [f["name"] for f in uploaded_files],
            "session_context": session_context,
        })
        session_context["report_paths"] = report_result
        if report_result.get("pdf_path"):
            yield {"type": "report", "content": json.dumps(report_result), "step": step_count + 1}
        else:
            yield {"type": "observe", "content": "Report generation skipped.", "step": step_count + 1}
    except Exception as report_err:
        yield {"type": "error", "content": f"Report error: {report_err}", "step": step_count + 1}
        
    yield {"type": "observe", "content": "Done.", "step": step_count + 2}


def run_ask_agent(user_message: str, session_context: dict, uploaded_files: list[dict]) -> Generator[dict, None, None]:
    """Dedicated Ask mode loop — purely conversational, bypassing intent logic."""
    step_count = 1
    yield {"type": "think", "content": "Thinking...", "step": step_count}
    step_count += 1

    llm = _get_llm()

    # If there's a previous brief in context, include it for follow-up questions
    context_note = ""
    if session_context.get("last_brief"):
        context_note = f"\nPREVIOUS ANALYSIS CONTEXT:\n{session_context['last_brief'][:800]}\n"

    # Minimal constraints for ask mode
    prompt = (
        "You are Cyrex, a helpful and expert cybersecurity AI assistant.\n"
        "STRICT RULES (follow exactly):\n"
        "- Answer the user's query directly and concisely.\n"
        "- If they are just greeting, respond politely.\n"
        "- Do NOT invent or hallucinate attacks, alerts, or data.\n"
        "- Do NOT add 'Risk Level', 'RISK LEVEL', or any severity label unless asked.\n"
        "- Use bullet points for lists. Do NOT use markdown headers (# ##).\n"
        "- DO NOT use words 'APT', 'state-sponsored', 'nation-state', 'sophisticated threat actor' unless explicitly found in evidence.\n"
        "- Only use facts from the context below if provided.\n"
        "- Start immediately. No preamble like 'As an AI' or 'Certainly'.\n"
        f"{context_note}\n"
        f"QUESTION: {user_message}\n\n"
        "ANSWER:"
    )

    try:
        # Instead of llm.invoke, we stream the output back block by block
        final_parts = []
        for chunk in llm.stream(prompt):
            content = chunk.content if hasattr(chunk, 'content') else str(chunk)
            if content:
                final_parts.append(content)
                current_text = "".join(final_parts)
                yield {"type": "stream_chunk", "content": current_text, "step": step_count}
                
        final = "".join(final_parts).strip()

        # Append to ongoing session summaries even from chat messages
        session_context.setdefault("all_summaries", []).append(f"**Query:** {user_message}\n{final}")
        session_context['summary'] = "\n\n---\n\n".join(session_context["all_summaries"])

        yield {"type": "final", "content": final, "step": step_count}
        step_count += 1
    except Exception as e:
        yield {"type": "error", "content": f"LLM error: {e}", "step": step_count}
        step_count += 1

    yield {"type": "observe", "content": "Done.", "step": step_count}


# ── PRIVACY SHIELD MODE ──────────────────────────────────────────────────────

def run_privacy_shield(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict],
    base_generator=None
):
    """
    Privacy Shield dual-mode pipeline:
    
    1. Run local Python tools to extract raw findings
    2. Phi-3 (local) anonymizes ALL findings — replaces real data with mocks
    3. Mocked data sent to OpenRouter online for deeper analysis
    4. Combined response returned
    
    Yields same step dict format as run_agent() for SSE streaming.
    """
    from privacy.anonymizer import Anonymizer
    from llm.online_client import analyze_mocked_evidence, is_online_available

    anonymizer = Anonymizer()
    
    if base_generator is None:
        base_generator = run_agent

    # Step 1 — Run local agent first (same as normal mode)
    yield {"type": "think", "content": "🔒 Privacy Shield active. Running local analysis first...", "step": 0}

    local_steps = []
    local_final = ""

    for step in base_generator(user_message, session_context, uploaded_files):
        local_steps.append(step)
        if step.get("type") == "final":
            local_final = step.get("content", "")
            # We intercept the inner generator's final block so the frontend doesn't drop the stream connection or print double answers
            yield {"type": "observe", "content": "Local analysis phase complete.", "step": step.get("step", 0)}
        else:
            yield step  # Stream local steps normally

    # Step 2 — Anonymize all collected findings
    yield {"type": "think", "content": "🔒 Anonymizing evidence with Phi-3 before online analysis...", "step": len(local_steps) + 1}

    # Build evidence package for anonymization
    evidence_package = {
        "local_findings": local_final,
        "iocs": session_context.get("all_iocs", []),
        "risk_score": session_context.get("risk_score", {}),
        "timeline": session_context.get("timeline", {}),
    }

    try:
        anonymized_data, mapping_summary = anonymizer.anonymize_dict(evidence_package)
        import json
        anonymized_text = json.dumps(anonymized_data, indent=2, default=str)

        replacements = mapping_summary.get("total_replacements", 0)
        yield {
            "type": "observe",
            "content": f"✅ Anonymization complete. {replacements} sensitive values replaced with mock data.\nReal evidence stays on your machine.",
            "step": len(local_steps) + 2
        }
    except Exception as e:
        yield {"type": "error", "content": f"Anonymization failed: {e}. Aborting online step.", "step": len(local_steps) + 2}
        return

    # Step 3 — Send mocked data to OpenRouter
    if not is_online_available():
        yield {
            "type": "error",
            "content": "⚠️ Online service unavailable (no internet or API key missing). Local analysis above is your complete result.",
            "step": len(local_steps) + 3
        }
        return

    yield {
        "type": "act",
        "content": "analyze_mocked_evidence(online=OpenRouter, data=anonymized_only)",
        "step": len(local_steps) + 3
    }

    try:
        online_analysis = analyze_mocked_evidence(anonymized_text, user_message)

        yield {
            "type": "final",
            "content": f"""🔒 **Privacy Shield Analysis Complete**

**LOCAL ANALYSIS (Phi-3):**
{local_final}

---

**ENHANCED ONLINE ANALYSIS (OpenRouter — anonymized data only):**
{online_analysis}

---
*Privacy guarantee: {mapping_summary.get('total_replacements', 0)} real values were replaced before any data left your machine.*""",
            "step": len(local_steps) + 4
        }

    except Exception as e:
        yield {
            "type": "error",
            "content": f"Online analysis failed: {e}. Your local analysis above is complete.",
            "step": len(local_steps) + 4
        }
