"""
Analyze CSV files with pandas.
Auto-detects CSV type and runs appropriate security analysis:
  - Network Traffic: threat labels, brute force, C2, exfiltration, lateral movement.
  - Transaction/Bank Fraud: failed transaction spikes, high-value anomalies, fraud patterns.
  - Browser History Forensics: malicious URL detection, suspicious site patterns.
  - VoIP/CDR: scam call patterns, VOIP fraud indicators.
  - Generic: basic stats + IOC extraction.
Returns structured findings that the risk scorer can properly consume.
"""
from pathlib import Path
import json
import re
from typing import Dict, List, Any, Optional, Union


def read_csv(path: str) -> dict:
    try:
        import pandas as pd
    except ImportError:
        return {"error": "pandas not installed"}

    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}"}

    try:
        df = pd.read_csv(str(p))
        cols = [c.lower() for c in df.columns]

        # Base info
        result = {
            "filename": p.name,
            "rows": len(df),
            "columns": list(df.columns),
            "head": df.head(5).to_dict(orient="records"),
        }

        # ── SMART TYPE DETECTION ────────────────────────────────────
        is_network = any(c in cols for c in ["src_ip", "source_ip", "dst_ip", "dest_ip",
                                               "src_port", "dst_port", "protocol", "flag"])
        is_transaction = any(c in cols for c in ["transaction_id", "account_number", "amount",
                                                  "txn", "utr", "reference_no", "debit", "credit"])
        is_browser_history = any(c in cols for c in ["url", "visit_count", "typed_count",
                                                       "transition_type", "page_title", "browser"])
        is_voip_cdr = any(c in cols for c in ["caller_id", "receiver_id", "call_id", "duration_sec",
                                               "gateway_ip", "cdr", "a_number", "b_number"])

        if is_network:
            result.update(_analyze_network_csv(df, cols))
        elif is_transaction:
            result.update(_analyze_transaction_csv(df, cols))
        elif is_browser_history:
            result.update(_analyze_browser_history_csv(df, cols))
        elif is_voip_cdr:
            result.update(_analyze_voip_cdr_csv(df, cols))
        else:
            result.update(_analyze_generic_csv(df, cols))

        return result

    except Exception as e:
        return {"error": f"CSV read failed: {e}"}


def _analyze_network_csv(df, cols: list) -> dict:
    """Deep security analysis for network traffic CSVs."""
    import pandas as pd

    # Normalize column names
    col_map = {c.lower(): c for c in df.columns}

    def gcol(name):
        """Get column by lowercase name, return None if missing."""
        return col_map.get(name)

    src_ip_col  = gcol("src_ip") or gcol("source_ip") or gcol("srcip")
    dst_ip_col  = gcol("dst_ip") or gcol("dest_ip") or gcol("dstip")
    src_port_col = gcol("src_port") or gcol("srcport")
    dst_port_col = gcol("dst_port") or gcol("dstport")
    proto_col   = gcol("protocol") or gcol("proto")
    flag_col    = gcol("flag") or gcol("flags") or gcol("tcp_flags")
    label_col   = gcol("threat_label") or gcol("label") or gcol("category")
    bytes_sent_col = gcol("bytes_sent") or gcol("bytes_out")
    bytes_recv_col = gcol("bytes_recv") or gcol("bytes_in")
    country_col = gcol("country")
    asn_col     = gcol("asn")

    findings: Dict[str, Any] = {}

    # ── Threat label breakdown ────────────────────────────────────────
    threat_labels = {}
    attack_phases = []
    failed_auth_events = 0
    suspicious_ports = []
    if label_col:
        label_counts = df[label_col].value_counts().to_dict()
        threat_labels = {str(k): int(v) for k, v in label_counts.items()}

        phase_map = {
            "BRUTE_FORCE":      "Brute Force / Initial Recon",
            "INITIAL_ACCESS":   "Initial Access",
            "MALWARE_DOWNLOAD": "Malware Download",
            "C2_CONNECT":       "C2 Communication",
            "C2_BEACON":        "C2 Beacon (Persistent)",
            "DATA_EXFIL":       "Data Exfiltration",
            "LATERAL_MOVE":     "Lateral Movement",
            "LATERAL_SPREAD":   "Lateral Spread",
            "REVERSE_SHELL":    "Reverse Shell / Execution",
            "PORT_SCAN":        "Reconnaissance / Port Scan",
            "RECON":            "Reconnaissance",
        }
        for label in label_counts:
            phase = phase_map.get(str(label).upper())
            if phase and phase not in attack_phases:
                attack_phases.append(phase)

        brute_rows = df[df[label_col].astype(str).str.upper().isin(["BRUTE_FORCE", "AUTHENTICATION_FAILURE"])]
        failed_auth_events = len(brute_rows)

    findings["threat_labels"] = threat_labels
    findings["attack_phases_detected"] = attack_phases
    findings["failed_auth_events"] = failed_auth_events

    # External IPs (non-RFC1918)
    def is_external(ip):
        s = str(ip)
        if s.startswith("10.") or s.startswith("192.168.") or s.startswith("127.") or s.startswith("169.254."): return False
        if re.match(r"^172\.(1[6-9]|2[0-9]|3[0-1])\.", s): return False
        return True

    # ── Source IP analysis ────────────────────────────────────────────
    if src_ip_col:
        top_srcs = df[src_ip_col].value_counts().head(10).to_dict()
        findings["top_source_ips"] = {str(k): int(v) for k, v in top_srcs.items()}

        ext_mask = df[src_ip_col].apply(is_external)
        external_ips = df.loc[ext_mask, src_ip_col].unique().tolist()
        findings["external_attacker_ips"] = external_ips[:20]

    # ── Destination port analysis ─────────────────────────────────────
    SUSPICIOUS_PORT_MAP = {
        22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
        27017: "MongoDB", 4444: "Metasploit default", 1080: "SOCKS proxy"
    }
    if dst_port_col:
        port_vals = pd.to_numeric(df[dst_port_col], errors="coerce").dropna().astype(int)
        for port, desc in SUSPICIOUS_PORT_MAP.items():
            if port in port_vals.values:
                entry = f"Port {port} ({desc})"
                if entry not in suspicious_ports:
                    suspicious_ports.append(entry)
    findings["suspicious_ports_found"] = suspicious_ports

    # ── Data volume analysis ──────────────────────────────────────────
    if bytes_sent_col:
        sent_vals = pd.to_numeric(df[bytes_sent_col], errors="coerce").dropna()
        total_mb = float(sent_vals.sum()) / (1024 * 1024)
        findings["total_data_sent_mb"] = round(total_mb, 2)
        exfil_rows = df[sent_vals > 1_000_000]   # >1 MB per flow
        if len(exfil_rows) > 0:
            if "Data Exfiltration" not in attack_phases:
                attack_phases.append("Data Exfiltration")
            findings["large_transfer_count"] = len(exfil_rows)

    # ── Country breakdown ─────────────────────────────────────────────
    if country_col:
        findings["source_countries"] = df[df[src_ip_col].apply(is_external) if src_ip_col else df.index][country_col].value_counts().head(10).to_dict()

    # ── IOC extraction ────────────────────────────────────────────────
    all_ips = []
    if src_ip_col:
        all_ips += df[src_ip_col].dropna().unique().tolist()
    if dst_ip_col:
        all_ips += df[dst_ip_col].dropna().unique().tolist()
    unique_ips: List[str] = list(set(all_ips))
    external_iocs = [ip for ip in unique_ips if is_external(ip)]
    
    ioc_sample = unique_ips[:50]
    findings["all_iocs"] = [{"type": "ipv4", "value": ip, "severity": "HIGH" if is_external(ip) else "LOW"} for ip in ioc_sample]
    findings["total_iocs"] = len(unique_ips)
    findings["high_severity_iocs"] = len(external_iocs)

    # ── Summary ───────────────────────────────────────────────────────
    findings["log_type"] = "Network Traffic CSV"
    findings["total_connections"] = len(df)

    return findings


def _analyze_transaction_csv(df, cols: list) -> dict:
    """Analyze bank transaction / UPI fraud logs."""
    import pandas as pd
    col_map = {c.lower(): c for c in df.columns}

    def gcol(*names):
        for n in names:
            if n in col_map:
                return col_map[n]
        return None

    ts_col = gcol("timestamp", "date", "datetime", "time")
    amount_col = gcol("amount", "debit", "credit", "value")
    status_col = gcol("status", "result", "state")
    account_col = gcol("account_number", "account", "acc_no")
    location_col = gcol("location", "city", "branch")
    ip_col = gcol("device_ip", "ip", "source_ip")
    txn_col = gcol("transaction_id", "txn_id", "reference_no", "utr")

    findings = {
        "log_type": "Bank Transaction / UPI Fraud Log",
        "total_transactions": len(df),
        "attack_phases_detected": [],
        "fraud_indicators": [],
        "iocs": [],
    }

    # Failed transaction analysis
    if status_col:
        status_vals = df[status_col].astype(str).str.upper()
        failed = df[status_vals.isin(["FAILED", "DECLINED", "REJECTED", "ERROR"])]
        success = df[status_vals == "SUCCESS"]
        findings["total_failed"] = len(failed)
        findings["total_success"] = len(success)
        findings["failure_rate_pct"] = round(len(failed) / max(len(df), 1) * 100, 1)

        if findings["failure_rate_pct"] > 20:
            findings["fraud_indicators"].append(
                f"HIGH FAILURE RATE: {findings['failure_rate_pct']}% transactions failed — possible credential stuffing or card testing"
            )
            findings["attack_phases_detected"].append("Credential Access (Card Testing / Account Takeover)")

    # High-value transaction analysis
    if amount_col:
        amounts = pd.to_numeric(df[amount_col], errors="coerce").dropna()
        if len(amounts) > 0:
            findings["max_amount"] = float(amounts.max())
            findings["avg_amount"] = round(float(amounts.mean()), 2)
            findings["total_amount"] = round(float(amounts.sum()), 2)

            high_value = df[amounts > 40000]
            if len(high_value) > 0:
                findings["high_value_transactions"] = len(high_value)
                findings["fraud_indicators"].append(
                    f"{len(high_value)} transactions above ₹40,000 detected — review for structuring / layering"
                )

    # Same IP multiple accounts (device fingerprinting)
    if ip_col and account_col:
        ip_account_groups = df.groupby(col_map[ip_col.lower()] if ip_col.lower() in col_map else ip_col)[account_col].nunique()
        suspicious_ips = ip_account_groups[ip_account_groups > 3]
        if len(suspicious_ips) > 0:
            findings["fraud_indicators"].append(
                f"MULTI-ACCOUNT per IP: {len(suspicious_ips)} IP(s) used for >3 different accounts — possible fraud network"
            )
            findings["attack_phases_detected"].append("Collection (Account Takeover / Fraud Network)")

    # Location diversity analysis
    if location_col:
        locations = df[location_col].value_counts().to_dict()
        findings["locations"] = {str(k): int(v) for k, v in locations.items()}

    # Extract IOCs: IPs
    if ip_col:
        for ip in df[ip_col].dropna().unique():
            ip_str = str(ip)
            import re
            if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', ip_str):
                findings["iocs"].append({"type": "ipv4", "value": ip_str, "severity": "MEDIUM"})

    if not findings["attack_phases_detected"] and findings["total_transactions"] > 0:
        findings["attack_phases_detected"].append("Impact (Financial Fraud Evidence)")

    findings["applicable_laws"] = [
        "IT Act 2000 - Section 66C (Identity Theft)",
        "IT Act 2000 - Section 66D (Online Fraud)",
        "IPC Section 420 (Cheating)",
        "Payment and Settlement Systems Act 2007",
    ]
    return findings


def _analyze_browser_history_csv(df, cols: list) -> dict:
    """Analyze browser history forensics CSV."""
    import re
    col_map = {c.lower(): c for c in df.columns}

    url_col = col_map.get("url")
    ts_col = col_map.get("timestamp") or col_map.get("date") or col_map.get("visit_time")
    count_col = col_map.get("visit_count")

    # Suspicious URL patterns
    suspicious_patterns = re.compile(
        r'(?:phish|malware|hack|darkweb|onion|tor2web|pastebin|0day|'  
        r'crack|keygen|free.?money|lottery|prize|nigeria|vpn\.free|apk\.down|'  
        r'bit\.ly|tinyurl|free.?android|mod\.apk)',
        re.IGNORECASE
    )
    known_malicious_tlds = (".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".cc", ".pw")

    findings = {
        "log_type": "Browser History Forensics",
        "total_urls": len(df),
        "suspicious_urls": [],
        "malicious_tld_urls": [],
        "attack_phases_detected": [],
        "iocs": [],
    }

    if url_col:
        for _, row in df.iterrows():
            url = str(row[url_col] or "")
            if suspicious_patterns.search(url):
                entry = {"url": url[:200]}
                if count_col:
                    entry["visit_count"] = int(row.get(count_col, 1))
                findings["suspicious_urls"].append(entry)
                findings["iocs"].append({"type": "url", "value": url[:200], "severity": "HIGH"})
            if any(url.lower().endswith(tld) or (f"{tld}/" in url.lower()) for tld in known_malicious_tlds):
                findings["malicious_tld_urls"].append(url[:200])
                findings["iocs"].append({"type": "url", "value": url[:200], "severity": "HIGH"})

    if findings["suspicious_urls"]:
        findings["attack_phases_detected"].append("Initial Access (Malicious URL Visits)")
    if findings["malicious_tld_urls"]:
        findings["attack_phases_detected"].append("Reconnaissance (Suspicious Domain Visits)")

    findings["total_suspicious"] = len(findings["suspicious_urls"]) + len(findings["malicious_tld_urls"])
    findings["applicable_laws"] = [
        "IT Act 2000 - Section 65 (Tampering with computer source)",
        "IT Act 2000 - Section 43 (Unauthorized access)",
    ]
    return findings


def _analyze_voip_cdr_csv(df, cols: list) -> dict:
    """Analyze VoIP Call Detail Records for telecom fraud / impersonation scams."""
    import re
    col_map = {c.lower(): c for c in df.columns}

    caller_col = col_map.get("caller_id") or col_map.get("a_number")
    receiver_col = col_map.get("receiver_id") or col_map.get("b_number")
    duration_col = col_map.get("duration_sec") or col_map.get("duration")
    gateway_col = col_map.get("gateway_ip")
    direction_col = col_map.get("direction")

    findings = {
        "log_type": "VoIP Call Detail Records (CDR)",
        "total_calls": len(df),
        "attack_phases_detected": [],
        "fraud_indicators": [],
        "iocs": [],
    }

    # Analyze callers for international numbers (used in scams)
    foreign_callers = []
    if caller_col:
        for caller in df[caller_col].dropna().astype(str).unique():
            # Indian mobile numbers start with +91 or 91 then 6-9
            if caller.startswith("+1") or caller.startswith("+44") or caller.startswith("+1-"):
                foreign_callers.append(caller)
            # Extract IP IOCs from gateway
        findings["unique_callers"] = int(df[caller_col].nunique())
        if foreign_callers:
            findings["foreign_callers"] = foreign_callers[:20]
            findings["fraud_indicators"].append(
                f"{len(foreign_callers)} foreign caller(s) detected — possible VOIP scam (FedEx/customs fraud)"
            )
            findings["attack_phases_detected"].append("Initial Access (Vishing / VOIP Fraud)")

    # Duration anomalies (very long calls may indicate social engineering)
    if duration_col:
        import pandas as pd
        durations = pd.to_numeric(df[duration_col], errors="coerce").dropna()
        if len(durations) > 0:
            findings["avg_duration_sec"] = round(float(durations.mean()), 1)
            findings["max_duration_sec"] = float(durations.max())
            long_calls = df[durations > 180]  # >3 minutes
            findings["long_calls_count"] = len(long_calls)
            if len(long_calls) > 5:
                findings["fraud_indicators"].append(
                    f"{len(long_calls)} calls >3 minutes — potential social engineering sessions"
                )

    # Extract gateway IPs
    if gateway_col:
        for ip in df[gateway_col].dropna().astype(str).unique():
            if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', ip):
                findings["iocs"].append({"type": "ipv4", "value": ip, "severity": "HIGH"})

    findings["applicable_laws"] = [
        "IT Act 2000 - Section 66D (Cheating by personation)",
        "Indian Telegraph Act - Section 25 (Telephone fraud)",
        "IPC Section 420 (Cheating)",
    ]
    return findings


def _analyze_generic_csv(df, cols: list) -> dict:
    """Generic CSV analysis — basic stats and IOC extraction."""
    import re
    findings = {
        "log_type": "Generic CSV Data",
        "total_rows": len(df),
        "iocs": [],
        "attack_phases_detected": [],
    }
    # Extract IPs from any column
    ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    url_re = re.compile(r'https?://[^\s"\']+')
    full_text = df.to_string()
    for ip in set(ip_re.findall(full_text)):
        findings["iocs"].append({"type": "ipv4", "value": ip, "severity": "MEDIUM"})
    for url in set(url_re.findall(full_text)):
        findings["iocs"].append({"type": "url", "value": url[:200], "severity": "MEDIUM"})
    return findings
