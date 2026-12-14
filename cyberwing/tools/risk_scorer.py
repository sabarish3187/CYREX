"""
Weighted risk scoring model (Layer B).
Deterministic rule-based scoring engine.
No LLM involved.
"""
import json
from collections import Counter
from typing import Any, Dict, List


def score_risk(findings) -> dict:
    """
    Score risk deterministically based on Layer A structured extraction.
    Uses attack_findings from log_parser for deep signal detection.
    Cap at 100.
    """
    if isinstance(findings, str):
        try:
            data = json.loads(findings)
        except Exception:
            data = {"evidence_lines": [findings]}
    else:
        data = findings

    if not isinstance(data, dict):
        data = {"evidence_lines": [str(data)]}

    score = 0
    breakdown = []

    def add(points: int, reason: str):
        nonlocal score
        if points > 0:
            score += int(points)
            breakdown.append(f"{reason} -> +{int(points)}")

    # ── Collect signals from all parsed files ──
    parsed_files = data.get("parsed_files", [])
    severity_counter = Counter()
    aggregate_failed_auth = 0
    aggregate_unique_ips = set()
    aggregate_total_events = 0
    parser_error_count = 0
    all_attack_findings = []

    if isinstance(parsed_files, list):
        for pf in parsed_files:
            if not isinstance(pf, dict):
                continue
            parsed = pf.get("parsed", {})
            if not isinstance(parsed, dict):
                continue
            if parsed.get("error"):
                parser_error_count += 1
            sev = parsed.get("severity_distribution", {})
            if isinstance(sev, dict):
                for k, v in sev.items():
                    try:
                        severity_counter[str(k).upper()] += int(v)
                    except Exception:
                        continue
            try:
                aggregate_failed_auth += int(parsed.get("failed_auth_events", 0) or 0)
            except Exception:
                pass
            uips = parsed.get("unique_source_ips", [])
            if isinstance(uips, list):
                for ip in uips:
                    if ip:
                        aggregate_unique_ips.add(str(ip))
            try:
                aggregate_total_events += int(parsed.get("total_events", 0) or 0)
            except Exception:
                pass
            # Collect attack findings from deep analysis
            af = parsed.get("attack_findings", {})
            if isinstance(af, dict):
                all_attack_findings.append(af)

    # ── Prepare text-based signals ──
    evidence: List[str] = []
    if "evidence_lines" in data:
        if isinstance(data["evidence_lines"], list):
            evidence.extend([str(x) for x in data["evidence_lines"] if x is not None])
        elif data["evidence_lines"] is not None:
            evidence.append(str(data["evidence_lines"]))

    all_text = " ".join([str(l) for l in evidence]).lower()

    # ── Check Layer A specific structured arrays ──
    has_c2 = False
    has_exfil = False
    has_priv_esc = False
    has_persistence = False
    has_lateral = False
    has_cred_dump = False

    if isinstance(data.get("exfiltration"), list) and len(data["exfiltration"]) > 0:
        has_exfil = True
    if isinstance(data.get("privilege_escalation"), list) and len(data["privilege_escalation"]) > 0:
        has_priv_esc = True
    if isinstance(data.get("persistence"), list) and len(data["persistence"]) > 0:
        has_persistence = True
    if isinstance(data.get("lateral_movement"), list) and len(data["lateral_movement"]) > 0:
        has_lateral = True

    # Check attack_phases_detected
    if "attack_phases_detected" in data:
        phases = data["attack_phases_detected"]
        if any("C2" in p for p in phases):
            has_c2 = True
        if any("Exfiltration" in p or "exfil" in p.lower() for p in phases):
            has_exfil = True
        if any("Privilege" in p for p in phases):
            has_priv_esc = True
        if any("Lateral" in p for p in phases):
            has_lateral = True
        if any("Persistence" in p for p in phases):
            has_persistence = True

    # Check URLs for C2
    urls = data.get("urls", [])
    if isinstance(urls, list) and any(".onion" in u or "c2" in u for u in urls):
        has_c2 = True
    if isinstance(data.get("malware_classification"), dict):
        has_c2 = True

    malicious_ips: List[str] = []
    if "ips" in data and isinstance(data["ips"], list):
        malicious_ips = [str(x) for x in data["ips"] if x]

    # IOC signals
    ioc_total = 0
    ioc_high = 0
    ioc_summary = {}
    if isinstance(data.get("iocs"), dict):
        ioc_total = int(data["iocs"].get("total", 0) or 0)
        ioc_high = int(data["iocs"].get("high_severity_count", 0) or 0)
        ioc_summary = data["iocs"].get("summary", {}) or {}

    # Credential dumping from text
    if "/etc/shadow" in all_text or "id_rsa" in all_text or "credential dump" in all_text or "mimikatz" in all_text:
        has_cred_dump = True

    # ── Score from deep attack findings ──
    total_exfil_bytes = 0
    total_brute_force_attempts = 0
    has_compromised_after_brute = False
    attack_phase_set = set()

    for af in all_attack_findings:
        # Brute force with rate analysis
        for bf in af.get("brute_force", []):
            attempts = bf.get("attempts", 0)
            total_brute_force_attempts += attempts
            rate = bf.get("rate_per_minute", 0)
            if bf.get("compromised_after"):
                has_compromised_after_brute = True

        # Account enumeration
        acct_enum = af.get("account_enumeration", [])
        if acct_enum:
            total_probes = sum(a.get("invalid_user_attempts", 0) for a in acct_enum)
            if total_probes >= 10:
                add(15, f"Account enumeration ({total_probes} invalid user probes)")
            elif total_probes >= 3:
                add(8, f"Account enumeration ({total_probes} invalid user probes)")

        # Large data transfers / exfiltration
        exfil_entries = af.get("data_exfiltration", []) + af.get("large_data_transfers", [])
        for entry in exfil_entries:
            total_exfil_bytes += entry.get("response_bytes", 0)
        if af.get("total_exfil_bytes"):
            total_exfil_bytes = max(total_exfil_bytes, af["total_exfil_bytes"])

        # Sensitive file access
        sensitive = af.get("sensitive_file_access", [])
        if sensitive:
            add(min(20, len(sensitive) * 5), f"Sensitive file access ({len(sensitive)} files)")

        # Lateral movement (from deep analysis)
        if af.get("lateral_movement"):
            has_lateral = True

        # Privilege escalation (from deep analysis)
        if af.get("privilege_escalation"):
            has_priv_esc = True

        # Persistence (from deep analysis)
        if af.get("persistence"):
            has_persistence = True

        # Credential dumping
        if af.get("credential_dumping"):
            has_cred_dump = True

        # Malware download
        if af.get("malware_download"):
            add(12, f"Malware download commands ({len(af['malware_download'])})")

        # Backdoor users
        if af.get("backdoor_users"):
            add(15, f"Backdoor user creation ({len(af['backdoor_users'])})")
            has_persistence = True

        # Collect attack phases
        for phase in af.get("attack_phases", []):
            attack_phase_set.add(phase)

    # ── Data exfiltration volume scoring ──
    if total_exfil_bytes > 50_000_000:  # >50 MB
        add(30, f"Massive data exfiltration ({total_exfil_bytes / 1_048_576:.1f} MB)")
        has_exfil = True
    elif total_exfil_bytes > 10_000_000:  # >10 MB
        add(25, f"Large data exfiltration ({total_exfil_bytes / 1_048_576:.1f} MB)")
        has_exfil = True
    elif total_exfil_bytes > 1_000_000:  # >1 MB
        add(18, f"Significant data transfer ({total_exfil_bytes / 1_048_576:.1f} MB)")
        has_exfil = True
    elif total_exfil_bytes > 500_000:  # >500 KB
        add(10, f"Notable data transfer ({total_exfil_bytes / 1024:.0f} KB)")

    # ── Core rule checks ──
    if has_c2:
        add(25, "Confirmed C2 infrastructure")
    if has_exfil and total_exfil_bytes == 0:  # Only add if not already scored by volume
        add(25, "Confirmed data exfiltration")
    if has_priv_esc:
        add(20, "Privilege escalation")
    if has_persistence:
        add(15, "Persistence detected")
    if has_lateral:
        add(10, "Lateral movement")
    if len(malicious_ips) > 3:
        add(5, "More than 3 malicious IPs")
    if has_cred_dump:
        add(15, "Credential dumping (/etc/shadow, id_rsa)")

    # ── Brute force scoring with rate awareness ──
    auth_signal = max(
        all_text.count("failed password") + all_text.count("authentication failure"),
        aggregate_failed_auth,
        total_brute_force_attempts,
    )
    if auth_signal >= 20:
        add(35, f"Sustained authentication abuse ({auth_signal} failures)")
    elif auth_signal >= 8:
        add(22, f"Repeated authentication failures ({auth_signal})")
    elif auth_signal >= 3:
        add(12, f"Low-volume authentication failures ({auth_signal})")

    # Compromised after brute force (confirmed breach)
    if has_compromised_after_brute:
        add(25, "Successful login after brute force — CONFIRMED COMPROMISE")

    # Root targeting
    root_target_count = all_text.count(" root ")
    if root_target_count > 0 and auth_signal > 0:
        add(14, "Targeting of privileged accounts detected")

    # Sudo abuse
    sudo_count = all_text.count("sudo")
    if sudo_count > 0 and ("failed" in all_text or "denied" in all_text):
        add(10, "Privilege escalation attempts/sudo abuse indicators")

    # ── IOC density scoring ──
    if ioc_high >= 10:
        add(20, f"High-severity IOC volume ({ioc_high})")
    elif ioc_high >= 5:
        add(14, f"High-severity IOC volume ({ioc_high})")
    elif ioc_high >= 2:
        add(8, f"High-severity IOC presence ({ioc_high})")

    if ioc_total >= 20:
        add(10, f"Large IOC set ({ioc_total})")
    elif ioc_total >= 10:
        add(6, f"Moderate IOC set ({ioc_total})")
    elif ioc_total >= 5:
        add(3, f"Small IOC set ({ioc_total})")

    if ioc_summary:
        url_count = int(ioc_summary.get("url", 0) or 0)
        domain_count = int(ioc_summary.get("domain", 0) or 0)
        hash_count = (int(ioc_summary.get("md5", 0) or 0) +
                      int(ioc_summary.get("sha1", 0) or 0) +
                      int(ioc_summary.get("sha256", 0) or 0))
        cve_count = int(ioc_summary.get("cve", 0) or 0)
        if url_count >= 3:
            add(5, f"Multiple suspicious URLs ({url_count})")
        if domain_count >= 3:
            add(4, f"Multiple suspicious domains ({domain_count})")
        if hash_count >= 3:
            add(4, f"Multiple malware hashes ({hash_count})")
        if cve_count >= 1:
            add(min(8, cve_count * 2), f"Known CVE references ({cve_count})")

    # ── Event-level signals ──
    high_events = int(severity_counter.get("HIGH", 0)) + int(severity_counter.get("CRITICAL", 0))
    if high_events >= 40:
        add(15, f"High volume of severe events ({high_events})")
    elif high_events >= 15:
        add(9, f"Repeated severe events ({high_events})")
    elif high_events >= 5:
        add(4, f"Multiple severe events ({high_events})")

    unique_src_count = len(aggregate_unique_ips)
    if unique_src_count >= 12:
        add(8, f"Broad source spread ({unique_src_count} source IPs)")
    elif unique_src_count >= 5:
        add(4, f"Moderate source spread ({unique_src_count} source IPs)")

    if aggregate_total_events >= 500:
        add(5, f"Large event volume ({aggregate_total_events})")

    # ── Multi-stage kill chain bonus ──
    # If attacker went through multiple MITRE phases, it's a coordinated attack
    kill_chain_phases = 0
    if has_c2: kill_chain_phases += 1
    if has_exfil: kill_chain_phases += 1
    if has_priv_esc: kill_chain_phases += 1
    if has_lateral: kill_chain_phases += 1
    if has_persistence: kill_chain_phases += 1
    if has_cred_dump: kill_chain_phases += 1
    if auth_signal >= 3: kill_chain_phases += 1

    if kill_chain_phases >= 5:
        add(20, f"Multi-stage attack chain detected ({kill_chain_phases} phases — advanced threat)")
    elif kill_chain_phases >= 3:
        add(12, f"Multi-stage attack detected ({kill_chain_phases} phases)")
    elif kill_chain_phases >= 2:
        add(5, f"Multiple attack tactics detected ({kill_chain_phases})")

    # Parsing quality notes
    if parser_error_count > 0:
        breakdown.append(f"Data quality note: {parser_error_count} file(s) had parse errors")

    # ── Web access log analysis scoring (Layer 2) ──
    _score_web_analysis(data, parsed_files, add)

    # Fallback: if nothing triggered but we have IPs
    if score == 0 and len(malicious_ips) > 0:
        add(5, f"Basic indicators detected ({len(malicious_ips)} IPs)")

    score = min(100, score)

    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 30:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "score": score,
        "severity": severity,
        "breakdown": breakdown if breakdown else ["No critical risk rules triggered."],
        "recommendation": _get_recommendation(severity),
        "evidence_stats": {
            "ioc_total": ioc_total,
            "ioc_high_severity": ioc_high,
            "external_ip_indicators": len(malicious_ips),
            "total_events": aggregate_total_events,
            "high_severity_events": high_events,
            "failed_auth_events": aggregate_failed_auth,
            "unique_source_ips": len(aggregate_unique_ips),
            "total_exfil_bytes": total_exfil_bytes,
            "kill_chain_phases": kill_chain_phases,
        },
    }


def _score_web_analysis(data: dict, parsed_files: list, add) -> None:
    """Score risk from web access log deterministic analysis."""
    web_analyses = []
    if isinstance(parsed_files, list):
        for pf in parsed_files:
            if not isinstance(pf, dict):
                continue
            parsed = pf.get("parsed", {})
            if isinstance(parsed, dict) and "web_analysis" in parsed:
                web_analyses.append(parsed["web_analysis"])

    if not web_analyses:
        return

    for wa in web_analyses:
        if not isinstance(wa, dict):
            continue

        attack_types = wa.get("attack_types") or []
        payloads = wa.get("suspicious_payloads", [])
        login = wa.get("login_analysis", {})
        burst = wa.get("burst_analysis", {})

        if "sql_injection" in attack_types:
            sqli_count = sum(1 for p in payloads if p.get("attack_type") == "sql_injection")
            if sqli_count >= 5:
                add(25, f"SQL injection attack ({sqli_count} payloads)")
            else:
                add(15, f"SQL injection attempts ({sqli_count} payloads)")

        if "xss" in attack_types:
            xss_count = sum(1 for p in payloads if p.get("attack_type") == "xss")
            add(12, f"XSS attack attempts ({xss_count} payloads)")

        if "command_injection" in attack_types:
            add(25, "Command injection attempts detected")

        if "path_traversal" in attack_types:
            add(15, "Path traversal attempts detected")

        if "webshell" in attack_types:
            add(30, "Web shell access/upload detected")

        if "admin_probe" in attack_types:
            probe_count = sum(1 for p in payloads if p.get("attack_type") == "admin_probe")
            add(8, f"Admin panel probing ({probe_count} attempts)")

        if "info_disclosure" in attack_types:
            add(10, "Sensitive file/config probing detected")

        if "scanner" in attack_types:
            add(12, "Automated vulnerability scanner detected")

        login_cls = login.get("classification", "")
        if login_cls == "brute_force":
            failures = login.get("login_failures", 0)
            add(30, f"Web login brute-force ({failures} failures)")
            if login.get("success_after_failure"):
                add(20, f"Successful login after brute-force from {len(login['success_after_failure'])} IP(s)")
        elif login_cls == "credential_stuffing":
            add(25, f"Credential stuffing attack ({login.get('unique_login_ips', 0)} IPs)")
        elif login_cls == "suspicious_login_activity":
            add(8, f"Suspicious web login activity ({login.get('login_failures', 0)} failures)")

        flagged_ips = burst.get("flagged_ips", [])
        if len(flagged_ips) >= 3:
            add(12, f"Multiple high-rate scanning IPs ({len(flagged_ips)})")
        elif flagged_ips:
            add(6, f"High-rate scanning from {len(flagged_ips)} IP(s)")

        status_anom = wa.get("status_anomalies", {})
        if "directory_enumeration" in status_anom:
            add(10, f"Directory enumeration ({status_anom['directory_enumeration'].get('count', 0)} 404s)")


def _get_recommendation(severity: str) -> str:
    recs = {
        "CRITICAL": "IMMEDIATE incident response required. Isolate affected systems. Preserve evidence. Notify CERT-In within 6 hours.",
        "HIGH": "Urgent investigation required. Block identified attacker IPs. Review access logs for lateral movement.",
        "MEDIUM": "Investigate within 24 hours. Monitor affected systems. Review firewall rules.",
        "LOW": "Routine monitoring recommended. No immediate action required."
    }
    return recs.get(severity, "Review findings.")
