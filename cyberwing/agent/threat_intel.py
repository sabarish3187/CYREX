import json
from pathlib import Path

# OFFLINE threat intel — baked-in databases, no internet needed
MITRE_TACTICS = {
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access / Persistence"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1059": {"name": "Command & Scripting Interpreter", "tactic": "Execution"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1041": {"name": "Exfiltration Over C2", "tactic": "Exfiltration"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact"},
    "T1566": {"name": "Phishing", "tactic": "Initial Access"},
    "T1055": {"name": "Process Injection", "tactic": "Defense Evasion"},
}

KEYWORD_TO_MITRE = {
    "brute force": "T1110", "failed login": "T1110", "hydra": "T1110", "medusa": "T1110",
    "failed_login": "T1110", # From the regex matcher counter
    "mimikatz": "T1003", "lsass": "T1003", "hashcat": "T1003",
    "powershell": "T1059", "cmd.exe": "T1059", "bash": "T1059",
    "crontab": "T1053", "schtask": "T1053",
    "sudo": "T1078", "runas": "T1078", "admin": "T1078",
    "rdp": "T1021", "ssh": "T1021", "psexec": "T1021",
    "encrypt": "T1486", "ransom": "T1486", "locked": "T1486",
    "phishing": "T1566", "attachment": "T1566",
    "wget http": "T1105", "curl http": "T1105", "nc -lvp": "T1090", "netcat": "T1090"
}

def map_to_mitre(keywords: list) -> list:
    matched = []
    for kw in keywords:
        for pattern, technique_id in KEYWORD_TO_MITRE.items():
            if pattern in kw.lower():
                t = MITRE_TACTICS.get(technique_id, {})
                matched.append({
                    "technique_id": technique_id,
                    "technique_name": t.get("name"),
                    "tactic": t.get("tactic"),
                    "triggered_by": kw
                })
    return matched

KNOWN_MALICIOUS_IPS = set([
    # Add your offline threat feed IPs here
    "185.220.101.0", "194.165.16.0", "45.142.212.0"
])

def check_ip_reputation(ip: str) -> dict:
    return {
        "ip": ip,
        "reputation": "MALICIOUS" if ip in KNOWN_MALICIOUS_IPS else "UNKNOWN",
        "note": "Offline reputation check only. No live lookup."
    }
