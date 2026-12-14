import re
import json
from collections import Counter, defaultdict
from datetime import datetime

class LogParser:
    """
    Handles: auth logs, syslog, apache/nginx, windows event logs, firewall logs
    Zero AI usage — pure regex + statistical analysis
    """

    PATTERNS = {
        "ip": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        "timestamp": r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}',
        "email": r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+',
        "hash_md5": r'\b[a-fA-F0-9]{32}\b',
        "hash_sha256": r'\b[a-fA-F0-9]{64}\b',
        "url": r'https?://[^\s<>"{}|\\^`\[\]]+',
        "failed_login": r'(failed|failure|invalid|incorrect).{0,30}(login|password|auth)',
        "privilege_esc": r'(sudo|su |runas|admin|root|privilege).{0,20}(granted|success|escalat|session opened for user root)',
        "port": r'port[:\s]+(\d{2,5})',
        "user": r'(user|username|account)[:\s]+([a-zA-Z0-9_\-\.]+)',
    }

    SUSPICIOUS_PORTS = {22, 23, 3389, 4444, 1337, 8080, 9001, 6667}
    KNOWN_BAD_PATTERNS = [
        "mimikatz", "meterpreter", "powersploit", "netcat", "nmap",
        "sqlmap", "hydra", "medusa", "john the ripper", "hashcat",
        "/etc/shadow", "/etc/passwd", "cmd.exe /c", "powershell -enc",
        "base64 -d", "wget http", "curl http", "chmod +x", "nc -lvp"
    ]

    def parse(self, text: str) -> dict:
        findings = {
            "ips": Counter(re.findall(self.PATTERNS["ip"], text)),
            "emails": list(set(re.findall(self.PATTERNS["email"], text))),
            "hashes": {
                "md5": list(set(re.findall(self.PATTERNS["hash_md5"], text))),
                "sha256": list(set(re.findall(self.PATTERNS["hash_sha256"], text)))
            },
            "urls": list(set(re.findall(self.PATTERNS["url"], text))),
            "failed_logins": len(re.findall(self.PATTERNS["failed_login"], text, re.IGNORECASE)),
            "privilege_escalations": len(re.findall(self.PATTERNS["privilege_esc"], text, re.IGNORECASE)),
            "timestamps": sorted(re.findall(self.PATTERNS["timestamp"], text)),
            "suspicious_keywords": [kw for kw in self.KNOWN_BAD_PATTERNS if kw.lower() in text.lower()],
            "users": list(set([m[1] for m in re.findall(self.PATTERNS["user"], text, re.IGNORECASE)]))
        }

        # Auto-score threat level WITHOUT AI
        score = 0
        if findings["failed_logins"] > 10: score += 30
        if findings["failed_logins"] > 50: score += 20
        if findings["privilege_escalations"] > 0: score += 25
        if findings["suspicious_keywords"]: score += len(findings["suspicious_keywords"]) * 10
        top_ips = [ip for ip, count in findings["ips"].most_common(5) if count > 20]
        if top_ips: score += 15

        findings["threat_score"] = min(score, 100)
        findings["threat_level"] = (
            "CRITICAL" if findings["threat_score"] >= 80 else
            "HIGH" if findings["threat_score"] >= 60 else
            "MEDIUM" if findings["threat_score"] >= 40 else
            "LOW"
        )
        findings["top_ips"] = findings["ips"].most_common(10)
        findings["timeline_start"] = findings["timestamps"][0] if findings["timestamps"] else None
        findings["timeline_end"] = findings["timestamps"][-1] if findings["timestamps"] else None

        return findings
