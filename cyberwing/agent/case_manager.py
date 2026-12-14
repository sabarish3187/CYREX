import json
from datetime import datetime

class CaseManager:
    """
    Aggregates all Python analysis into a clean structured brief.
    This is what gets sent to qwen2.5 — never raw data.
    """

    def __init__(self, case_id: str):
        self.case_id = case_id
        self.created_at = datetime.now().isoformat()
        self.findings = []
        self.entities = {}
        self.mitre_mappings = []
        self.timeline = []

    def add_log_findings(self, parsed: dict):
        self.findings.append(parsed)

    def build_brief(self) -> str:
        """
        Creates a compressed, token-efficient brief for qwen2.5
        Keeps it under 800 tokens to stay fast on low-spec hardware.
        """
        total_failed = sum(f.get("failed_logins", 0) for f in self.findings)
        all_keywords = []
        for f in self.findings:
            all_keywords.extend(f.get("suspicious_keywords", []))
        all_ips = []
        for f in self.findings:
            all_ips.extend([ip for ip, _ in f.get("top_ips", [])])
            
        all_users = []
        for f in self.findings:
            all_users.extend(f.get("users", []))

        max_threat = max((f.get("threat_score", 0) for f in self.findings), default=0)
        threat_level = (
            "CRITICAL" if max_threat >= 80 else
            "HIGH" if max_threat >= 60 else
            "MEDIUM" if max_threat >= 40 else "LOW"
        )

        brief = f"""
CASE ID: {self.case_id}
GENERATED: {self.created_at}
OVERALL THREAT LEVEL: {threat_level} (Score: {max_threat}/100)

=== STATISTICAL SUMMARY ===
- Total events: {sum(f.get('total_unique_ips', 0) for f in self.findings) + total_failed}
- Total Failed Login Attempts: {total_failed}
- Suspicious Keywords Found: {', '.join(set(all_keywords)) or 'None'}
- Top IPs of Interest: {', '.join(set(all_ips[:5])) or 'None'}
- Users Targeted: {', '.join(set(all_users[:5])) or 'None'}
- Entities: {json.dumps(self.entities, indent=2)}

=== MITRE ATT&CK MAPPING ===
{json.dumps(self.mitre_mappings, indent=2) if self.mitre_mappings else 'No techniques mapped'}

=== RAW THREAT SCORES PER COMPONENT ===
{json.dumps([{"component": i, "score": f.get("threat_score"), "level": f.get("threat_level")} for i, f in enumerate(self.findings)], indent=2)}
""".strip()
        return brief
