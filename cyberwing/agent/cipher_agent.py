import json
from .log_parser import LogParser
from .doc_analyzer import DocumentAnalyzer
from .threat_intel import map_to_mitre, check_ip_reputation
from .network_analyzer import NetworkAnalyzer
from .case_manager import CaseManager
import ollama

# CIPHER SYSTEM PROMPT to be used for LLM interaction
# CIPHER SYSTEM PROMPT to be used for LLM interaction
CIPHER_SYSTEM_PROMPT = """
You are CIPHER, an expert cybercrime investigation assistant.
You will receive a pre-analyzed case brief.
Your job is to interpret this structured data and produce a highly formal, professional investigation report.

STRICT RULES:
1. Only use facts present in the brief. Do NOT hallucinate data.
2. DO NOT mention that you are an AI, do not mention the "offline Python forensics engine", and do not explain how you got the data. Speak purely as the report author.
3. NEVER use conversational filler like "Here is the report" or "Based on the data provided". Just output the report directly.
4. Keep responses concise and clinical.
5. Format output in clean markdown.

RESPONSE STRUCTURE:
## 🔍 Executive Summary
[2-3 sentences summarizing the incident, threat level, and major compromise indicators]

## ⚠️ Tactical Findings
[Bullet points of the exact events, ports, IPs, and IOCs involved]

## 🎯 Threat Assessment
[Threat level + specific technical justification]

## 🛠️ Recommended Actions
[3-5 urgent remediation steps for the SOC/IR team]

Begin your analysis now.
"""

class CIPHERAgent:
    def __init__(self, case_id: str):
        self.parser = LogParser()
        self.doc_analyzer = DocumentAnalyzer()
        self.network_analyzer = NetworkAnalyzer()
        self.case = CaseManager(case_id)

    def ingest_file(self, filepath: str):
        """Step 1-4: Pure Python — no AI"""
        text = self.doc_analyzer.extract_text(filepath)
        log_findings = self.parser.parse(text)
        net_findings = self.network_analyzer.analyze_connections(text)
        entities = self.doc_analyzer.extract_entities(text)

        # MITRE mapping — pure Python
        keywords_to_check = log_findings.get("suspicious_keywords", [])
        if log_findings.get("failed_logins", 0) > 0:
            keywords_to_check.append("failed_login")
        mitre = map_to_mitre(keywords_to_check)

        # IP reputation — offline DB
        ip_rep = [check_ip_reputation(ip) for ip, _ in log_findings.get("top_ips", [])[:5]]

        self.case.add_log_findings({**log_findings, **net_findings})
        self.case.entities = entities
        self.case.mitre_mappings = mitre

        return log_findings, ip_rep

    def ask_stream(self, question: str = None, mode: str = "summary"):
        """
        Step 5: NOW we call qwen2.5 — only at the end
        Qwen 2.5 gets a compact brief, not raw files. Streams the output back.
        """
        brief = self.case.build_brief()

        user_message = f"""
OUTPUT MODE: {mode}
CASE BRIEF:
{brief}
"""
        if question:
            user_message += f"\nINVESTIGATOR QUESTION: {question}"

        response = ollama.chat(
            model="qwen2.5",
            messages=[
                {
                    "role": "system",
                    "content": CIPHER_SYSTEM_PROMPT
                },
                {
                    "role": "user",
                    "content": user_message
                }
            ],
            options={
                "temperature": 0.1,   # Low temp = consistent, factual
                "num_predict": 512,   # Cap tokens for speed on low-spec
                "num_ctx": 2048,      # Small context window = faster
            },
            stream=True
        )
        return response
