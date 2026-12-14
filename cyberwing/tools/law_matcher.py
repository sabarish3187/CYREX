"""
Dynamic cyber law matcher.
Maps investigation findings (attack types, IOCs, phases) to applicable laws.
Covers: India IT Act 2000, IPC/BNS, CERT-In, DPDP, GDPR, CFAA, CMA, Budapest Convention.
Matching is evidence-driven — each law has attack_types + keywords for precision matching.
"""
import json
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────────
# Comprehensive Cyber Law Database
# ─────────────────────────────────────────────────────────────────────────

CYBER_LAWS = {
    # ══════════════════════════════════════════════════════════════════════
    # INDIA — Information Technology Act 2000 (as amended 2008)
    # ══════════════════════════════════════════════════════════════════════
    "IT_Act_43": {
        "title": "IT Act 2000 — Section 43: Penalty for Damage to Computer System",
        "jurisdiction": "India",
        "description": "Unauthorized access, download, virus introduction, damage, disruption, denial of access, or charging services to another person's account on a computer system",
        "penalty": "Compensation up to Rs. 1 crore to affected party",
        "attack_types": ["malware", "ransomware", "data_destruction", "unauthorized_access", "denial_of_service", "virus", "worm", "trojan"],
        "keywords": ["malware", "virus", "ransomware", "damage", "unauthorized", "disrupt", "deny access", "worm", "trojan", "backdoor", "data destruction", "wipe", "format"],
    },
    "IT_Act_43A": {
        "title": "IT Act 2000 — Section 43A: Compensation for Failure to Protect Data",
        "jurisdiction": "India",
        "description": "Body corporate possessing sensitive personal data that fails to implement reasonable security practices, causing wrongful loss",
        "penalty": "Compensation to affected persons (no upper limit specified)",
        "attack_types": ["data_breach", "data_exfiltration", "sensitive_file_access"],
        "keywords": ["data breach", "sensitive data", "personal data", "security failure", "negligence", "customer data", "PII"],
    },
    "IT_Act_65": {
        "title": "IT Act 2000 — Section 65: Tampering with Computer Source Documents",
        "jurisdiction": "India",
        "description": "Knowingly concealing, destroying, or altering computer source code when required to be maintained by law",
        "penalty": "Imprisonment up to 3 years OR fine up to Rs. 2 lakh OR both",
        "attack_types": ["log_tampering", "evidence_destruction", "defense_evasion"],
        "keywords": ["source code", "tamper", "alter", "destroy", "log", "audit trail", "evidence"],
    },
    "IT_Act_66": {
        "title": "IT Act 2000 — Section 66: Computer Related Offences",
        "jurisdiction": "India",
        "description": "Dishonestly or fraudulently doing any act referred to in Section 43 (unauthorized access, data damage, virus introduction)",
        "penalty": "Imprisonment up to 3 years OR fine up to Rs. 5 lakh OR both",
        "attack_types": ["unauthorized_access", "hacking", "brute_force", "credential_access", "intrusion", "lateral_movement"],
        "keywords": ["unauthorized access", "hacking", "intrusion", "failed password", "authentication failure", "brute force", "credential", "lateral movement", "privilege escalation"],
    },
    "IT_Act_66B": {
        "title": "IT Act 2000 — Section 66B: Receiving Stolen Computer Resource",
        "jurisdiction": "India",
        "description": "Dishonestly receiving or retaining any stolen computer resource or communication device",
        "penalty": "Imprisonment up to 3 years OR fine up to Rs. 1 lakh OR both",
        "attack_types": ["data_theft", "data_exfiltration", "credential_dumping"],
        "keywords": ["stolen data", "unauthorized data", "data theft", "exfiltration", "dump"],
    },
    "IT_Act_66C": {
        "title": "IT Act 2000 — Section 66C: Identity Theft",
        "jurisdiction": "India",
        "description": "Fraudulently or dishonestly using electronic signature, password, or any other unique identification feature of another person",
        "penalty": "Imprisonment up to 3 years AND fine up to Rs. 1 lakh",
        "attack_types": ["credential_theft", "identity_theft", "credential_stuffing", "account_enumeration", "phishing"],
        "keywords": ["credential", "password", "identity", "impersonation", "phishing", "account takeover", "credential stuffing", "stolen password"],
    },
    "IT_Act_66D": {
        "title": "IT Act 2000 — Section 66D: Cheating by Personation Using Computer",
        "jurisdiction": "India",
        "description": "Cheating by personation by means of any communication device or computer resource",
        "penalty": "Imprisonment up to 3 years AND fine up to Rs. 1 lakh",
        "attack_types": ["phishing", "social_engineering", "impersonation", "bec"],
        "keywords": ["phishing", "fraud", "fake", "spoof", "impersonation", "social engineering", "business email compromise"],
    },
    "IT_Act_66E": {
        "title": "IT Act 2000 — Section 66E: Violation of Privacy",
        "jurisdiction": "India",
        "description": "Intentionally or knowingly capturing, publishing, or transmitting image of a private area of any person without consent",
        "penalty": "Imprisonment up to 3 years OR fine up to Rs. 2 lakh OR both",
        "attack_types": ["surveillance", "spyware", "privacy_violation"],
        "keywords": ["privacy", "image", "video", "surveillance", "spy", "camera", "recording", "webcam"],
    },
    "IT_Act_66F": {
        "title": "IT Act 2000 — Section 66F: Cyber Terrorism",
        "jurisdiction": "India",
        "description": "Acts that threaten unity, integrity, security, or sovereignty of India, or strike terror in the people using computer resources",
        "penalty": "Imprisonment which may extend to IMPRISONMENT FOR LIFE",
        "attack_types": ["critical_infrastructure_attack", "denial_of_service", "state_sponsored", "cyber_terrorism"],
        "keywords": ["critical infrastructure", "power grid", "government", "denial of service", "DDoS", "terrorism", "national security", "SCADA", "ICS"],
    },
    "IT_Act_67": {
        "title": "IT Act 2000 — Section 67: Publishing Obscene Material",
        "jurisdiction": "India",
        "description": "Publishing or transmitting obscene material in electronic form",
        "penalty": "First conviction: 3 years + Rs. 5 lakh. Subsequent: 5 years + Rs. 10 lakh",
        "attack_types": ["content_distribution"],
        "keywords": ["obscene", "pornography", "explicit", "offensive content"],
    },
    "IT_Act_67A": {
        "title": "IT Act 2000 — Section 67A: Sexually Explicit Material",
        "jurisdiction": "India",
        "description": "Publishing or transmitting material containing sexually explicit act in electronic form",
        "penalty": "First conviction: 5 years + Rs. 10 lakh. Subsequent: 7 years + Rs. 10 lakh",
        "attack_types": ["csam", "sextortion"],
        "keywords": ["sexually explicit", "sextortion", "revenge porn", "intimate images"],
    },
    "IT_Act_67B": {
        "title": "IT Act 2000 — Section 67B: Child Sexual Abuse Material",
        "jurisdiction": "India",
        "description": "Publishing or transmitting material depicting children in sexually explicit act",
        "penalty": "First conviction: 5 years + Rs. 10 lakh. Subsequent: 7 years + Rs. 10 lakh",
        "attack_types": ["csam"],
        "keywords": ["child", "minor", "CSAM", "child exploitation"],
    },
    "IT_Act_69": {
        "title": "IT Act 2000 — Section 69: Power to Issue Directions for Interception/Monitoring",
        "jurisdiction": "India",
        "description": "Government power to direct interception, monitoring, or decryption in interest of national security",
        "penalty": "Non-compliance: 7 years imprisonment + fine",
        "attack_types": ["lawful_interception"],
        "keywords": ["interception", "monitoring", "decryption", "surveillance", "wiretap"],
    },
    "IT_Act_69A": {
        "title": "IT Act 2000 — Section 69A: Power to Block Websites",
        "jurisdiction": "India",
        "description": "Government power to direct any agency to block public access to any information",
        "penalty": "Non-compliance: 7 years imprisonment + fine",
        "attack_types": [],
        "keywords": ["block", "website", "content removal"],
    },
    "IT_Act_72": {
        "title": "IT Act 2000 — Section 72: Breach of Confidentiality and Privacy",
        "jurisdiction": "India",
        "description": "Disclosure of information in breach of lawful contract by any person with access to electronic records",
        "penalty": "Imprisonment up to 2 years OR fine up to Rs. 1 lakh OR both",
        "attack_types": ["insider_threat", "data_leak", "data_breach"],
        "keywords": ["data breach", "leak", "disclosure", "exfiltration", "confidential", "insider", "unauthorized disclosure"],
    },
    "IT_Act_72A": {
        "title": "IT Act 2000 — Section 72A: Disclosure in Breach of Lawful Contract",
        "jurisdiction": "India",
        "description": "Disclosure of personal information while providing services under lawful contract without consent",
        "penalty": "Imprisonment up to 3 years OR fine up to Rs. 5 lakh OR both",
        "attack_types": ["data_breach", "insider_threat"],
        "keywords": ["personal information", "contract breach", "service provider", "disclosure"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # INDIA — IPC / Bharatiya Nyaya Sanhita (BNS) 2023
    # ══════════════════════════════════════════════════════════════════════
    "IPC_378": {
        "title": "IPC Section 378 / BNS 303: Theft",
        "jurisdiction": "India",
        "description": "Whoever intending to take dishonestly any movable property (includes digital data per judicial interpretation)",
        "penalty": "Imprisonment up to 3 years OR fine OR both",
        "attack_types": ["data_theft", "data_exfiltration"],
        "keywords": ["data theft", "stolen", "exfiltration", "steal"],
    },
    "IPC_420": {
        "title": "IPC Section 420 / BNS 318: Cheating and Dishonestly Inducing Delivery",
        "jurisdiction": "India",
        "description": "Cheating and dishonestly inducing delivery of property or making/altering valuable security",
        "penalty": "Imprisonment up to 7 years AND fine",
        "attack_types": ["fraud", "phishing", "bec", "social_engineering"],
        "keywords": ["fraud", "cheating", "financial", "online fraud", "scam", "payment", "bank"],
    },
    "IPC_463": {
        "title": "IPC Section 463 / BNS 336: Forgery",
        "jurisdiction": "India",
        "description": "Making a false document or electronic record with intent to cause damage or to commit fraud",
        "penalty": "Imprisonment up to 2 years OR fine OR both",
        "attack_types": ["forgery", "document_manipulation"],
        "keywords": ["forge", "false document", "fabricat", "counterfeit"],
    },
    "IPC_468": {
        "title": "IPC Section 468 / BNS 340: Forgery for Purpose of Cheating",
        "jurisdiction": "India",
        "description": "Forgery with intent to cheat",
        "penalty": "Imprisonment up to 7 years AND fine",
        "attack_types": ["forgery", "phishing"],
        "keywords": ["forgery", "cheat", "fake document"],
    },
    "IPC_471": {
        "title": "IPC Section 471 / BNS 343: Using Forged Document as Genuine",
        "jurisdiction": "India",
        "description": "Using any forged document or electronic record as genuine",
        "penalty": "Same as if he had forged such document",
        "attack_types": ["forgery", "impersonation"],
        "keywords": ["forged", "fake", "genuine", "false"],
    },
    "IPC_503": {
        "title": "IPC Section 503 / BNS 351: Criminal Intimidation",
        "jurisdiction": "India",
        "description": "Threatening any person with injury to person, reputation, or property",
        "penalty": "Imprisonment up to 2 years OR fine OR both",
        "attack_types": ["extortion", "ransomware", "sextortion"],
        "keywords": ["threat", "intimidation", "extortion", "ransom", "blackmail"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # INDIA — CERT-In & Regulatory
    # ══════════════════════════════════════════════════════════════════════
    "CERT_IN_2022": {
        "title": "CERT-In Directions (April 2022) — Mandatory Incident Reporting",
        "jurisdiction": "India",
        "description": "All service providers, intermediaries, data centres, body corporates, and government organizations must report cyber incidents to CERT-In within 6 hours of noticing",
        "penalty": "Non-compliance: Rs. 1 lakh per day up to Rs. 1 crore",
        "attack_types": ["any_incident"],
        "keywords": ["incident", "breach", "attack", "intrusion", "ransomware", "data breach", "data leak", "malware", "phishing", "DDoS"],
    },
    "CERT_IN_Log_Retention": {
        "title": "CERT-In Directions — Log Retention (180 Days)",
        "jurisdiction": "India",
        "description": "All entities must maintain logs of ICT systems for 180 days within Indian jurisdiction, synchronized with NTP",
        "penalty": "Non-compliance penalties under IT Act",
        "attack_types": [],
        "keywords": ["log retention", "audit log", "NTP", "180 days", "compliance"],
    },
    "DPDP_Act_2023": {
        "title": "Digital Personal Data Protection Act 2023 (DPDPA)",
        "jurisdiction": "India",
        "description": "Comprehensive data protection law for processing of digital personal data of individuals in India",
        "penalty": "Up to Rs. 250 crore for data breaches; Rs. 200 crore for children's data; Rs. 150 crore for non-compliance",
        "attack_types": ["data_breach", "pii_exposure", "sensitive_file_access"],
        "keywords": ["personal data", "PII", "user data", "data protection", "privacy breach", "aadhaar", "passport", "customer data", "consent"],
    },
    "RBI_DPSS": {
        "title": "RBI Directions on Digital Payment Security Controls (2021)",
        "jurisdiction": "India",
        "description": "Comprehensive security framework for digital payment systems and transactions",
        "penalty": "Regulatory action by RBI",
        "attack_types": ["payment_fraud", "financial_fraud"],
        "keywords": ["payment", "banking", "UPI", "card data", "financial", "transaction"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # INTERNATIONAL — GDPR (EU/EEA)
    # ══════════════════════════════════════════════════════════════════════
    "GDPR_Art33": {
        "title": "GDPR Article 33 — Notification of Personal Data Breach to Supervisory Authority",
        "jurisdiction": "EU/EEA",
        "description": "Controller shall notify supervisory authority within 72 hours of becoming aware of a personal data breach",
        "penalty": "Up to EUR 10 million or 2% of annual global turnover",
        "attack_types": ["data_breach", "pii_exposure"],
        "keywords": ["personal data", "data breach", "GDPR", "EU", "European", "notification"],
    },
    "GDPR_Art34": {
        "title": "GDPR Article 34 — Communication of Data Breach to Data Subject",
        "jurisdiction": "EU/EEA",
        "description": "When breach likely to result in high risk, controller must communicate to affected data subjects",
        "penalty": "Up to EUR 20 million or 4% of annual global turnover",
        "attack_types": ["data_breach", "pii_exposure"],
        "keywords": ["data subject", "notification", "high risk", "personal data breach"],
    },
    "GDPR_Art83": {
        "title": "GDPR Article 83 — Administrative Fines",
        "jurisdiction": "EU/EEA",
        "description": "Administrative fines for infringements of GDPR provisions",
        "penalty": "Up to EUR 20 million or 4% of annual global turnover, whichever is higher",
        "attack_types": ["data_breach", "non_compliance"],
        "keywords": ["GDPR", "fine", "penalty", "compliance", "data protection"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # USA — Computer Fraud and Abuse Act (CFAA)
    # ══════════════════════════════════════════════════════════════════════
    "CFAA_1030a1": {
        "title": "18 U.S.C. § 1030(a)(1) — Unauthorized Access to National Security Info",
        "jurisdiction": "USA",
        "description": "Knowingly accessing a computer without authorization to obtain national defense or restricted data",
        "penalty": "Up to 10 years (first offense), 20 years (subsequent)",
        "attack_types": ["espionage", "state_sponsored", "classified_access"],
        "keywords": ["national security", "classified", "espionage", "defense", "restricted"],
    },
    "CFAA_1030a2": {
        "title": "18 U.S.C. § 1030(a)(2) — Unauthorized Access to Information",
        "jurisdiction": "USA",
        "description": "Intentionally accessing a computer without authorization to obtain information from financial records, US government, or protected computer",
        "penalty": "Up to 5 years (first), 10 years (subsequent)",
        "attack_types": ["unauthorized_access", "data_theft", "data_exfiltration", "hacking"],
        "keywords": ["unauthorized access", "hacking", "data theft", "financial records", "protected computer"],
    },
    "CFAA_1030a5": {
        "title": "18 U.S.C. § 1030(a)(5) — Damaging a Computer/Information",
        "jurisdiction": "USA",
        "description": "Knowingly causing transmission of program/code resulting in damage to a protected computer",
        "penalty": "Up to 10 years (first), 20 years (subsequent)",
        "attack_types": ["malware", "ransomware", "data_destruction", "wiper", "denial_of_service"],
        "keywords": ["malware", "ransomware", "damage", "destroy", "virus", "wiper", "DDoS"],
    },
    "CFAA_1030a7": {
        "title": "18 U.S.C. § 1030(a)(7) — Extortion via Computer",
        "jurisdiction": "USA",
        "description": "Threatening to damage a protected computer or obtain information for extortion",
        "penalty": "Up to 5 years (first), 10 years (subsequent)",
        "attack_types": ["ransomware", "extortion"],
        "keywords": ["ransom", "extortion", "threat", "demand", "bitcoin", "cryptocurrency"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # UK — Computer Misuse Act 1990
    # ══════════════════════════════════════════════════════════════════════
    "CMA_S1": {
        "title": "Computer Misuse Act 1990 — Section 1: Unauthorized Access",
        "jurisdiction": "UK",
        "description": "Causing a computer to perform any function with intent to secure unauthorized access to any program or data",
        "penalty": "Up to 2 years imprisonment",
        "attack_types": ["unauthorized_access", "hacking", "brute_force"],
        "keywords": ["unauthorized access", "hacking", "brute force", "intrusion"],
    },
    "CMA_S2": {
        "title": "Computer Misuse Act 1990 — Section 2: Unauthorized Access with Intent",
        "jurisdiction": "UK",
        "description": "Unauthorized access with intent to commit or facilitate further offences",
        "penalty": "Up to 5 years imprisonment",
        "attack_types": ["unauthorized_access", "credential_theft", "privilege_escalation"],
        "keywords": ["unauthorized access", "intent", "further offence", "credential"],
    },
    "CMA_S3": {
        "title": "Computer Misuse Act 1990 — Section 3: Unauthorized Modification",
        "jurisdiction": "UK",
        "description": "Unauthorized acts with intent to impair operation of computer, prevent/hinder access, impair data",
        "penalty": "Up to 10 years imprisonment",
        "attack_types": ["malware", "ransomware", "data_destruction", "denial_of_service"],
        "keywords": ["malware", "ransomware", "modify", "impair", "damage", "DDoS"],
    },
    "CMA_S3ZA": {
        "title": "Computer Misuse Act 1990 — Section 3ZA: Unauthorized Acts Causing Serious Damage",
        "jurisdiction": "UK",
        "description": "Unauthorized acts causing serious damage to human welfare, economy, environment, or national security",
        "penalty": "Up to 14 years or LIFE (national security cases)",
        "attack_types": ["critical_infrastructure_attack", "cyber_terrorism"],
        "keywords": ["serious damage", "human welfare", "national security", "critical infrastructure"],
    },
    "CMA_S3A": {
        "title": "Computer Misuse Act 1990 — Section 3A: Making/Supplying Articles for Computer Misuse",
        "jurisdiction": "UK",
        "description": "Making, adapting, supplying, or offering to supply any article for use in computer misuse offences",
        "penalty": "Up to 2 years imprisonment",
        "attack_types": ["malware_development", "exploit_development"],
        "keywords": ["hacking tool", "exploit", "malware", "supply", "sell"],
    },

    # ══════════════════════════════════════════════════════════════════════
    # INTERNATIONAL — Budapest Convention on Cybercrime
    # ══════════════════════════════════════════════════════════════════════
    "Budapest_Art2": {
        "title": "Budapest Convention Article 2 — Illegal Access",
        "jurisdiction": "International",
        "description": "Access to the whole or any part of a computer system without right",
        "penalty": "As per domestic law of signatory states",
        "attack_types": ["unauthorized_access", "hacking"],
        "keywords": ["unauthorized access", "illegal access", "without right"],
    },
    "Budapest_Art4": {
        "title": "Budapest Convention Article 4 — Data Interference",
        "jurisdiction": "International",
        "description": "Damaging, deletion, deterioration, alteration, or suppression of computer data without right",
        "penalty": "As per domestic law of signatory states",
        "attack_types": ["data_destruction", "ransomware", "malware"],
        "keywords": ["data interference", "deletion", "alteration", "suppression"],
    },
    "Budapest_Art5": {
        "title": "Budapest Convention Article 5 — System Interference",
        "jurisdiction": "International",
        "description": "Serious hindering of functioning of a computer system without right",
        "penalty": "As per domestic law of signatory states",
        "attack_types": ["denial_of_service", "ransomware"],
        "keywords": ["system interference", "DDoS", "denial of service", "disruption"],
    },
    "Budapest_Art7": {
        "title": "Budapest Convention Article 7 — Computer-Related Forgery",
        "jurisdiction": "International",
        "description": "Input, alteration, deletion, or suppression of computer data resulting in inauthentic data",
        "penalty": "As per domestic law of signatory states",
        "attack_types": ["forgery", "log_tampering"],
        "keywords": ["forgery", "inauthentic", "falsification"],
    },
    "Budapest_Art8": {
        "title": "Budapest Convention Article 8 — Computer-Related Fraud",
        "jurisdiction": "International",
        "description": "Causing of a loss of property through input/alteration/deletion/suppression of computer data with fraudulent intent",
        "penalty": "As per domestic law of signatory states",
        "attack_types": ["fraud", "financial_fraud", "bec"],
        "keywords": ["fraud", "loss of property", "financial", "fraudulent"],
    },
}


# ─────────────────────────────────────────────────────────────────────────
# Attack type to law mapping for instant lookup
# ─────────────────────────────────────────────────────────────────────────

# Build reverse index: attack_type -> list of law_ids
_ATTACK_TYPE_INDEX = {}
for _law_id, _law in CYBER_LAWS.items():
    for _at in _law.get("attack_types", []):
        _ATTACK_TYPE_INDEX.setdefault(_at, []).append(_law_id)


def match_laws(findings: dict) -> dict:
    """
    Dynamically match investigation findings to applicable cyber laws.
    Uses both keyword matching AND attack-type matching from evidence.
    """
    search_text = _build_search_text(findings).lower()
    risk_score = findings.get("risk_score", {}).get("score", 0)
    if isinstance(risk_score, dict):
        risk_score = risk_score.get("score", 0)

    # Extract detected attack types from findings
    detected_attack_types = set()
    attack_findings = findings.get("attack_findings", {})
    if attack_findings.get("brute_force"):
        detected_attack_types.update(["brute_force", "credential_access"])
    if attack_findings.get("data_exfiltration") or attack_findings.get("large_data_transfers"):
        detected_attack_types.update(["data_exfiltration", "data_theft"])
    if attack_findings.get("lateral_movement"):
        detected_attack_types.add("lateral_movement")
    if attack_findings.get("privilege_escalation"):
        detected_attack_types.add("privilege_escalation")
    if attack_findings.get("malware_download"):
        detected_attack_types.add("malware")
    if attack_findings.get("credential_dumping"):
        detected_attack_types.update(["credential_theft", "credential_dumping"])
    if attack_findings.get("backdoor_users"):
        detected_attack_types.add("unauthorized_access")
    if attack_findings.get("persistence"):
        detected_attack_types.add("unauthorized_access")
    if attack_findings.get("sensitive_file_access"):
        detected_attack_types.update(["sensitive_file_access", "data_theft"])
    if attack_findings.get("account_enumeration"):
        detected_attack_types.add("account_enumeration")

    # Extract from attack phases
    for phase in findings.get("attack_phases_detected", []):
        pl = phase.lower()
        if "brute" in pl: detected_attack_types.add("brute_force")
        if "exfil" in pl: detected_attack_types.add("data_exfiltration")
        if "sql" in pl: detected_attack_types.add("hacking")
        if "xss" in pl: detected_attack_types.add("hacking")
        if "exploit" in pl: detected_attack_types.add("hacking")
        if "ransomware" in pl or "ransom" in pl: detected_attack_types.add("ransomware")
        if "malware" in pl: detected_attack_types.add("malware")
        if "phish" in pl: detected_attack_types.add("phishing")
        if "denial" in pl or "ddos" in pl: detected_attack_types.add("denial_of_service")
        if "web shell" in pl: detected_attack_types.update(["unauthorized_access", "malware"])
        if "credential" in pl: detected_attack_types.add("credential_access")
        if "lateral" in pl: detected_attack_types.add("lateral_movement")
        if "privilege" in pl: detected_attack_types.add("privilege_escalation")
        if "persistence" in pl: detected_attack_types.add("unauthorized_access")

    # Score each law
    applicable_laws = []
    matched_law_ids = set()

    for law_id, law in CYBER_LAWS.items():
        score = 0

        # Attack type matching (strongest signal)
        type_matches = detected_attack_types.intersection(set(law.get("attack_types", [])))
        score += len(type_matches) * 5

        # Keyword matching
        matched_keywords = [kw for kw in law["keywords"] if kw.lower() in search_text]
        score += len(matched_keywords) * 2

        if score > 0:
            relevance = "CRITICAL" if score >= 10 else "HIGH" if score >= 5 else "MEDIUM" if score >= 2 else "LOW"
            if risk_score >= 70 and score >= 2:
                relevance = "HIGH" if relevance == "MEDIUM" else relevance

            applicable_laws.append({
                "section": law_id,
                "title": law["title"],
                "jurisdiction": law.get("jurisdiction", ""),
                "description": law["description"],
                "penalty": law["penalty"],
                "matched_on": list(type_matches) + matched_keywords,
                "relevance": relevance,
                "match_score": score,
            })
            matched_law_ids.add(law_id)

    # Always include CERT-IN for any significant incident in India context
    if risk_score >= 30 and "CERT_IN_2022" not in matched_law_ids:
        cert_law = CYBER_LAWS["CERT_IN_2022"]
        applicable_laws.append({
            "section": "CERT_IN_2022",
            "title": cert_law["title"],
            "jurisdiction": "India",
            "description": cert_law["description"],
            "penalty": cert_law["penalty"],
            "matched_on": ["significant cyber incident detected"],
            "relevance": "HIGH",
            "match_score": 5,
        })

    # PII / data protection boost
    pii_keywords = ["pii", "personal data", "aadhaar", "passport", "customer data", "email dump", "credit card", "pan card", "phone number"]
    if any(k in search_text for k in pii_keywords):
        if "DPDP_Act_2023" not in matched_law_ids:
            dpdp = CYBER_LAWS["DPDP_Act_2023"]
            applicable_laws.append({
                "section": "DPDP_Act_2023",
                "title": dpdp["title"],
                "jurisdiction": "India",
                "description": dpdp["description"],
                "penalty": dpdp["penalty"],
                "matched_on": ["personal data indicators in evidence"],
                "relevance": "HIGH" if risk_score >= 50 else "MEDIUM",
                "match_score": 5,
            })

    # Sort by match score descending
    applicable_laws.sort(key=lambda l: l["match_score"], reverse=True)

    return {
        "applicable_laws": applicable_laws,
        "count": len(applicable_laws),
        "primary_sections": [l["section"] for l in applicable_laws if l["relevance"] in ("HIGH", "CRITICAL")],
        "jurisdictions_involved": list(set(l.get("jurisdiction", "") for l in applicable_laws)),
        "detected_attack_types": list(detected_attack_types),
        "note": "This is informational analysis. Consult a qualified legal professional for prosecution decisions.",
    }


def _build_search_text(findings: dict) -> str:
    """Flatten findings dict into searchable text."""
    parts = []

    def _flatten(obj, prefix=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                _flatten(v, f"{prefix}.{k}" if prefix else k)
        elif isinstance(obj, list):
            for item in obj:
                _flatten(item, prefix)
        else:
            parts.append(str(obj))

    _flatten(findings)
    return " ".join(parts)
