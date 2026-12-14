import re
import json

def extract_all(text: str) -> dict:
    """
    Deterministic Extraction Engine (Layer A).
    Strictly extracts hard intelligence from text using regex/patterns.
    Does NOT use an LLM. Does NOT invent evidence.
    """
    if not isinstance(text, str):
        text = str(text)

    # 1. Base network indicators
    # IPv4 (excluding common local/invalid ranges for simplicity, but capturing all for now)
    ips = list(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)))
    
    # Domains (basic matching)
    domains = list(set(re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|tk|onion|top|biz|info)\b', text)))
    
    # URLs
    urls = list(set(re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)))
    
    # Hashes
    md5s = list(set(re.findall(r'\b[a-fA-F0-9]{32}\b', text)))
    sha1s = list(set(re.findall(r'\b[a-fA-F0-9]{40}\b', text)))
    sha256s = list(set(re.findall(r'\b[a-fA-F0-9]{64}\b', text)))
    hashes = md5s + sha1s + sha256s

    # MITRE ATT&CK techniques
    mitre_techniques = list(set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b', text)))

    # 2. Behavioral indicators (lines matching specific patterns)
    persistence = []
    priv_esc = []
    exfil = []
    lateral = []
    
    text_lines = [line.strip() for line in text.split('\n') if line.strip()]

    # Patterns for behaviors
    # Cron persistence or SSH authorized_keys modifications
    for line in text_lines:
        lower_line = line.lower()
        
        # Persistence
        if ("cron" in lower_line or "crontab" in lower_line or 
            "authorized_keys" in lower_line or "systemd" in lower_line):
            if "chmod" in lower_line or "echo" in lower_line or "wget" in lower_line or "curl" in lower_line or "added" in lower_line or "modified" in lower_line:
                 persistence.append(line)
        
        # Privilege Escalation (UID=0, SUDO, su)
        if ("uid=0" in lower_line or "sudo" in lower_line or "su " in lower_line or "root" in lower_line):
            if "command=" in lower_line or "session opened" in lower_line or "passwd" in lower_line or "shadow" in lower_line:
                priv_esc.append(line)
                
        # Exfiltration
        if ("scp " in lower_line or "wget" in lower_line or "curl" in lower_line or "ftp" in lower_line or "upload" in lower_line or "transfer" in lower_line):
            exfil.append(line)
            
        # Lateral Movement
        if ("ssh " in lower_line or "nmap" in lower_line or "smb" in lower_line or "rpc" in lower_line):
            if "accepted publickey" in lower_line or "scan" in lower_line or "lateral" in lower_line:
                lateral.append(line)

    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
        "mitre_techniques": mitre_techniques,
        "persistence": list(set(persistence)),
        "privilege_escalation": list(set(priv_esc)),
        "exfiltration": list(set(exfil)),
        "lateral_movement": list(set(lateral)),
        "evidence_lines": text_lines[:50] # Store a sample of evidence lines for context
    }
