"""
Qdrant Knowledge Seeder.
Seeds the vector store with:
  1. Attack pattern knowledge (MITRE ATT&CK mapped)
  2. Cyber law database (India + international)
  3. IOC classification patterns
Run once on startup or manually to populate knowledge.
"""
import hashlib
import os
from typing import List

from agent.vector_store import QDRANT_AVAILABLE, STORAGE_PATH, EnterpriseRAG, _get_qdrant_client

# Lazy import — only needed if Qdrant is available
Document = None
def _get_document_class():
    global Document
    if Document is None:
        try:
            from langchain_core.documents import Document as _Doc
            Document = _Doc
        except ImportError:
            class _FallbackDoc:
                def __init__(self, page_content: str, metadata: dict = None):
                    self.page_content = page_content
                    self.metadata = metadata or {}
            Document = _FallbackDoc
    return Document

KNOWLEDGE_COLLECTION = "cyberwing_knowledge"
_seeded = False


# ─────────────────────────────────────────────────────────────────────────
# Attack Knowledge Base (comprehensive)
# ─────────────────────────────────────────────────────────────────────────

ATTACK_KNOWLEDGE = [
    {
        "id": "brute_force",
        "title": "Brute Force / Credential Stuffing Attack",
        "mitre_id": "T1110",
        "mitre_tactic": "Credential Access",
        "description": "Systematic attempt to gain access by trying many passwords or using leaked credential databases. Targets SSH (22), RDP (3389), HTTP login endpoints, FTP (21).",
        "indicators": "Multiple 'failed password' or 'authentication failure' entries from same IP. High rate (>5/min). Invalid user probes. HTTP 401/403 bursts on /login endpoints.",
        "impact": "Full account takeover, unauthorized access to sensitive systems, lateral movement starting point.",
        "severity": "HIGH to CRITICAL if followed by successful login",
        "detection_logic": "Count failed auth per source IP. Rate > 5/min or total > 10 = confirmed brute force. If same IP has subsequent success = CRITICAL compromise.",
    },
    {
        "id": "sql_injection",
        "title": "SQL Injection (SQLi)",
        "mitre_id": "T1190",
        "mitre_tactic": "Initial Access",
        "description": "Exploiting unsanitized web input to execute arbitrary SQL commands. Includes UNION-based, blind, time-based, and error-based SQLi.",
        "indicators": "URI contains: UNION SELECT, ' OR 1=1, --, ;DROP, SLEEP(), BENCHMARK(), information_schema, 0x hex encoding. HTTP 500 responses after suspicious queries.",
        "impact": "Full database compromise, data theft, admin account creation, webshell upload.",
        "severity": "CRITICAL",
        "detection_logic": "Regex match on URI/query params for SQL keywords. HTTP 200 after SQLi payload = successful exploitation.",
    },
    {
        "id": "xss",
        "title": "Cross-Site Scripting (XSS)",
        "mitre_id": "T1189",
        "mitre_tactic": "Initial Access",
        "description": "Injecting malicious scripts into web pages viewed by other users. Stored XSS persists in database; reflected XSS via URL parameters.",
        "indicators": "URI contains: <script>, javascript:, onerror=, onload=, %3Cscript, alert(). Encoded payloads in query strings.",
        "impact": "Session hijacking, credential theft, defacement, malware delivery to visitors.",
        "severity": "MEDIUM to HIGH",
        "detection_logic": "Regex match for script tags and event handlers in URI/parameters.",
    },
    {
        "id": "path_traversal",
        "title": "Path Traversal / Directory Traversal / LFI",
        "mitre_id": "T1083",
        "mitre_tactic": "Discovery",
        "description": "Accessing files outside web root using ../ sequences. Local File Inclusion (LFI) reads server files.",
        "indicators": "URI contains: ../, ..\\.., %2e%2e, /etc/passwd, /etc/shadow, /proc/self/environ, php://filter.",
        "impact": "Read server configuration, credentials, source code. Can escalate to RCE via log poisoning.",
        "severity": "HIGH to CRITICAL if sensitive files accessed",
        "detection_logic": "Regex for ../ patterns in URI. HTTP 200 on /etc/passwd path = confirmed access.",
    },
    {
        "id": "command_injection",
        "title": "OS Command Injection",
        "mitre_id": "T1059",
        "mitre_tactic": "Execution",
        "description": "Injecting OS commands through web application parameters. Uses semicolons, pipes, backticks to chain commands.",
        "indicators": "URI/params contain: ;ls, |cat, `whoami`, $(id), /bin/bash, cmd.exe, powershell.exe. Encoded variants.",
        "impact": "Full server compromise, reverse shell, data exfiltration, malware installation.",
        "severity": "CRITICAL",
        "detection_logic": "Regex for shell metacharacters and command names in parameters.",
    },
    {
        "id": "privilege_escalation",
        "title": "Privilege Escalation",
        "mitre_id": "T1068",
        "mitre_tactic": "Privilege Escalation",
        "description": "Gaining higher permissions (root/SYSTEM/admin) from lower-privilege account via kernel exploits, SUID abuse, sudo misconfig, or UAC bypass.",
        "indicators": "sudo commands, su to root, chmod +s, setuid, pkexec, CVE exploits, UAC bypass tools.",
        "impact": "Full system control, ability to modify security controls, deploy rootkits, access all data.",
        "severity": "CRITICAL",
        "detection_logic": "Monitor sudo logs, SUID file changes, unexpected root sessions. sudo success after failed attempts = escalation.",
    },
    {
        "id": "lateral_movement",
        "title": "Lateral Movement",
        "mitre_id": "T1021",
        "mitre_tactic": "Lateral Movement",
        "description": "Moving from one compromised host to others within internal network using stolen credentials or exploits.",
        "indicators": "Internal IP to internal IP connections (RFC1918). SSH/RDP/SMB/WMI between servers. PSExec, WinRM usage.",
        "impact": "Domain-wide compromise, access to high-value targets, data collection from multiple hosts.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "RFC1918 src→dst with auth events. Multiple internal hosts contacted from single compromised host.",
    },
    {
        "id": "data_exfiltration",
        "title": "Data Exfiltration",
        "mitre_id": "T1041",
        "mitre_tactic": "Exfiltration",
        "description": "Unauthorized transfer of data from compromised environment. Uses HTTP, DNS tunneling, FTP, SCP, or cloud storage.",
        "indicators": "Large response sizes (>500KB) on database/dump paths. wget/curl/scp to external IPs. DNS queries with encoded data. Unusual outbound traffic volume.",
        "impact": "Intellectual property theft, PII exposure, regulatory violations (GDPR/DPDP penalties), competitive damage.",
        "severity": "CRITICAL",
        "detection_logic": "Monitor response_bytes > 500KB. Track total data volume per IP. Flag dump/export/backup paths with 200 status.",
    },
    {
        "id": "ransomware",
        "title": "Ransomware",
        "mitre_id": "T1486",
        "mitre_tactic": "Impact",
        "description": "Encrypting victim's files and demanding ransom payment. Modern variants also exfiltrate data (double extortion).",
        "indicators": "Mass file rename (.encrypted, .locked, .crypto extensions). Ransom note files. Bitcoin/Monero wallet addresses. Process killing (taskkill, kill -9).",
        "impact": "Business disruption, data loss, financial extortion, reputational damage.",
        "severity": "CRITICAL",
        "detection_logic": "File extension changes, ransom note creation, cryptocurrency addresses in logs, mass file operations.",
    },
    {
        "id": "webshell",
        "title": "Web Shell / Backdoor",
        "mitre_id": "T1505.003",
        "mitre_tactic": "Persistence",
        "description": "Server-side script uploaded to maintain persistent access. Common shells: c99, r57, b374k, China Chopper.",
        "indicators": "POST requests to unusual PHP/ASP/JSP files in upload directories. Files named shell.php, cmd.php, backdoor.asp. Eval/exec in uploaded files.",
        "impact": "Persistent remote access, command execution, data theft, further exploitation.",
        "severity": "CRITICAL",
        "detection_logic": "HTTP 200 on known webshell filenames. POST to files in /uploads/, /tmp/, /images/ with .php extension.",
    },
    {
        "id": "reconnaissance",
        "title": "Active Reconnaissance / Scanning",
        "mitre_id": "T1595",
        "mitre_tactic": "Reconnaissance",
        "description": "Probing target to discover hosts, ports, services, and vulnerabilities. Tools: Nmap, Masscan, Nikto, Gobuster.",
        "indicators": "Port sweep from single IP. Sequential IP scanning. HTTP 404 bursts on known paths (.env, .git, wp-admin). Scanner user agents.",
        "impact": "Information gathering for targeted attacks. Discovery of vulnerable services.",
        "severity": "MEDIUM",
        "detection_logic": "High 404 rate from single IP. Scanner user agent strings. Sequential port connections.",
    },
    {
        "id": "persistence",
        "title": "Persistence Mechanisms",
        "mitre_id": "T1053",
        "mitre_tactic": "Persistence",
        "description": "Maintaining access across reboots via cron jobs, scheduled tasks, startup scripts, registry keys, service installation.",
        "indicators": "New cron entries, schtasks /create, registry Run keys modified, new systemd services, rc.local changes, authorized_keys additions.",
        "impact": "Long-term covert access, recurring compromise even after password changes.",
        "severity": "HIGH",
        "detection_logic": "Monitor cron/schtasks changes, new services, startup script modifications, authorized_keys additions.",
    },
    {
        "id": "credential_dumping",
        "title": "Credential Dumping",
        "mitre_id": "T1003",
        "mitre_tactic": "Credential Access",
        "description": "Extracting credentials from OS memory, SAM database, NTDS.dit, /etc/shadow, or browser stores.",
        "indicators": "Access to /etc/shadow, SAM, NTDS.dit. Tools: mimikatz, hashdump, secretsdump. SCP of credential files.",
        "impact": "Mass credential compromise enabling lateral movement and privilege escalation.",
        "severity": "CRITICAL",
        "detection_logic": "File access patterns on credential stores. Known tool names in logs. SCP/copy of shadow/SAM files.",
    },
    {
        "id": "phishing",
        "title": "Phishing / Social Engineering",
        "mitre_id": "T1566",
        "mitre_tactic": "Initial Access",
        "description": "Deceptive emails/messages to steal credentials or deliver malware. Includes spear phishing, whaling, and BEC.",
        "indicators": "Suspicious email headers, spoofed sender domains, malicious attachments, credential harvesting URLs, lookalike domains.",
        "impact": "Credential theft, malware infection, financial fraud (BEC), initial foothold for APT.",
        "severity": "HIGH",
        "detection_logic": "Email header analysis, domain reputation, attachment hash matching, URL reputation.",
    },
    {
        "id": "ddos",
        "title": "Denial of Service (DoS/DDoS)",
        "mitre_id": "T1498",
        "mitre_tactic": "Impact",
        "description": "Overwhelming target with traffic to cause unavailability. Includes volumetric, protocol, and application-layer attacks.",
        "indicators": "Traffic spike from many IPs. SYN flood, UDP flood, HTTP flood. Amplification (DNS, NTP, Memcached). Slowloris patterns.",
        "impact": "Service unavailability, revenue loss, SLA violations, operational disruption.",
        "severity": "HIGH to CRITICAL for critical services",
        "detection_logic": "Traffic volume anomaly, connection rate per IP, SYN/ACK ratio, HTTP request rate.",
    },
    {
        "id": "insider_threat",
        "title": "Insider Threat",
        "mitre_id": "T1078",
        "mitre_tactic": "Initial Access",
        "description": "Malicious or negligent actions by authorized users. Includes data theft, sabotage, and policy violations.",
        "indicators": "Unusual access patterns by legitimate users. Large data downloads. Access outside business hours. Accessing files outside role scope.",
        "impact": "Data breach, intellectual property theft, system sabotage.",
        "severity": "HIGH",
        "detection_logic": "User behavior anomaly, off-hours access, large data transfers by internal accounts, access to restricted files.",
    },
    {
        "id": "log4shell",
        "title": "Log4Shell (CVE-2021-44228)",
        "mitre_id": "T1190",
        "mitre_tactic": "Initial Access",
        "description": "Critical RCE vulnerability in Apache Log4j allowing arbitrary code execution via JNDI lookup in log messages.",
        "indicators": "URI/headers contain: ${jndi:ldap://, ${jndi:rmi://, ${jndi:dns://. Obfuscated variants: ${${lower:j}ndi:}.",
        "impact": "Remote code execution, full server compromise, supply chain attacks.",
        "severity": "CRITICAL",
        "detection_logic": "Regex for jndi: patterns in all HTTP fields including headers, user agent, and parameters.",
    },
    {
        "id": "account_enumeration",
        "title": "Account Enumeration",
        "mitre_id": "T1589",
        "mitre_tactic": "Reconnaissance",
        "description": "Discovering valid usernames by analyzing different error responses for valid vs invalid accounts.",
        "indicators": "Multiple 'invalid user' or 'unknown user' from single IP with different usernames. Timing differences in auth responses.",
        "impact": "Attacker learns valid usernames for targeted brute force or social engineering.",
        "severity": "MEDIUM",
        "detection_logic": "Count distinct invalid user attempts per source IP. >= 5 distinct users = confirmed enumeration.",
    },
    {
        "id": "supply_chain",
        "title": "Supply Chain Compromise",
        "mitre_id": "T1195",
        "mitre_tactic": "Initial Access",
        "description": "Compromising software supply chain (dependencies, updates, build systems) to distribute malware to downstream users.",
        "indicators": "Unexpected dependency changes, suspicious package versions, modified checksums, typosquatting packages.",
        "impact": "Mass compromise of downstream users, difficult to detect, long-term persistent access.",
        "severity": "CRITICAL",
        "detection_logic": "Package integrity verification, dependency audit, build reproducibility checks.",
    },
    {
        "id": "mitm",
        "title": "Man-in-the-Middle (MITM) / ARP Spoofing",
        "mitre_id": "T1557",
        "mitre_tactic": "Credential Access",
        "description": "Intercepting communications between two parties by positioning attacker between them. ARP spoofing poisons ARP cache to redirect LAN traffic. SSL stripping downgrades HTTPS to HTTP.",
        "indicators": "Duplicate ARP replies for same IP, MAC address changes, SSL certificate warnings, unexpected gateway MAC changes, gratuitous ARP broadcasts.",
        "impact": "Credential interception, session hijacking, data theft, DNS manipulation, payment data capture.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "ARP table anomalies: two IPs with same MAC or gateway MAC changed. Wireshark: arp.duplicate-address-detected filter. Unexpected SSL certificate changes.",
    },
    {
        "id": "dns_hijacking",
        "title": "DNS Hijacking / DNS Cache Poisoning",
        "mitre_id": "T1584.002",
        "mitre_tactic": "Resource Development",
        "description": "Manipulating DNS responses to redirect users to malicious IPs. Includes router DNS hijack, ISP-level hijack, and Kaminsky cache poisoning attacks.",
        "indicators": "DNS responses pointing to unexpected IPs, NXDOMAIN for legitimate domains, TTL anomalies, DNS over non-standard ports, large DNS response sizes.",
        "impact": "Phishing, credential harvesting, malware delivery, traffic interception.",
        "severity": "HIGH",
        "detection_logic": "Compare DNS response IPs against known-good. Flag DNS responses from non-authoritative servers. PCAP: filter dns.flags.response == 1 and check answer IPs.",
    },
    {
        "id": "cryptojacking",
        "title": "Cryptojacking / Illicit Cryptocurrency Mining",
        "mitre_id": "T1496",
        "mitre_tactic": "Impact",
        "description": "Unauthorized use of victim's computing resources to mine cryptocurrency (Monero, Bitcoin). Delivered via web scripts (Coinhive-type), malware, or cloud resource abuse.",
        "indicators": "CPU/GPU usage spike to 80-100%, high network traffic to mining pool IPs, connections to known mining pools (pool.minexmr.com, moneroocean.stream, xmrpool.eu), process names: xmrig, minerd, cpuminer.",
        "impact": "Resource exhaustion, degraded performance, increased cloud costs, hardware damage from overheating.",
        "severity": "MEDIUM to HIGH",
        "detection_logic": "Monitor CPU baseline anomaly. Check connections to port 3333, 4444, 14444 (Stratum mining protocol). Netflow: sustained high outbound to mining pool IPs.",
    },
    {
        "id": "fileless_malware",
        "title": "Fileless Malware / Living off the Land (LOLBins)",
        "mitre_id": "T1059.001",
        "mitre_tactic": "Execution",
        "description": "Attacks that run entirely in memory or abuse legitimate system tools, leaving no files on disk. Uses PowerShell, WMI, certutil, mshta, regsvr32, rundll32, msiexec, bitsadmin.",
        "indicators": "Encoded PowerShell commands (base64 -enc), WMI subscriptions, regsvr32/scrobj.dll execution, PowerShell downloading and executing scripts, unusual parent-child process chains.",
        "impact": "Evasion of traditional AV, persistent access, credential theft, C2 establishment. Hard to detect post-mortem.",
        "severity": "CRITICAL",
        "detection_logic": "Windows Event ID 4688 (process creation), 4104 (PowerShell script block). Look for powershell.exe with -enc, -nop, -noni, -w hidden. WMI consumer creation events.",
    },
    {
        "id": "c2_communication",
        "title": "Command & Control (C2) / Beaconing",
        "mitre_id": "T1071",
        "mitre_tactic": "Command and Control",
        "description": "Malware communicating with attacker's C2 server for instructions and data exfiltration. Uses HTTP/HTTPS, DNS tunneling, ICMP, or custom protocols. Beaconing = periodic check-ins at regular intervals.",
        "indicators": "Regular timed connections to external IP (every 30-300 seconds), DNS queries with long encoded subdomains, ICMP with unusual payloads, HTTP requests with encoded user-agents, connections to Tor exit nodes or bulletproof hosting.",
        "impact": "Persistent attacker control, data exfiltration, malware updates, lateral movement coordination.",
        "severity": "CRITICAL",
        "detection_logic": "Netflow: periodic connections to same external IP at fixed intervals. DNS: subdomains > 40 chars (tunneling). JA3 SSL fingerprint matching known C2 frameworks (Cobalt Strike, Metasploit, Sliver).",
    },
    {
        "id": "api_attacks",
        "title": "API Security Attacks (OWASP API Top 10)",
        "mitre_id": "T1190",
        "mitre_tactic": "Initial Access",
        "description": "Exploiting API vulnerabilities: broken object-level authorization (BOLA/IDOR), excessive data exposure, mass assignment, security misconfiguration, injection via API parameters.",
        "indicators": "Sequential ID enumeration in API paths (/api/users/1, /2, /3...), accessing other users' data via ID manipulation, API returning full database objects, unauthenticated API endpoints, HTTP 200 on admin APIs without auth.",
        "impact": "Mass data exposure, account takeover, admin access, PII theft.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "API logs: sequential ID increments, 200 responses on other users' resource IDs, high volume of API calls from single IP, access to /admin/ or /internal/ API endpoints.",
    },
    {
        "id": "cloud_misconfiguration",
        "title": "Cloud Misconfiguration / S3 Bucket Exposure / IAM Abuse",
        "mitre_id": "T1530",
        "mitre_tactic": "Collection",
        "description": "Exploiting improperly configured cloud resources: public S3 buckets, overly permissive IAM roles, exposed metadata services, SSRF to cloud metadata endpoint (169.254.169.254).",
        "indicators": "Public access to S3/GCS/Azure Blob storage, requests to 169.254.169.254 (AWS metadata), IAM role assumption from unusual IP, CloudTrail: GetObject on sensitive S3 paths, wildcard (*) IAM policies.",
        "impact": "Mass data exposure, cloud account takeover, credential theft via metadata service, pivot to other cloud resources.",
        "severity": "CRITICAL",
        "detection_logic": "CloudTrail: ListBuckets, GetObject from unknown IPs. SSRF: web logs showing requests to 169.254.169.254. IAM: AssumeRole from foreign IPs or new account.",
    },
    {
        "id": "mobile_malware",
        "title": "Mobile Malware / Android RAT / iOS Spyware",
        "mitre_id": "T1437",
        "mitre_tactic": "Command and Control",
        "description": "Malicious apps on Android/iOS that steal data, intercept SMS/calls, enable remote access. Android RATs: AhMyth, SpyNote, AndroRAT. iOS: Pegasus spyware (NSO Group).",
        "indicators": "App requests excessive permissions (SMS, contacts, mic, camera, location, call logs), battery drain, data usage spike, background network activity, sideloaded APKs (outside Play Store).",
        "impact": "SMS OTP interception (enables banking fraud), location tracking, call recording, contact theft, account takeover.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "Network logs: device connects to known RAT C2 IPs. OTP fraud correlation: OTP sent but not used by victim = SMS intercepted. Analyze APK: decompile with jadx, check permissions manifest, network endpoints.",
    },
    {
        "id": "smishing_vishing",
        "title": "Smishing (SMS Phishing) / Vishing (Voice Phishing)",
        "mitre_id": "T1660",
        "mitre_tactic": "Initial Access",
        "description": "Smishing: fraudulent SMS messages with malicious links or fake urgency (bank alerts, KYC expiry, parcel delivery). Vishing: phone calls impersonating banks, police, TRAI, or tax authorities to extract OTP/credentials.",
        "indicators": "SMS with shortened URLs (bit.ly, tinyurl), fake sender IDs, urgent language ('Your account will be blocked'), calls from spoofed numbers, requests for OTP, card details, or UPI PIN over phone.",
        "impact": "Financial fraud, credential theft, UPI/banking account compromise, OTP bypass.",
        "severity": "HIGH",
        "detection_logic": "Call records: calls from VoIP numbers, international numbers masking as local. SMS logs: messages from bulk SMS providers (numeric sender IDs). Victim's banking: transactions shortly after OTP SMS.",
    },
    {
        "id": "sim_swapping",
        "title": "SIM Swapping / SIM Cloning",
        "mitre_id": "T1078",
        "mitre_tactic": "Initial Access",
        "description": "Attacker convinces telecom operator to transfer victim's phone number to attacker's SIM using social engineering or insider collusion. Bypasses SMS-based 2FA.",
        "indicators": "Victim loses cellular service suddenly, OTP messages go to new SIM, telecom logs show SIM swap request, login activity from unknown location shortly after SIM swap.",
        "impact": "Complete account takeover of banking, email, social media. Bypasses all SMS-based 2FA. Often precedes financial fraud.",
        "severity": "CRITICAL",
        "detection_logic": "Telecom CDR: SIM swap request timestamp. Banking logs: new device login within hours of SIM swap. Correlate: victim OTP requests with SIM swap event.",
    },
    {
        "id": "upi_payment_fraud",
        "title": "UPI / Digital Payment Fraud",
        "mitre_id": "T1657",
        "mitre_tactic": "Impact",
        "description": "Fraudulent Unified Payments Interface transactions in India. Methods: collect request scam (victim sends money thinking they're receiving), fake QR codes, screen mirroring via AnyDesk/TeamViewer, UPI handle spoofing.",
        "indicators": "Collect request sent to victim (victim initiates payment mistakenly), AnyDesk/TeamViewer installed on victim device, transactions to new/unknown UPI IDs, multiple small transactions, device screen sharing during transaction.",
        "impact": "Direct financial loss. UPI transactions are largely irreversible. Average fraud: Rs 10,000-5,00,000.",
        "severity": "HIGH",
        "detection_logic": "UPI transaction logs: high-value transactions to first-time payee. Correlation with AnyDesk/TeamViewer session logs. NPCI dispute data: collect request type transactions from victim.",
    },
    {
        "id": "otp_fraud",
        "title": "OTP Fraud / One-Time Password Interception",
        "mitre_id": "T1111",
        "mitre_tactic": "Credential Access",
        "description": "Stealing OTPs sent via SMS for banking/payment authentication. Methods: SIM swap, malware SMS interception, vishing (asking victim to share OTP), fake banking app, SS7 network attack.",
        "indicators": "OTP requested but not entered by legitimate user, rapid failed OTP attempts followed by success from different IP, SIM swap event correlated with OTP fraud, victim received OTP without initiating transaction.",
        "impact": "Banking account takeover, unauthorized fund transfers, account registration fraud.",
        "severity": "CRITICAL",
        "detection_logic": "Bank logs: OTP generated and verified within seconds from different device than requester. CDR: SIM swap within 24 hours of OTP fraud. Victim's device: no OTP entry event in app logs.",
    },
    {
        "id": "sextortion",
        "title": "Sextortion / Cyber Blackmail / Honey Trap",
        "mitre_id": "T1657",
        "mitre_tactic": "Impact",
        "description": "Threatening victim with release of intimate images/videos unless payment made. Variants: fake webcam recording threat, honey trap (lured into compromising video call), revenge porn, deepfake threats.",
        "indicators": "Email/WhatsApp demanding payment (cryptocurrency or gift cards), claims of screen recording, Skype/WhatsApp call recording of intimate nature, deepfake video, screenshots of private images.",
        "impact": "Financial extortion, psychological trauma, reputational damage, in severe cases suicide.",
        "severity": "HIGH",
        "detection_logic": "Email headers: origin IP, sending service (Protonmail, temporary email). WhatsApp: sender account creation date (throwaway accounts). Payment trail: cryptocurrency wallet, gift card numbers.",
    },
    {
        "id": "investment_fraud",
        "title": "Online Investment / Stock Market / Crypto Fraud",
        "mitre_id": "T1657",
        "mitre_tactic": "Impact",
        "description": "Fraudulent investment schemes promising high returns. Methods: fake trading apps, WhatsApp group pump-and-dump, fake crypto exchanges, SEBI/RBI impersonation, pig butchering scam (long relationship building before investment).",
        "indicators": "Unsolicited investment tips via WhatsApp/Telegram, unusually high promised returns (>30% monthly), request to use specific trading app (not registered with SEBI), withdrawal restrictions after initial profits shown.",
        "impact": "Financial loss (often lakhs to crores), victims often liquidate savings/take loans.",
        "severity": "HIGH",
        "detection_logic": "Payment trail to non-SEBI-registered entities. App investigation: APK analysis, server registration. Victim transaction history: multiple UPI/bank transfers to same account. WHOIS of fraudulent trading website.",
    },
    {
        "id": "deepfake_fraud",
        "title": "Deepfake / AI-Generated Media Fraud",
        "mitre_id": "T1566",
        "mitre_tactic": "Initial Access",
        "description": "Using AI-generated fake video/audio to impersonate executives (CEO fraud), create non-consensual intimate imagery, or manipulate evidence. Used in BEC attacks using deepfake voice calls.",
        "indicators": "Video call with executive requesting urgent wire transfer, face/voice doesn't match known baseline, unnatural blinking/lip sync in video, high-pressure urgency, out-of-normal-channel communication.",
        "impact": "Financial fraud (executive impersonation), reputational damage, evidence fabrication, extortion.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "Video analysis: FaceForensics++ or Deepware scanner for deepfake detection. Audio: voice biometric comparison. Metadata: creation tools, encoding artifacts. Always verify via separate known channel.",
    },
    {
        "id": "idor",
        "title": "Insecure Direct Object Reference (IDOR)",
        "mitre_id": "T1190",
        "mitre_tactic": "Initial Access",
        "description": "Accessing unauthorized resources by manipulating object references in URLs or parameters (user IDs, file names, order numbers). Attacker changes their own ID to another user's ID.",
        "indicators": "Sequential parameter manipulation in logs (?id=123 → ?id=124), accessing another user's profile/documents, parameter tampering in API calls, HTTP 200 on other users' resources.",
        "impact": "Mass data exposure, PII theft, unauthorized access to all user accounts.",
        "severity": "HIGH to CRITICAL",
        "detection_logic": "Web logs: sequential ID access from same IP, accessing IDs outside user's own scope, HTTP 200 responses on other users' resource paths.",
    },
    {
        "id": "csrf",
        "title": "Cross-Site Request Forgery (CSRF)",
        "mitre_id": "T1189",
        "mitre_tactic": "Initial Access",
        "description": "Tricking authenticated user's browser into making unauthorized requests to a web application. Exploits the trust a site has in the user's browser.",
        "indicators": "Requests lacking CSRF tokens, Referer header from external domain on state-changing actions, unexpected POST requests on behalf of legitimate users.",
        "impact": "Unauthorized actions (transfers, password change, account deletion) performed as authenticated victim.",
        "severity": "MEDIUM to HIGH",
        "detection_logic": "Web logs: POST/PUT/DELETE requests without valid CSRF token. Referer header showing external origin. Correlate with user complaints about unauthorized actions.",
    },
    {
        "id": "apt",
        "title": "Advanced Persistent Threat (APT)",
        "mitre_id": "T1001",
        "mitre_tactic": "Command and Control",
        "description": "Sophisticated, long-term targeted attack by nation-state or organized crime group. Characterized by stealth, patience, and specific target (government, defense, critical infrastructure). APT groups: Lazarus (NK), APT41 (China), APT29/Cozy Bear (Russia), SideWinder (targets India).",
        "indicators": "Multiple MITRE ATT&CK tactics in sequence, custom malware with no prior detections, low-and-slow data exfiltration, living off the land, persistence via obscure mechanisms, spear phishing with highly targeted content.",
        "impact": "Long-term espionage, intellectual property theft, critical infrastructure sabotage, geopolitical impact.",
        "severity": "CRITICAL",
        "detection_logic": "Threat hunting: look for long dwell time (weeks-months before detection). Multiple MITRE techniques across kill chain. Custom tools not in threat intelligence feeds. Covert C2 channels.",
    },
    {
        "id": "log_tampering",
        "title": "Log Tampering / Anti-Forensics",
        "mitre_id": "T1070",
        "mitre_tactic": "Defense Evasion",
        "description": "Attacker clearing or modifying logs to cover tracks. Includes clearing Windows Event Logs, deleting auth logs, modifying timestamps, overwriting bash history.",
        "indicators": "Event log cleared (Windows Event ID 1102, 104), auth.log/syslog gaps, bash_history empty or deleted, last command shows no logins, log file timestamps not matching adjacent entries, utmp/wtmp manipulation.",
        "impact": "Loss of forensic evidence, inability to determine breach scope, compromised chain of custody.",
        "severity": "HIGH",
        "detection_logic": "Windows Event ID 1102 (audit log cleared). Linux: check /var/log/auth.log gaps, utmp/wtmp corruption. Hash verification of log files against backups. SIEM: missing expected log entries.",
    },
]


# ─────────────────────────────────────────────────────────────────────────
# Digital Forensics Procedures
# ─────────────────────────────────────────────────────────────────────────

FORENSICS_KNOWLEDGE = [
    {
        "id": "log_analysis_procedure",
        "title": "Log Analysis Methodology",
        "category": "forensics",
        "content": (
            "Step-by-step log analysis for cybercrime investigations:\n"
            "1. PRESERVE: Hash logs with SHA-256 before analysis. Never modify originals.\n"
            "2. TIMELINE: Normalize all timestamps to UTC. Check for NTP sync status.\n"
            "3. IDENTIFY: Find the incident window — first suspicious event to last.\n"
            "4. SOURCE IPs: Pivot on attacker IPs — find all their activity across all logs.\n"
            "5. USER ACCOUNTS: Track all accounts touched by attacker IPs.\n"
            "6. CORRELATE: Match auth events with web events with network events.\n"
            "7. ANTI-FORENSICS: Look for log gaps — missing entries signal tampering.\n"
            "Key log types: auth.log (Linux auth), /var/log/secure (RHEL), Windows Security Event Log, "
            "Apache/Nginx access logs, IIS logs, firewall logs, DNS query logs."
        ),
    },
    {
        "id": "windows_artifacts",
        "title": "Windows Forensic Artifacts — Key Locations",
        "category": "forensics",
        "content": (
            "Critical Windows forensic artifact locations:\n"
            "EVENT LOGS: C:\\Windows\\System32\\winevt\\Logs\\ — Security.evtx (4624=login, 4625=fail, 4688=process, 4698=sched task, 1102=logs cleared)\n"
            "REGISTRY: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (persistence), "
            "HKLM\\SYSTEM\\CurrentControlSet\\Services (services), SAM hive (password hashes)\n"
            "PREFETCH: C:\\Windows\\Prefetch\\ — shows executed programs (.pf files)\n"
            "AMCACHE: C:\\Windows\\AppCompat\\Programs\\Amcache.hve — program execution history\n"
            "SRUM: C:\\Windows\\System32\\sru\\SRUDB.dat — resource usage per process\n"
            "SHELLBAGS: NTUSER.DAT — folder access history\n"
            "LNK FILES: C:\\Users\\%user%\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\\n"
            "JUMPLIST: C:\\Users\\%user%\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\\n"
            "BROWSER HISTORY: C:\\Users\\%user%\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History\n"
            "TEMP: C:\\Users\\%user%\\AppData\\Local\\Temp\\ — malware drop zone\n"
            "PAGEFILE: C:\\pagefile.sys — may contain memory artifacts\n"
            "SHADOW COPIES: vssadmin list shadows — check if attacker deleted them"
        ),
    },
    {
        "id": "linux_artifacts",
        "title": "Linux Forensic Artifacts — Key Locations",
        "category": "forensics",
        "content": (
            "Critical Linux forensic artifact locations:\n"
            "AUTH LOGS: /var/log/auth.log (Debian/Ubuntu), /var/log/secure (RHEL/CentOS)\n"
            "SYSTEM LOGS: /var/log/syslog, /var/log/messages\n"
            "WEB LOGS: /var/log/apache2/access.log, /var/log/nginx/access.log\n"
            "CRON: /var/spool/cron/, /etc/cron.d/, /etc/crontab — attacker persistence\n"
            "STARTUP: /etc/rc.local, /etc/init.d/, /etc/systemd/system/ — persistence\n"
            "SSH: /home/user/.ssh/authorized_keys — backdoor keys, /root/.ssh/authorized_keys\n"
            "BASH HISTORY: /home/user/.bash_history, /root/.bash_history — attacker commands\n"
            "PASSWD/SHADOW: /etc/passwd, /etc/shadow — backdoor accounts (UID 0)\n"
            "WTMP/UTMP: /var/log/wtmp (last logins), /var/log/btmp (failed logins) — read with 'last'/'lastb'\n"
            "PROC: /proc/net/tcp — current connections; /proc/[pid]/exe — running process binaries\n"
            "TEMP: /tmp/, /var/tmp/ — common malware drop locations\n"
            "HIDDEN FILES: find / -name '.*' -type f — hidden files starting with dot"
        ),
    },
    {
        "id": "pcap_analysis_procedure",
        "title": "PCAP / Network Forensics Analysis Procedure",
        "category": "forensics",
        "content": (
            "Analyzing PCAP files for cybercrime investigation:\n"
            "TOOLS: Wireshark, tshark, NetworkMiner, Zeek (Bro)\n"
            "1. OVERVIEW: Statistics → Protocol Hierarchy to see traffic breakdown\n"
            "2. CONVERSATIONS: Statistics → Conversations — identify top talkers and unusual IPs\n"
            "3. FILTER BY PROTOCOL: tcp, udp, http, dns, smtp, ftp for quick review\n"
            "4. HTTP ANALYSIS: Filter 'http' → Export objects → HTTP to extract files\n"
            "5. CREDENTIAL EXTRACTION: Filter 'ftp || pop || imap || http.authorization' for cleartext creds\n"
            "6. DNS ANALYSIS: Filter 'dns' — look for long subdomains (tunneling), unusual query types (TXT, NULL)\n"
            "7. MALWARE C2: Filter 'tcp.flags.syn==1 && tcp.flags.ack==0' for SYN scan; look for beaconing\n"
            "8. FILE EXTRACTION: File → Export Objects → HTTP/SMB/FTP\n"
            "9. IOC EXTRACTION: Export IPs, domains, URLs for threat intel lookup\n"
            "Key Wireshark filters: http.request, http.response.code==200, dns.qry.name contains 'suspicious', "
            "ip.addr==attacker_ip, tcp.port==4444"
        ),
    },
    {
        "id": "email_header_forensics",
        "title": "Email Header Forensics / Phishing Investigation",
        "category": "forensics",
        "content": (
            "Investigating suspicious emails:\n"
            "1. RECEIVED HEADERS: Read bottom-to-top — trace email's actual journey\n"
            "2. ORIGINATING IP: Last 'Received: from' header with external IP = actual sender\n"
            "3. SPF CHECK: 'Received-SPF: fail' = sender IP not authorized for that domain\n"
            "4. DKIM: 'dkim=fail' = email was modified in transit or DKIM not set up\n"
            "5. DMARC: 'dmarc=fail' = policy violation, likely spoofed sender\n"
            "6. X-ORIGINATING-IP: Often shows true sender IP in webmail systems\n"
            "7. MESSAGE-ID: Format reveals sending mail server software\n"
            "8. REPLY-TO vs FROM: Different domains = redirect fraud\n"
            "9. ATTACHMENT ANALYSIS: Hash attachments, check VirusTotal, extract macros (oletools)\n"
            "10. URL ANALYSIS: Extract links, unshorten URLs, check sandbox\n"
            "Tools: MXToolbox Email Header Analyzer, mail-tester.com, Google Admin Toolbox"
        ),
    },
    {
        "id": "mobile_forensics_whatsapp",
        "title": "Mobile Device / WhatsApp Forensics",
        "category": "forensics",
        "content": (
            "Investigating mobile devices and WhatsApp communications:\n"
            "ANDROID WhatsApp DB: /data/data/com.whatsapp/databases/msgstore.db (SQLite)\n"
            "BACKUP: /sdcard/WhatsApp/Databases/msgstore.db.crypt14 — requires key file\n"
            "KEY FILE: /data/data/com.whatsapp/files/key — requires root access\n"
            "CALL LOGS: /data/data/com.android.providers.contacts/databases/contacts2.db\n"
            "SMS: /data/data/com.android.providers.telephony/databases/mmssms.db\n"
            "LOCATION: /data/data/com.google.android.gms/databases/ — Google location history\n"
            "DELETED MSGS: WhatsApp keeps deleted messages in msgstore.db as soft-deleted — forensics tools can recover\n"
            "TOOLS: Cellebrite UFED, Oxygen Forensics, MSAB XRY, MOBILedit\n"
            "OPEN SOURCE: Andriller, ADB (Android Debug Bridge) for logical extraction\n"
            "METADATA: Photo EXIF data — GPS coordinates, device model, timestamp\n"
            "CHAIN OF CUSTODY: Photograph device, note IMEI, use Faraday bag to prevent remote wipe"
        ),
    },
    {
        "id": "memory_forensics",
        "title": "Memory (RAM) Forensics",
        "category": "forensics",
        "content": (
            "Analyzing RAM dumps for malware and artifacts:\n"
            "TOOL: Volatility 3 (vol.py) — industry standard for memory forensics\n"
            "ACQUISITION: winpmem, LiME (Linux), FTK Imager, Magnet RAM Capture\n"
            "KEY PLUGINS:\n"
            "- vol.py windows.pslist: list all running processes\n"
            "- vol.py windows.pstree: process tree — spot unusual parent-child\n"
            "- vol.py windows.cmdline: command line arguments of each process\n"
            "- vol.py windows.netscan: active network connections in memory\n"
            "- vol.py windows.malfind: find injected code (hollowed processes)\n"
            "- vol.py windows.handles: open files/registry keys per process\n"
            "- vol.py windows.dlllist: loaded DLLs per process\n"
            "INDICATORS: Process hollowing (legitimate process with injected code), "
            "executable memory regions (MZ header in heap), unknown DLLs, "
            "processes without parent, svchost.exe running from non-System32 path"
        ),
    },
    {
        "id": "chain_of_custody",
        "title": "Digital Evidence Chain of Custody",
        "category": "forensics",
        "content": (
            "Legal requirements for digital evidence in India (IT Act + IPC/BNS):\n"
            "1. IDENTIFICATION: Document all evidence found — device, location, date/time, who found it\n"
            "2. COLLECTION: Use write blockers for storage media to prevent modification\n"
            "3. HASHING: SHA-256 hash immediately after seizure. Hash again after imaging.\n"
            "4. IMAGING: Bit-for-bit copy (dd, FTK Imager, dcfldd). Never work on originals.\n"
            "5. DOCUMENTATION: Seizure memo, panchnama (India), photograph all devices\n"
            "6. STORAGE: Sealed evidence bags, labeled with case number, date, officer name\n"
            "7. TRANSFER LOG: Every person who handles evidence must sign and timestamp\n"
            "8. COURT ADMISSIBILITY: Under Indian Evidence Act / Bharatiya Sakshya Adhiniyam Section 65B — "
            "electronic evidence requires certificate signed by responsible official\n"
            "9. SECTION 65B CERTIFICATE: Must state person's position, description of device, hash value, "
            "and the document is true copy of original\n"
            "TOOLS: FTK Imager (free), Guymager, dc3dd, EnCase"
        ),
    },
    {
        "id": "ioc_types_reference",
        "title": "IOC Types — Indicators of Compromise Reference",
        "category": "forensics",
        "content": (
            "Types of Indicators of Compromise (IOCs) and their investigative value:\n"
            "FILE HASHES (MD5/SHA-1/SHA-256): Strongest IOC — uniquely identifies malware. Check VirusTotal.\n"
            "IP ADDRESSES: Attacker infrastructure. Check AbuseIPDB, Shodan, GreyNoise. Note: IPs change — low shelf life.\n"
            "DOMAIN NAMES: C2 domains, phishing sites. Check WHOIS (creation date), passive DNS, URLhaus.\n"
            "URLs: Specific malicious URLs. Full path more precise than domain alone.\n"
            "EMAIL ADDRESSES: Phishing sender. Check HaveIBeenPwned, breach databases.\n"
            "FILE NAMES/PATHS: Malware drop locations. Less reliable (easily changed).\n"
            "REGISTRY KEYS: Windows persistence indicators. HKCU\\Run, HKLM\\Run paths.\n"
            "MUTEXES: Malware creates mutexes to avoid re-infection. Unique per malware family.\n"
            "JA3/JA3S: TLS fingerprint of client/server. Identifies C2 framework (Cobalt Strike JA3: 72a7c4a).\n"
            "USER AGENTS: Malware user agents are distinctive. Compare against baseline.\n"
            "YARA RULES: Pattern-matching rules to detect malware in files/memory.\n"
            "SIGMA RULES: Pattern-matching rules for log-based detection.\n"
            "IOC SHARING: MISP, OpenCTI, AlienVault OTX, ISAC feeds"
        ),
    },
    {
        "id": "malware_analysis_procedure",
        "title": "Malware Analysis Procedure",
        "category": "forensics",
        "content": (
            "Step-by-step malware analysis:\n"
            "STATIC ANALYSIS (no execution):\n"
            "1. Hash the file (MD5, SHA-256) → check VirusTotal\n"
            "2. Check file type: file command, exiftool (metadata), strings command\n"
            "3. PE analysis (Windows): PEview, CFF Explorer — check imports, sections, timestamps\n"
            "4. Detect packers: PEiD, ExeinfoPE — packed malware obfuscates code\n"
            "5. Extract strings: strings -a malware.exe — find URLs, IPs, registry keys, error messages\n"
            "DYNAMIC ANALYSIS (controlled execution in sandbox):\n"
            "1. Run in isolated VM with network monitoring\n"
            "2. Monitor: Process Monitor (Procmon), Wireshark, Regshot (registry changes)\n"
            "3. Automated sandboxes: Any.run, Cuckoo, Joe Sandbox, Hybrid Analysis\n"
            "4. Observe: Files created/modified, registry keys, network connections, processes spawned\n"
            "5. Extract IOCs from network capture\n"
            "TOOLS: Ghidra (disassembly), x64dbg (debugging), FLOSS (string extraction), "
            "pestudio, Detect-It-Easy, CAPE Sandbox"
        ),
    },
]


# ─────────────────────────────────────────────────────────────────────────
# Incident Response Playbooks
# ─────────────────────────────────────────────────────────────────────────

INCIDENT_RESPONSE_KNOWLEDGE = [
    {
        "id": "ir_lifecycle",
        "title": "Incident Response Lifecycle (NIST SP 800-61)",
        "category": "incident_response",
        "content": (
            "NIST Incident Response phases:\n"
            "1. PREPARATION: IR plan, team contacts, tools ready, communication channels, legal authority\n"
            "2. DETECTION & ANALYSIS: Identify incident via alerts/logs, determine scope, classify severity\n"
            "   - P1 CRITICAL: Active breach, data exfiltration in progress, ransomware spreading\n"
            "   - P2 HIGH: Confirmed compromise, no active exfiltration\n"
            "   - P3 MEDIUM: Suspicious activity, unconfirmed breach\n"
            "   - P4 LOW: Policy violation, single failed attempt\n"
            "3. CONTAINMENT: Short-term (isolate system) → Long-term (patch, rebuild)\n"
            "4. ERADICATION: Remove malware, close attack vectors, reset credentials\n"
            "5. RECOVERY: Restore from clean backups, monitor closely, verify integrity\n"
            "6. LESSONS LEARNED: Post-incident report within 2 weeks, update defenses\n"
            "INDIA: Report to CERT-In within 6 hours (mandatory under CERT-In Directions 2022). "
            "Report to cybercrime.gov.in or call 1930 (National Cyber Crime Helpline)."
        ),
    },
    {
        "id": "ir_ransomware",
        "title": "Ransomware Incident Response Playbook",
        "category": "incident_response",
        "content": (
            "Immediate response to ransomware attack:\n"
            "IMMEDIATE (0-1 hour):\n"
            "1. ISOLATE: Disconnect infected systems from network immediately (pull cable or disable NIC)\n"
            "2. DO NOT REBOOT: Memory may contain encryption keys — preserve for forensics\n"
            "3. IDENTIFY SCOPE: Which systems are encrypted? Check network shares, backups\n"
            "4. PRESERVE: Take memory dump and disk image of infected systems\n"
            "5. IDENTIFY RANSOMWARE: Check extension, ransom note for family (ID Ransomware: id-ransomware.malwarehunterteam.com)\n"
            "SHORT-TERM (1-24 hours):\n"
            "6. CHECK BACKUPS: Verify backup integrity — were they also encrypted/deleted?\n"
            "7. DISABLE VSS DELETION: Check if shadow copies exist (vssadmin list shadows)\n"
            "8. NOTIFY: Management, legal, CERT-In (within 6 hours mandatory)\n"
            "9. DO NOT PAY ransom unless all other options exhausted — payment not guaranteed\n"
            "10. CHECK DECRYPTORS: NoMoreRansom.org has free decryptors for many families\n"
            "RECOVERY: Rebuild from clean backups. Patch entry point before restoring."
        ),
    },
    {
        "id": "ir_data_breach",
        "title": "Data Breach Incident Response Playbook",
        "category": "incident_response",
        "content": (
            "Response to confirmed data exfiltration/breach:\n"
            "1. CONFIRM BREACH: Identify what data was accessed (PII, financial, credentials, IP)\n"
            "2. SCOPE: How many records? Which systems? Time window of access?\n"
            "3. CONTAIN: Terminate attacker's access — revoke credentials, block IPs, patch entry point\n"
            "4. PRESERVE EVIDENCE: Logs, network captures, disk images with chain of custody\n"
            "5. LEGAL NOTIFICATION:\n"
            "   - CERT-In: Within 6 hours (mandatory)\n"
            "   - DPDPA: Notify Data Protection Board within 72 hours if personal data affected\n"
            "   - GDPR: 72 hours if EU personal data affected\n"
            "   - Notify affected individuals if high risk to their rights\n"
            "6. FORENSICS: Determine how attacker got in, what they took, how long they were there\n"
            "7. REMEDIATION: Patch vulnerability, reset all credentials, enable MFA\n"
            "8. COMMUNICATION: Prepare victim notification letters, PR statement if needed\n"
            "9. POST-INCIDENT: External pentest, security audit"
        ),
    },
    {
        "id": "ir_account_compromise",
        "title": "Account Compromise / Brute Force IR Playbook",
        "category": "incident_response",
        "content": (
            "Response to compromised account or brute force attack:\n"
            "1. LOCK THE ACCOUNT: Immediately disable compromised account\n"
            "2. CHANGE CREDENTIALS: Reset password from clean device\n"
            "3. REVOKE SESSIONS: Invalidate all active sessions/tokens\n"
            "4. ENABLE MFA: Enforce multi-factor authentication immediately\n"
            "5. AUDIT ACCESS: What did the attacker access with the compromised account?\n"
            "6. CHECK LATERAL MOVEMENT: Did attacker pivot to other accounts/systems?\n"
            "7. SOURCE IP INVESTIGATION: GeoIP, ASN, TOR/VPN check, previous abuse reports\n"
            "8. BLOCK ATTACKER IPs: Firewall block, rate limiting on login endpoint\n"
            "9. NOTIFY USER: Inform account owner of compromise\n"
            "10. REVIEW LOGS: At least 90 days before incident for attacker reconnaissance\n"
            "BRUTE FORCE MITIGATION: Account lockout after 5 attempts, CAPTCHA, IP rate limiting, "
            "fail2ban for Linux SSH, Azure AD Smart Lockout"
        ),
    },
    {
        "id": "ir_insider_threat",
        "title": "Insider Threat Investigation Playbook",
        "category": "incident_response",
        "content": (
            "Investigating malicious insider activity:\n"
            "LEGAL FIRST: Consult legal/HR before investigating employee — privacy laws apply\n"
            "1. DOCUMENT: Preserve all evidence without tipping off subject\n"
            "2. DLP LOGS: Check Data Loss Prevention alerts — bulk downloads, email to personal\n"
            "3. ACCESS LOGS: Review all systems accessed by user in past 90 days\n"
            "4. USB/PERIPHERAL: Check Windows Event ID 2003 (USB connected), file copy events\n"
            "5. EMAIL: Examine sent items, forwarding rules (personal email forwarding is red flag)\n"
            "6. CLOUD STORAGE: Check uploads to Dropbox, Google Drive, WeTransfer from work network\n"
            "7. BROWSER HISTORY: Job sites visited, competitor websites, legal consultation sites\n"
            "8. DEPARTING EMPLOYEE: Highest risk period is notice period — monitor closely\n"
            "9. OFFBOARDING: Immediately revoke all access on last day (often not done)\n"
            "APPLICABLE LAWS: IT Act Section 72/72A, IPC 378, potential IT Act 66B"
        ),
    },
    {
        "id": "cybercrime_reporting_india",
        "title": "Cybercrime Reporting in India — Procedure",
        "category": "incident_response",
        "content": (
            "How to report cybercrime in India:\n"
            "NATIONAL CYBER CRIME REPORTING PORTAL: cybercrime.gov.in — for all cybercrimes\n"
            "HELPLINE: 1930 — National Cyber Crime Helpline (financial fraud — call immediately for transaction reversal)\n"
            "LOCAL POLICE: File FIR at nearest police station. Cyber crime is cognizable offence under IT Act.\n"
            "STATE CYBER CELLS:\n"
            "- Tamil Nadu: Chennai City Police Cyber Crime Cell — Commissioner's Office\n"
            "- Maharashtra: Maharashtra Cyber — cybercell.maharashtra.gov.in\n"
            "- Karnataka: CID Cyber Crime Police Station, Bengaluru\n"
            "CERT-IN: cert-in.org.in — incident@cert-in.org.in for reporting incidents to national CERT\n"
            "RBI: For banking/payment fraud — report to bank within 3 days for zero-liability protection\n"
            "WHAT TO PRESERVE: Screenshots, transaction IDs, phone numbers, URLs, email headers, "
            "chat screenshots with timestamps, bank statements\n"
            "COMPENSATION RECOVERY: In UPI fraud, victim must report to bank + 1930 within 24 hours "
            "for best chance of fund recovery via NPCI chargeback"
        ),
    },
]


# ─────────────────────────────────────────────────────────────────────────
# Technical Reference Knowledge
# ─────────────────────────────────────────────────────────────────────────

TECHNICAL_REFERENCE_KNOWLEDGE = [
    {
        "id": "critical_ports",
        "title": "Critical Network Ports — Attack Surface Reference",
        "category": "technical",
        "content": (
            "High-value ports commonly targeted in attacks:\n"
            "21 FTP — cleartext, brute force, anonymous login\n"
            "22 SSH — brute force, key-based attacks\n"
            "23 Telnet — cleartext, legacy systems\n"
            "25 SMTP — email relay, spam, phishing infrastructure\n"
            "53 DNS — tunneling, poisoning, zone transfer\n"
            "80/443 HTTP/HTTPS — web attacks (SQLi, XSS, RCE)\n"
            "110/995 POP3 — email credential theft\n"
            "143/993 IMAP — email credential theft\n"
            "389/636 LDAP — AD enumeration, credential attacks\n"
            "445 SMB — EternalBlue (MS17-010), Pass-the-Hash, ransomware spread\n"
            "1433 MSSQL — SQL attacks, brute force\n"
            "3306 MySQL — brute force, SQL injection target\n"
            "3389 RDP — BlueKeep, brute force, credential attacks\n"
            "4444 Metasploit default listener\n"
            "5900 VNC — brute force, unauth access\n"
            "6379 Redis — unauthenticated access, RCE\n"
            "8080/8443 Web proxies, Tomcat manager (default creds)\n"
            "27017 MongoDB — unauthenticated exposure\n"
            "3333/4444/14444 — Cryptocurrency mining (Stratum protocol)\n"
            "Ports 0-1023: Well-known ports (privileged). 1024-49151: Registered ports. 49152-65535: Dynamic."
        ),
    },
    {
        "id": "log_formats_reference",
        "title": "Log Formats Reference — Parsing Guide",
        "category": "technical",
        "content": (
            "Common log formats for cybersecurity analysis:\n"
            "APACHE COMBINED LOG: ip - user [timestamp] 'method path protocol' status bytes 'referer' 'user-agent'\n"
            "Example: 192.168.1.1 - - [14/Mar/2026:10:00:01 +0530] 'GET /admin HTTP/1.1' 401 512 '-' 'Mozilla/5.0'\n"
            "NGINX: Same as Apache combined log format by default\n"
            "WINDOWS SECURITY EVENT (4624 - logon):\n"
            "  Subject: Account Name, Logon Type (2=interactive, 3=network, 10=remote interactive)\n"
            "  Network Info: Source IP, Source Port\n"
            "WINDOWS SECURITY EVENT (4625 - failed logon):\n"
            "  Failure Reason: Unknown user name or bad password / Account locked out\n"
            "LINUX AUTH.LOG: Date Host Service[pid]: message\n"
            "  Success: 'Accepted password for user from IP port PORT ssh2'\n"
            "  Failure: 'Failed password for user from IP port PORT ssh2'\n"
            "  Invalid user: 'Invalid user admin from IP port PORT'\n"
            "SYSLOG: timestamp hostname process[pid]: message\n"
            "FIREWALL (generic): timestamp action protocol src:port dst:port bytes\n"
            "ZEEK/BRO: tab-separated, conn.log has uid,src,sport,dst,dport,proto,service,duration,bytes"
        ),
    },
    {
        "id": "network_protocols_attack_surface",
        "title": "Network Protocols and Their Attack Vectors",
        "category": "technical",
        "content": (
            "Protocol-specific attack vectors:\n"
            "TCP/IP: SYN flood, IP spoofing, session hijacking, fragmentation attacks\n"
            "HTTP: SQLi, XSS, CSRF, SSRF, path traversal, HTTP request smuggling, verb tampering\n"
            "HTTPS: SSL stripping (if HSTS not set), certificate pinning bypass, TLS downgrade\n"
            "DNS: Zone transfer (AXFR), DNS amplification DDoS, DNS tunneling, cache poisoning\n"
            "SMTP: Open relay, email spoofing (no SPF/DKIM), phishing, spam\n"
            "SMB: EternalBlue MS17-010, Pass-the-Hash, SMB relay, NTLM relay\n"
            "LDAP: LDAP injection, anonymous bind, credential brute force, AD enumeration\n"
            "RDP: BlueKeep CVE-2019-0708, credential brute force, clipboard channel attacks\n"
            "SSH: Brute force, key theft, port forwarding abuse, weak algorithms (MD5 HMAC)\n"
            "FTP: Anonymous login, cleartext credentials, FTP bounce attack\n"
            "ICMP: ICMP tunneling, ping flood, Smurf attack\n"
            "ARP: ARP spoofing, ARP cache poisoning (no authentication in ARP protocol)\n"
            "BGP: BGP hijacking (route announcement for IP blocks not owned)"
        ),
    },
    {
        "id": "malware_categories",
        "title": "Malware Categories and Behavior Reference",
        "category": "technical",
        "content": (
            "Malware types and their characteristics:\n"
            "VIRUS: Self-replicating by attaching to files. Spreads via shared media. Activates on execution.\n"
            "WORM: Self-replicating over network without user interaction. Exploits vulnerabilities. E.g., WannaCry.\n"
            "TROJAN: Disguised as legitimate software. No self-replication. Downloads other malware or provides backdoor.\n"
            "RANSOMWARE: Encrypts files, demands payment. Double extortion = also exfiltrates data.\n"
            "SPYWARE: Silently monitors user activity, keystrokes, screenshots, credentials.\n"
            "KEYLOGGER: Records keystrokes to capture passwords, credit card numbers.\n"
            "ROOTKIT: Hides malware from OS and security tools. Operates at kernel level.\n"
            "BOTNET: Network of infected machines (bots) controlled by C2 for DDoS, spam, credential theft.\n"
            "RAT (Remote Access Trojan): Full remote control — file access, screen view, camera, mic.\n"
            "BACKDOOR: Persistent unauthorized remote access mechanism.\n"
            "FILELESS MALWARE: Runs in memory only, uses LOLBins. No files on disk.\n"
            "ADWARE: Displays unwanted ads. Often bundled with free software.\n"
            "STEALER: Specifically targets credentials, browser data, crypto wallets (RedLine, Raccoon, Vidar).\n"
            "WIPER: Destroys data with no recovery option. Used in destructive attacks (NotPetya, Shamoon)."
        ),
    },
    {
        "id": "threat_intel_reference",
        "title": "Threat Intelligence — Sources and Concepts",
        "category": "technical",
        "content": (
            "Threat intelligence concepts and free resources:\n"
            "IOC LOOKUP TOOLS:\n"
            "- VirusTotal: virustotal.com — file hash, IP, domain, URL reputation\n"
            "- AbuseIPDB: abuseipdb.com — IP abuse reports\n"
            "- Shodan: shodan.io — internet-exposed services, vulnerabilities\n"
            "- URLhaus: urlhaus.abuse.ch — malicious URLs\n"
            "- MalwareBazaar: bazaar.abuse.ch — malware samples\n"
            "- OTX AlienVault: otx.alienvault.com — threat intelligence feeds\n"
            "- IBM X-Force: exchange.xforce.ibmcloud.com — threat intel\n"
            "- Talos Intelligence: talosintelligence.com — Cisco threat intel\n"
            "MITRE ATT&CK: attack.mitre.org — comprehensive adversary TTP framework\n"
            "CVE DATABASE: cve.mitre.org — vulnerability identifiers\n"
            "NVD: nvd.nist.gov — CVE details with CVSS scores\n"
            "CERT-IN ADVISORIES: cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01\n"
            "APT GROUPS TARGETING INDIA: SideWinder, Transparent Tribe (APT36), Bitter, Lazarus Group\n"
            "OSINT TOOLS: Maltego, SpiderFoot, theHarvester, Recon-ng, Shodan, Google Dorks"
        ),
    },
    {
        "id": "owasp_top10",
        "title": "OWASP Top 10 Web Application Security Risks (2021)",
        "category": "technical",
        "content": (
            "OWASP Top 10 — most critical web application security risks:\n"
            "A01 BROKEN ACCESS CONTROL: Users acting outside intended permissions. IDOR, privilege escalation, missing authorization.\n"
            "A02 CRYPTOGRAPHIC FAILURES: Sensitive data exposed due to weak/missing encryption. MD5 passwords, cleartext transmission.\n"
            "A03 INJECTION: SQLi, NoSQLi, OS command injection, LDAP injection. Unsanitized input passed to interpreter.\n"
            "A04 INSECURE DESIGN: Security not built into design. Missing threat modeling, insecure design patterns.\n"
            "A05 SECURITY MISCONFIGURATION: Default credentials, verbose errors, unpatched systems, open cloud storage, open ports.\n"
            "A06 VULNERABLE COMPONENTS: Using libraries/frameworks with known vulnerabilities. Log4Shell was A06.\n"
            "A07 IDENTIFICATION & AUTHENTICATION FAILURES: Weak passwords, missing MFA, session fixation, insecure session IDs.\n"
            "A08 SOFTWARE & DATA INTEGRITY FAILURES: CI/CD pipeline attacks, insecure deserialization, unsigned updates.\n"
            "A09 SECURITY LOGGING FAILURES: Missing logging, log injection, no monitoring, no alerting.\n"
            "A10 SSRF (Server-Side Request Forgery): Server making requests to internal services on attacker's behalf.\n"
            "OWASP API Top 10 adds: Broken Object Level Authorization (BOLA), Mass Assignment, Unrestricted Resource Consumption."
        ),
    },
    {
        "id": "cvss_scoring",
        "title": "CVSS Vulnerability Scoring Reference",
        "category": "technical",
        "content": (
            "Common Vulnerability Scoring System (CVSS v3.1):\n"
            "SCORE RANGES:\n"
            "- 0.0: None\n"
            "- 0.1-3.9: LOW — Limited impact, requires significant user interaction\n"
            "- 4.0-6.9: MEDIUM — Moderate impact, some prerequisites\n"
            "- 7.0-8.9: HIGH — Significant impact, exploitable remotely\n"
            "- 9.0-10.0: CRITICAL — Maximum impact, easily exploitable, no user interaction\n"
            "BASE METRICS:\n"
            "- Attack Vector: Network (worst) > Adjacent > Local > Physical\n"
            "- Attack Complexity: Low (worst) > High\n"
            "- Privileges Required: None (worst) > Low > High\n"
            "- User Interaction: None (worst) > Required\n"
            "- Scope: Changed (worst) > Unchanged\n"
            "- CIA Impact: High > Low > None\n"
            "NOTABLE CVEs:\n"
            "- CVE-2021-44228 Log4Shell: CVSS 10.0 CRITICAL\n"
            "- CVE-2021-34527 PrintNightmare: CVSS 8.8 HIGH\n"
            "- CVE-2019-0708 BlueKeep RDP: CVSS 9.8 CRITICAL\n"
            "- CVE-2017-0144 EternalBlue: CVSS 8.1 HIGH"
        ),
    },
]


def seed_knowledge() -> dict:
    """
    Seed attack knowledge and cyber law data into Qdrant.
    Safe to call multiple times — deduplicates by content hash.
    Returns seeding stats.
    """
    global _seeded
    if _seeded:
        return {"status": "already_seeded"}

    Doc = _get_document_class()
    stats = {"attacks_seeded": 0, "laws_seeded": 0, "forensics_seeded": 0, "ir_seeded": 0, "tech_seeded": 0, "method": "lite"}

    if QDRANT_AVAILABLE:
        try:
            from langchain_ollama import OllamaEmbeddings
            from langchain_qdrant import QdrantVectorStore
            from qdrant_client import QdrantClient
            from qdrant_client.http import models

            client = _get_qdrant_client()  # shared singleton
            if client is None:
                raise RuntimeError("Qdrant client unavailable")
            from agent.vector_store import EMBEDDING_MODEL as _EMB_MODEL
            embeddings = OllamaEmbeddings(model=_EMB_MODEL, base_url="http://localhost:11434")

            from agent.vector_store import EMBEDDING_DIM

            # Always recreate collection to pick up new knowledge entries
            if client.collection_exists(KNOWLEDGE_COLLECTION):
                col_info = client.get_collection(KNOWLEDGE_COLLECTION)
                existing_count = col_info.points_count or 0
                existing_dim = col_info.config.params.vectors.size
                expected_count = len(ATTACK_KNOWLEDGE) + len(FORENSICS_KNOWLEDGE) + len(INCIDENT_RESPONSE_KNOWLEDGE) + len(TECHNICAL_REFERENCE_KNOWLEDGE)
                from tools.law_matcher import CYBER_LAWS as _CL
                expected_count += len(_CL)
                if existing_dim != EMBEDDING_DIM or existing_count < expected_count:
                    print(f"[KNOWLEDGE_SEEDER] Rebuilding collection (count: {existing_count} → {expected_count}, dim: {existing_dim} → {EMBEDDING_DIM})")
                    client.delete_collection(KNOWLEDGE_COLLECTION)
                else:
                    print(f"[KNOWLEDGE_SEEDER] Collection up-to-date ({existing_count} vectors)")
                    _seeded = True
                    return {"status": "already_seeded", "count": existing_count}

            client.create_collection(
                collection_name=KNOWLEDGE_COLLECTION,
                vectors_config=models.VectorParams(size=EMBEDDING_DIM, distance=models.Distance.COSINE),
            )

            vs = QdrantVectorStore(
                client=client,
                collection_name=KNOWLEDGE_COLLECTION,
                embedding=embeddings,
            )

            docs = []

            # Seed attacks
            for atk in ATTACK_KNOWLEDGE:
                text = (
                    f"ATTACK: {atk['title']}\n"
                    f"MITRE: {atk['mitre_id']} ({atk['mitre_tactic']})\n"
                    f"Description: {atk['description']}\n"
                    f"Indicators: {atk['indicators']}\n"
                    f"Impact: {atk['impact']}\n"
                    f"Severity: {atk['severity']}\n"
                    f"Detection: {atk['detection_logic']}"
                )
                docs.append(Doc(page_content=text, metadata={"type": "attack", "id": atk["id"], "mitre_id": atk["mitre_id"]}))

            # Seed laws
            from tools.law_matcher import CYBER_LAWS
            for law_id, law in CYBER_LAWS.items():
                text = (
                    f"LAW: {law['title']}\n"
                    f"Jurisdiction: {law.get('jurisdiction', 'India')}\n"
                    f"Description: {law['description']}\n"
                    f"Penalty: {law['penalty']}\n"
                    f"Applicable to: {', '.join(law.get('attack_types', []))}\n"
                    f"Keywords: {', '.join(law.get('keywords', []))}"
                )
                docs.append(Doc(page_content=text, metadata={"type": "law", "id": law_id, "jurisdiction": law.get("jurisdiction", "")}))

            # Seed forensics procedures
            for entry in FORENSICS_KNOWLEDGE:
                text = f"FORENSICS: {entry['title']}\n{entry['content']}"
                docs.append(Doc(page_content=text, metadata={"type": "forensics", "id": entry["id"], "category": entry["category"]}))

            # Seed incident response playbooks
            for entry in INCIDENT_RESPONSE_KNOWLEDGE:
                text = f"INCIDENT RESPONSE: {entry['title']}\n{entry['content']}"
                docs.append(Doc(page_content=text, metadata={"type": "incident_response", "id": entry["id"], "category": entry["category"]}))

            # Seed technical reference
            for entry in TECHNICAL_REFERENCE_KNOWLEDGE:
                text = f"TECHNICAL REFERENCE: {entry['title']}\n{entry['content']}"
                docs.append(Doc(page_content=text, metadata={"type": "technical", "id": entry["id"], "category": entry["category"]}))

            vs.add_documents(docs)
            stats["attacks_seeded"] = len(ATTACK_KNOWLEDGE)
            stats["laws_seeded"] = len(CYBER_LAWS)
            stats["forensics_seeded"] = len(FORENSICS_KNOWLEDGE)
            stats["ir_seeded"] = len(INCIDENT_RESPONSE_KNOWLEDGE)
            stats["tech_seeded"] = len(TECHNICAL_REFERENCE_KNOWLEDGE)
            stats["total"] = len(docs)
            stats["method"] = "qdrant_vector"
            _seeded = True
            return stats

        except Exception as e:
            print(f"[KNOWLEDGE_SEED] Vector seeding failed, falling back to lite: {e}")

    # Lite fallback — JSON file
    import json
    lite_path = os.path.join(STORAGE_PATH, f"{KNOWLEDGE_COLLECTION}_lite.json")
    os.makedirs(STORAGE_PATH, exist_ok=True)

    data = []
    for atk in ATTACK_KNOWLEDGE:
        text = f"ATTACK: {atk['title']} | MITRE: {atk['mitre_id']} | {atk['description']} | Indicators: {atk['indicators']} | Detection: {atk['detection_logic']}"
        data.append({"content": text, "metadata": {"type": "attack", "id": atk["id"]}})

    from tools.law_matcher import CYBER_LAWS
    for law_id, law in CYBER_LAWS.items():
        text = f"LAW: {law['title']} | {law['description']} | Penalty: {law['penalty']} | Keywords: {', '.join(law.get('keywords', []))}"
        data.append({"content": text, "metadata": {"type": "law", "id": law_id}})

    for entry in FORENSICS_KNOWLEDGE:
        data.append({"content": f"FORENSICS: {entry['title']} | {entry['content']}", "metadata": {"type": "forensics", "id": entry["id"]}})

    for entry in INCIDENT_RESPONSE_KNOWLEDGE:
        data.append({"content": f"INCIDENT RESPONSE: {entry['title']} | {entry['content']}", "metadata": {"type": "incident_response", "id": entry["id"]}})

    for entry in TECHNICAL_REFERENCE_KNOWLEDGE:
        data.append({"content": f"TECHNICAL: {entry['title']} | {entry['content']}", "metadata": {"type": "technical", "id": entry["id"]}})

    with open(lite_path, "w") as f:
        json.dump(data, f)

    stats["attacks_seeded"] = len(ATTACK_KNOWLEDGE)
    stats["laws_seeded"] = len(CYBER_LAWS)
    stats["forensics_seeded"] = len(FORENSICS_KNOWLEDGE)
    stats["ir_seeded"] = len(INCIDENT_RESPONSE_KNOWLEDGE)
    stats["tech_seeded"] = len(TECHNICAL_REFERENCE_KNOWLEDGE)
    stats["total"] = len(data)
    stats["method"] = "lite_json"
    _seeded = True
    return stats


def search_knowledge(query: str, k: int = 5) -> list:
    """Search the knowledge base for relevant attack patterns or laws."""
    if QDRANT_AVAILABLE:
        try:
            from langchain_ollama import OllamaEmbeddings
            from langchain_qdrant import QdrantVectorStore
            from qdrant_client import QdrantClient

            client = _get_qdrant_client()  # shared singleton
            if client is None:
                raise RuntimeError("Qdrant client unavailable")
            if not client.collection_exists(KNOWLEDGE_COLLECTION):
                seed_knowledge()

            from agent.vector_store import EMBEDDING_MODEL as _EMB_MODEL
            embeddings = OllamaEmbeddings(model=_EMB_MODEL, base_url="http://localhost:11434")
            vs = QdrantVectorStore(
                client=client,
                collection_name=KNOWLEDGE_COLLECTION,
                embedding=embeddings,  # fixed: was 'embeddings'
            )
            results = vs.similarity_search(query, k=k)
            return [{"content": r.page_content, "metadata": r.metadata} for r in results]
        except Exception as e:
            print(f"[KNOWLEDGE_SEARCH] Vector search failed: {e}")

    # Lite fallback
    import json
    import re
    lite_path = os.path.join(STORAGE_PATH, f"{KNOWLEDGE_COLLECTION}_lite.json")
    if not os.path.exists(lite_path):
        seed_knowledge()

    try:
        with open(lite_path, "r") as f:
            data = json.load(f)
    except Exception:
        return []

    tokens = {t.lower() for t in re.findall(r'\w{3,}', query)}
    if not tokens:
        return []

    scored = []
    for d in data:
        content = d.get("content", "").lower()
        score = sum(3 if t in content else 0 for t in tokens)
        if score > 0:
            scored.append((score, d))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [d for _, d in scored[:k]]
